use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::Channel;
use russh::client::{ChannelOpenHandle, Msg};
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot, watch};

use crate::connect::{GRACE, wait_closed};
use crate::proxy;
use crate::runtime::{deadline, run, runtime};
use crate::{Connection, Endpoint, Error};

const MAX_CLIENTS: usize = 64;
const SOCKS_FAILURE: [u8; 10] = [5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
const SOCKS_SUCCESS: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardEvent {
    Active(usize),
    Error(Error),
    Stopped,
}

/// Holds a listening forward open. Drop it to stop listening and close its streams.
pub struct Forward {
    address: SocketAddr,
    events: async_channel::Receiver<ForwardEvent>,
    state: Arc<State>,
    _stop: watch::Sender<()>,
}

impl Forward {
    /// Actual listening address, including a port selected by the OS or SSH server.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn active_connections(&self) -> usize {
        self.state.active.load(Ordering::Acquire)
    }

    /// Best-effort notifications. Query active_connections for the current count.
    pub fn events(&self) -> async_channel::Receiver<ForwardEvent> {
        self.events.clone()
    }
}

struct State {
    active: AtomicUsize,
    capacity: Arc<Semaphore>,
    events: async_channel::Sender<ForwardEvent>,
}

impl State {
    fn report(&self, event: ForwardEvent) {
        let _ = self.events.try_send(event);
    }
}

struct Active<'a>(&'a State);

impl<'a> Active<'a> {
    fn start(state: &'a State) -> Self {
        let count = state.active.fetch_add(1, Ordering::AcqRel) + 1;
        state.report(ForwardEvent::Active(count));
        Self(state)
    }
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        let count = self.0.active.fetch_sub(1, Ordering::AcqRel) - 1;
        self.0.report(ForwardEvent::Active(count));
    }
}

struct ListenerEvents(Arc<State>);

impl Drop for ListenerEvents {
    fn drop(&mut self) {
        self.0.report(ForwardEvent::Stopped);
        self.0.events.close();
    }
}

fn new_forward(address: SocketAddr) -> (Forward, watch::Receiver<()>) {
    let (events, receiver) = async_channel::bounded(64);
    let state = Arc::new(State {
        events,
        active: AtomicUsize::new(0),
        capacity: Arc::new(Semaphore::new(MAX_CLIENTS)),
    });
    let (stop, stopped) = watch::channel(());
    (
        Forward {
            address,
            events: receiver,
            state,
            _stop: stop,
        },
        stopped,
    )
}

impl Connection {
    /// Listens locally and opens a direct-tcpip channel to the destination per client.
    pub async fn forward_local(
        &self,
        bind: SocketAddr,
        destination: Endpoint,
    ) -> Result<Forward, Error> {
        self.listen(bind, Some(destination)).await
    }

    /// Listens locally as a SOCKS5 CONNECT proxy. DNS is resolved by the SSH server.
    /// The listener is unauthenticated. Binding to a non-loopback address shares it.
    pub async fn forward_dynamic(&self, bind: SocketAddr) -> Result<Forward, Error> {
        self.listen(bind, None).await
    }

    async fn listen(&self, bind: SocketAddr, target: Option<Endpoint>) -> Result<Forward, Error> {
        let connection = self.clone();
        run(async move {
            if connection.0.link.handle.is_closed() {
                return Err(Error::Disconnected);
            }
            let listener = bind_listener(bind).map_err(|_| Error::Forward)?;
            let (forward, stopped) =
                new_forward(listener.local_addr().map_err(|_| Error::Forward)?);
            tokio::spawn(listen(
                listener,
                connection,
                target,
                forward.state.clone(),
                stopped,
            ));
            Ok(forward)
        })
        .await
    }

    /// Requests a listener from the SSH server and relays incoming streams locally.
    pub async fn forward_remote(
        &self,
        bind: SocketAddr,
        destination: Endpoint,
    ) -> Result<Forward, Error> {
        let connection = self.clone();
        let (reply, result) = oneshot::channel();
        // A dropped caller may leave a request in flight. Keep its reply handler
        // alive so it can cancel a listener the server allocated in the meantime.
        runtime()?.spawn(async move {
            remote(connection, bind, destination, reply).await;
        });
        result.await.map_err(|_| Error::Disconnected)?
    }
}

fn bind_listener(bind: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(bind), Type::STREAM, None)?;
    if bind.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // On Windows this option would let two listeners share a port.
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&bind.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

async fn listen(
    listener: TcpListener,
    connection: Connection,
    target: Option<Endpoint>,
    state: Arc<State>,
    mut stopped: watch::Receiver<()>,
) {
    let _events = ListenerEvents(state.clone());
    loop {
        let accepted = tokio::select! {
            _ = stopped.changed() => break,
            reason = connection.closed() => {
                state.report(ForwardEvent::Error(reason));
                break;
            }
            accepted = listener.accept() => accepted,
        };
        let Ok((socket, origin)) = accepted else {
            state.report(ForwardEvent::Error(Error::Forward));
            break;
        };
        let Ok(permit) = state.capacity.clone().try_acquire_owned() else {
            state.report(ForwardEvent::Error(Error::Forward));
            continue;
        };
        let (connection, target, state, mut stopped) = (
            connection.clone(),
            target.clone(),
            state.clone(),
            stopped.clone(),
        );
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                _ = stopped.changed() => {},
                _ = drained(&connection.0.link.closed) => {},
                result = outgoing(socket, origin, &connection, target, &state) => {
                    if let Err(error) = result {
                        state.report(ForwardEvent::Error(error));
                    }
                }
            }
        });
    }
    drop(listener);
}

async fn outgoing(
    mut socket: TcpStream,
    origin: SocketAddr,
    connection: &Connection,
    target: Option<Endpoint>,
    state: &State,
) -> Result<(), Error> {
    let dynamic = target.is_none();
    let target = match target {
        Some(target) => target,
        None => deadline(connection.0.timeout, socks_request(&mut socket)).await?,
    };
    let channel = deadline(connection.0.timeout, async {
        Ok(connection
            .0
            .link
            .handle
            .channel_open_direct_tcpip(
                target.host,
                u32::from(target.port),
                origin.ip().to_string(),
                u32::from(origin.port()),
            )
            .await?)
    })
    .await;
    let stream = if dynamic {
        socks_reply(&mut socket, channel).await?
    } else {
        channel?.into_stream()
    };
    let _active = Active::start(state);
    relay(socket, stream).await
}

pub(super) async fn socks_reply(
    socket: &mut (impl AsyncWrite + Unpin),
    channel: Result<Channel<Msg>, Error>,
) -> Result<russh::ChannelStream<Msg>, Error> {
    // A raw Channel would leak if the SOCKS reply failed or was cancelled.
    let stream = channel.map(Channel::into_stream);
    let reply = if stream.is_ok() {
        SOCKS_SUCCESS
    } else {
        SOCKS_FAILURE
    };
    socket.write_all(&reply).await.map_err(|_| Error::Forward)?;
    stream
}

async fn socks_request(socket: &mut TcpStream) -> Result<Endpoint, Error> {
    let request = async {
        let version = socket.read_u8().await?;
        let mut methods = vec![0; socket.read_u8().await?.into()];
        socket.read_exact(&mut methods).await?;
        if version != 5 || !methods.contains(&0) {
            socket.write_all(&[5, 255]).await?;
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        socket.write_all(&[5, 0]).await?;
        let mut header = [0; 4];
        socket.read_exact(&mut header).await?;
        if header[..3] != [5, 1, 0] {
            let mut failure = SOCKS_FAILURE;
            failure[1] = 7;
            socket.write_all(&failure).await?;
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let target = proxy::read_socks_address(socket, header[3]).await;
        if target.is_err() {
            let mut failure = SOCKS_FAILURE;
            failure[1] = 8;
            socket.write_all(&failure).await?;
        }
        target
    };
    request.await.map_err(|_| Error::Forward)
}

/// Lets data received before the session ended reach local sockets.
async fn drained(closed: &watch::Receiver<Option<Error>>) {
    wait_closed(closed.clone()).await;
    tokio::time::sleep(GRACE).await;
}

async fn relay(mut socket: TcpStream, mut channel: russh::ChannelStream<Msg>) -> Result<(), Error> {
    tokio::io::copy_bidirectional(&mut socket, &mut channel)
        .await
        .map(|_| ())
        .map_err(|_| Error::Forward)
}

#[derive(Default)]
pub(crate) struct Routes {
    // Remote listen requests and their allocated port updates are serialized.
    change: tokio::sync::Mutex<()>,
    entries: Mutex<Vec<Arc<Route>>>,
}

struct Route {
    requested: SocketAddr,
    assigned: watch::Sender<Option<u16>>,
    destination: Endpoint,
    state: Arc<State>,
    stopped: watch::Receiver<()>,
    timeout: Duration,
    closed: watch::Receiver<Option<Error>>,
}

pub(super) fn matches_bind(bind: IpAddr, address: IpAddr) -> bool {
    bind == address
        || bind.is_unspecified()
            && bind.is_ipv4() == address.is_ipv4()
            && address == address.to_canonical()
}

impl Routes {
    pub(crate) fn incoming(
        &self,
        address: &str,
        port: u32,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
    ) {
        let (Ok(address), Ok(port)) = (address.parse::<IpAddr>(), u16::try_from(port)) else {
            return;
        };
        let Ok(entries) = self.entries.lock() else {
            return;
        };
        // Prefer a confirmed exact route, then a confirmed wildcard route.
        let route = entries
            .iter()
            .filter(|route| matches_bind(route.requested.ip(), address))
            .filter(|route| route.stopped.has_changed().is_ok())
            .filter_map(|route| {
                let assigned = *route.assigned.borrow();
                let rank = match assigned {
                    Some(assigned) if assigned == port => {
                        usize::from(route.requested.ip() != address)
                    }
                    None if matches!(route.requested.port(), 0)
                        || route.requested.port() == port =>
                    {
                        2
                    }
                    _ => return None,
                };
                Some((rank, route.clone()))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, route)| route);
        if let Some(route) = route {
            route.start(port, channel, reply);
        }
    }
}

impl Route {
    fn start(self: Arc<Self>, port: u16, channel: Channel<Msg>, reply: ChannelOpenHandle) {
        let Ok(permit) = self.state.capacity.clone().try_acquire_owned() else {
            self.state.report(ForwardEvent::Error(Error::Forward));
            return;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let mut stopped = self.stopped.clone();
            tokio::select! {
                _ = stopped.changed() => {},
                _ = drained(&self.closed) => {},
                result = self.relay(port, channel, reply) => {
                    if let Err(error) = result {
                        self.state.report(ForwardEvent::Error(error));
                    }
                }
            }
        });
    }

    async fn relay(
        &self,
        port: u16,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
    ) -> Result<(), Error> {
        let mut assigned = self.assigned.subscribe();
        let matched = deadline(self.timeout, async {
            let value = assigned
                .wait_for(Option::is_some)
                .await
                .map_err(|_| Error::Forward)?;
            Ok(*value == Some(port))
        })
        .await?;
        if !matched {
            return Err(Error::Forward);
        }
        let socket = deadline(self.timeout, proxy::tcp(&self.destination)).await?;
        reply.accept().await;
        let _active = Active::start(&self.state);
        relay(socket, channel.into_stream()).await
    }
}

async fn remote(
    connection: Connection,
    bind: SocketAddr,
    destination: Endpoint,
    reply: oneshot::Sender<Result<Forward, Error>>,
) {
    let routes = &connection.0.link.routes;
    let handle = &connection.0.link.handle;
    let change = routes.change.lock().await;
    if reply.is_closed() {
        return;
    }
    let (mut forward, mut stopped) = new_forward(bind);
    let _events = ListenerEvents(forward.state.clone());
    let route = Arc::new(Route {
        requested: bind,
        assigned: watch::channel(None).0,
        destination,
        state: forward.state.clone(),
        stopped: stopped.clone(),
        timeout: connection.0.timeout,
        closed: connection.0.link.closed.clone(),
    });
    let setup = deadline(connection.0.timeout, async {
        {
            let mut entries = routes.entries.lock().map_err(|_| Error::Forward)?;
            if bind.port() != 0
                && entries.iter().any(|entry| {
                    *entry.assigned.borrow() == Some(bind.port())
                        && entry.requested.ip().is_ipv4() == bind.is_ipv4()
                        && (entry.requested.ip() == bind.ip()
                            || entry.requested.ip().is_unspecified()
                            || bind.ip().is_unspecified())
                })
            {
                return Err(Error::Forward);
            }
            entries.push(route.clone());
        }
        let assigned = handle
            .tcpip_forward(bind.ip().to_string(), u32::from(bind.port()))
            .await
            .map_err(|_| {
                if handle.is_closed() {
                    Error::Disconnected
                } else {
                    Error::Forward
                }
            })?;
        let port = if bind.port() == 0 {
            u16::try_from(assigned).map_err(|_| Error::Forward)?
        } else {
            bind.port()
        };
        if port == 0 {
            return Err(Error::Forward);
        }
        route.assigned.send_replace(Some(port));
        forward.address.set_port(port);
        Ok(forward)
    })
    .await;
    if matches!(setup, Err(Error::Timeout)) {
        // The remote listener may already exist without a known port.
        connection.0.link.stop.send_replace(());
    }
    drop(change);
    let port = setup.as_ref().ok().map(|forward| forward.address.port());
    let _ = reply.send(setup);
    if let Some(port) = port {
        tokio::select! {
            _ = stopped.changed() => {},
            reason = connection.closed() => route.state.report(ForwardEvent::Error(reason)),
        }
        let _change = routes.change.lock().await;
        if let Ok(mut entries) = routes.entries.lock() {
            entries.retain(|entry| !Arc::ptr_eq(entry, &route));
        }
        if !handle.is_closed() {
            let cancelled = deadline(connection.0.timeout, async {
                Ok(handle
                    .cancel_tcpip_forward(bind.ip().to_string(), u32::from(port))
                    .await?)
            })
            .await;
            if let Err(error) = cancelled {
                route.state.report(ForwardEvent::Error(error));
                connection.0.link.stop.send_replace(());
            }
        }
    } else if let Ok(mut entries) = routes.entries.lock() {
        entries.retain(|entry| !Arc::ptr_eq(entry, &route));
    }
}
