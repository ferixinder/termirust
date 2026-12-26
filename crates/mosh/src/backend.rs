//! Connects the protocol to a UDP socket and to a terminal session.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};
use socket2::SockRef;
use termirust_terminal::{Backend, TermSize};
use tokio::sync::Notify;
use tokio::time::sleep_until;

use crate::client::Client;
use crate::wire::MAX_COMPRESSED;
use crate::{End, Error, Exit, Key, Link, Phase};

/// Input that waits for the worker.
const MAX_INPUT: usize = 4096;
/// A new local port helps when a router forgot the old one.
const NEW_PORT: Duration = Duration::from_secs(10);
/// After a socket error, which often means that the network is changing.
const RETRY: Duration = Duration::from_secs(1);

/// Starts a session with the server that [`crate::parse`] found. Does not wait for the
/// server: watch `link` for that. The network can change at any time, and a server out of
/// reach only ends the session when it never answered at all.
///
/// Like any terminal, the backend shows garbage when it gets output for another size, so
/// `size` must be the size of the session.
pub fn connect(
    address: IpAddr,
    port: u16,
    key: Key,
    size: TermSize,
    link: Link,
) -> Result<(Backend, Exit), Error> {
    let server = SocketAddr::new(address, port);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Worker)?;
    let socket = {
        let _guard = runtime.enter();
        open(server).map_err(|_| Error::Socket)?
    };
    let shared = Arc::new(Shared::default());
    let (exit, rx) = async_channel::bounded(1);
    let (columns, lines) = clamped(size);
    let worker = Worker {
        client: Client::new(&key, columns, lines, Instant::now()),
        server,
        socket,
        opened: Instant::now(),
        failed: false,
        shared: shared.clone(),
        link,
        exit,
    };
    thread::Builder::new()
        .name("mosh".into())
        .spawn(move || runtime.block_on(worker.run()))
        .map_err(|_| Error::Worker)?;
    let close = Close(shared.clone());
    let backend = Backend {
        reader: Box::new(Reader(shared.clone())),
        writer: Box::new(Writer(shared)),
        resize: Box::new(move |size| {
            close.0.state.lock().size = Some(clamped(size));
            close.0.changed.notify_one();
        }),
    };
    Ok((backend, rx))
}

/// The session never gets smaller than this.
fn clamped(size: TermSize) -> (u16, u16) {
    (size.columns.max(2), size.lines.max(1))
}

/// Not connected to the server, because that would fix the local address as well.
fn open(server: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    let any: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0))?;
    socket.set_nonblocking(true)?;
    // A large change of the screen arrives as one burst, which does not fit into the
    // default buffer of Windows. A smaller buffer than this may do.
    let _ = SockRef::from(&socket).set_recv_buffer_size(MAX_COMPRESSED);
    tokio::net::UdpSocket::from_std(socket)
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    /// Wakes the worker.
    changed: Notify,
    readable: Condvar,
    writable: Condvar,
}

#[derive(Default)]
struct State {
    input: Vec<u8>,
    size: Option<(u16, u16)>,
    output: Vec<u8>,
    /// How much of `output` the reader took.
    taken: usize,
    /// The user closed the session.
    closed: bool,
    /// The server ended the session.
    ended: bool,
}

struct Close(Arc<Shared>);

impl Drop for Close {
    fn drop(&mut self) {
        self.0.state.lock().closed = true;
        self.0.changed.notify_one();
        self.0.readable.notify_all();
        self.0.writable.notify_all();
    }
}

struct Reader(Arc<Shared>);

impl Read for Reader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut state = self.0.state.lock();
        while state.taken == state.output.len() && !state.ended && !state.closed {
            self.0.readable.wait(&mut state);
        }
        if state.closed {
            return Ok(0);
        }
        let n = (&state.output[state.taken..]).read(buffer)?;
        state.taken += n;
        if state.taken == state.output.len() {
            self.0.changed.notify_one();
        }
        Ok(n)
    }
}

struct Writer(Arc<Shared>);

impl Write for Writer {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let mut state = self.0.state.lock();
        while state.input.len() >= MAX_INPUT && !state.ended && !state.closed {
            self.0.writable.wait(&mut state);
        }
        if state.ended || state.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let n = buffer.len().min(MAX_INPUT - state.input.len());
        state.input.extend(&buffer[..n]);
        self.0.changed.notify_one();
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Worker {
    client: Client,
    server: SocketAddr,
    socket: tokio::net::UdpSocket,
    /// When the socket was opened.
    opened: Instant,
    /// The socket reported an error since then.
    failed: bool,
    shared: Arc<Shared>,
    link: Link,
    exit: async_channel::Sender<()>,
}

/// Also unblocks the session if the worker panics.
impl Drop for Worker {
    fn drop(&mut self) {
        self.end(self.client.end().unwrap_or(End::Protocol));
    }
}

impl Worker {
    async fn run(mut self) {
        let mut buffer = vec![0; 64 * 1024];
        let mut paused = None;
        loop {
            let now = Instant::now();
            self.exchange(now);
            for datagram in self.client.poll(now) {
                // A lost packet is sent again later.
                self.failed |= self.socket.send_to(&datagram, self.server).await.is_err();
            }
            self.publish();
            if self.client.finished() {
                if !self.client.has_output() || self.shared.state.lock().closed {
                    return;
                }
                // The terminal still has to take the last output.
                self.shared.changed.notified().await;
                continue;
            }
            let new_port = self.replace_socket(now);
            if paused.is_some_and(|until| now >= until) {
                paused = None;
            }
            let wake = self.client.deadline().min(new_port);
            let wake = paused.map_or(wake, |until| wake.min(until));
            tokio::select! {
                result = self.socket.recv_from(&mut buffer), if paused.is_none() => match result {
                    // Any address will do, only the server has the key.
                    Ok((n, _)) => self.client.receive(&buffer[..n], Instant::now()),
                    // Windows reports here that the server's port is closed. The pause
                    // keeps a broken socket from using all of the processor.
                    Err(_) => {
                        self.failed = true;
                        paused = Some(Instant::now() + Duration::from_millis(100));
                    }
                },
                () = self.shared.changed.notified() => {}
                () = sleep_until(wake.into()) => {}
            }
        }
    }

    /// Moves input and output between the session and the protocol.
    fn exchange(&mut self, now: Instant) {
        let mut state = self.shared.state.lock();
        if let Some((columns, lines)) = state.size.take() {
            self.client.resize(columns, lines, now);
        }
        if !state.input.is_empty() && self.client.wants_input() {
            self.client.input(std::mem::take(&mut state.input), now);
            self.shared.writable.notify_all();
        }
        if state.closed {
            self.client.close(now);
        } else if state.taken == state.output.len() && self.client.has_output() {
            state.output = self.client.take_output(now);
            state.taken = 0;
            self.shared.readable.notify_all();
        }
    }

    fn publish(&self) {
        {
            let mut shown = self.link.0.lock();
            shown.contact = self.client.contact();
            shown.rtt = self.client.rtt();
            if shown.contact.is_some() && shown.phase == Phase::Connecting {
                shown.phase = Phase::Connected;
            }
        }
        if let Some(end) = self.client.end()
            && !self.client.has_output()
        {
            self.end(end);
        }
    }

    fn end(&self, end: End) {
        {
            let mut shown = self.link.0.lock();
            if matches!(shown.phase, Phase::Closed(_)) {
                return;
            }
            shown.phase = Phase::Closed(end);
        }
        self.shared.state.lock().ended = true;
        self.shared.readable.notify_all();
        self.shared.writable.notify_all();
        let _ = self.exit.try_send(());
    }

    /// Returns when to check again.
    fn replace_socket(&mut self, now: Instant) -> Instant {
        let quiet_since = self
            .client
            .contact()
            .map_or(self.opened, |at| at.max(self.opened));
        let at = if self.failed {
            self.opened + RETRY
        } else {
            quiet_since + NEW_PORT
        };
        if now < at {
            return at;
        }
        self.opened = now;
        // The old one stays in use when there is no network to open a new one.
        if let Ok(socket) = open(self.server) {
            self.socket = socket;
            self.failed = false;
        }
        now + RETRY
    }
}
