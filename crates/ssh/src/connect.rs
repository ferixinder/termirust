use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use russh::client::{self, ChannelOpenHandle, DisconnectReason, Handle, RekeyServerKey};
use russh::keys::agent::AgentSessionBinding;
use russh::keys::{Algorithm, HashAlg, PublicKeyOrCertificate};
use russh::{Channel, cipher, kex, mac};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, copy, sink};
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout};

use crate::auth::{authenticate, bind_agent, display_text, open_agent};
use crate::forward::Routes;
use crate::known_hosts;
use crate::runtime::{deadline, run};
use crate::{
    Error, Hop, HostKeyPrompt, HostKeyStatus, KnownHosts, Peer, Progress, Prompter, Target, proxy,
};

/// How long buffered data may still move after a session has ended.
pub(crate) const GRACE: Duration = Duration::from_secs(1);

/// An authenticated, multiplexed SSH transport. Clones and live channels keep
/// the transport and its jump hosts alive.
#[derive(Clone)]
pub struct Connection(pub(crate) Arc<Inner>);

pub(crate) struct Inner {
    pub(crate) link: Link,
    jumps: Vec<Link>,
    direct_peer: Option<std::net::SocketAddr>,
    pub(crate) environment: Vec<(String, String)>,
    pub(crate) agent_forwarding: bool,
    pub(crate) timeout: Duration,
}

pub(crate) struct Link {
    shell_server: Arc<OnceLock<bool>>,
    pub(crate) handle: Arc<Handle<Handler>>,
    pub(crate) closed: watch::Receiver<Option<Error>>,
    pub(crate) routes: Arc<Routes>,
    pub(crate) agent_shells: Arc<watch::Sender<usize>>,
    pub(crate) stop: watch::Sender<()>,
}

impl Connection {
    pub async fn os_release(&self) -> Option<crate::ExecOutput> {
        if self.0.link.shell_server.get() != Some(&true) {
            return None;
        }
        let connection = self.clone();
        run(async move {
            deadline(
                Duration::from_secs(2),
                connection.exec("cat /etc/os-release 2>/dev/null || uname -s", 4096),
            )
            .await
        })
        .await
        .ok()
        .filter(|out| out.exit_status == Some(0))
    }

    /// The TCP peer for a direct connection, never a proxy or jump host.
    pub fn direct_peer(&self) -> Option<std::net::SocketAddr> {
        self.0.direct_peer
    }

    /// Requests SSH shutdown for all clones, from the destination back to the first jump.
    /// Force-closes a transport if it cannot shut down within the connection timeout.
    pub async fn disconnect(&self) -> Result<(), Error> {
        let connection = self.clone();
        run(async move {
            let mut result = Ok(());
            for link in std::iter::once(&connection.0.link).chain(connection.0.jumps.iter().rev()) {
                let shutdown = deadline(connection.0.timeout, async {
                    // This only fails when the session has already ended.
                    let _ = link
                        .handle
                        .disconnect(russh::Disconnect::ByApplication, "", "")
                        .await;
                    link.stop.closed().await;
                    Ok(())
                })
                .await;
                link.stop.send_replace(());
                result = result.and(shutdown);
            }
            result
        })
        .await
    }

    /// Waits for an SSH shutdown, a transport failure, or a keepalive timeout.
    pub async fn closed(&self) -> Error {
        let reason = wait_closed(self.0.link.closed.clone()).await;
        self.0
            .jumps
            .iter()
            .find_map(|jump| jump.closed.borrow().clone())
            .unwrap_or(reason)
    }
}

pub(crate) async fn wait_closed(mut closed: watch::Receiver<Option<Error>>) -> Error {
    match closed.wait_for(Option::is_some).await {
        Ok(reason) => reason.clone().unwrap_or(Error::Disconnected),
        Err(_) => Error::Disconnected,
    }
}

/// Connect and authenticate sequentially through the configured hops.
/// Dropping this future cancels the attempt and releases its transports.
/// Progress delivery is best effort and never blocks an SSH operation.
pub async fn connect(
    target: Target,
    known_hosts: Arc<dyn KnownHosts>,
    prompter: Arc<dyn Prompter>,
    progress: Option<async_channel::Sender<Progress>>,
) -> Result<Connection, Error> {
    run(connect_inner(target, known_hosts, prompter, progress)).await
}

async fn connect_inner(
    target: Target,
    known_hosts: Arc<dyn KnownHosts>,
    prompter: Arc<dyn Prompter>,
    progress: Option<async_channel::Sender<Progress>>,
) -> Result<Connection, Error> {
    let mut proxy = target.proxy;
    let mut direct_peer = None;
    let timeout = target.connect_timeout;
    let final_index = target.jumps.len();
    let mut links: Vec<Link> = Vec::with_capacity(final_index + 1);
    for (hop_index, hop) in target
        .jumps
        .into_iter()
        .chain([target.destination])
        .enumerate()
    {
        let peer = Peer {
            endpoint: hop.endpoint.clone(),
            username: hop.username.clone(),
            hop_index,
            is_destination: hop_index == final_index,
        };
        report(&progress, Progress::Connecting(peer.clone()));
        let start = Instant::now();
        let stream = deadline(timeout, async {
            if let Some(previous) = links.last() {
                let channel = previous
                    .handle
                    .channel_open_direct_tcpip(
                        &hop.endpoint.host,
                        u32::from(hop.endpoint.port),
                        "127.0.0.1",
                        0,
                    )
                    .await
                    .map_err(|error| match error {
                        russh::Error::ChannelOpenFailure(_) => Error::Connect,
                        other => Error::from(other),
                    })?;
                Ok(Box::new(channel.into_stream()) as proxy::Stream)
            } else if proxy.is_none() && final_index == 0 {
                let socket = proxy::tcp(&hop.endpoint).await?;
                direct_peer = socket.peer_addr().ok();
                Ok(Box::new(socket) as proxy::Stream)
            } else {
                proxy::open(proxy.take(), &hop.endpoint).await
            }
        })
        .await?;
        let config = configuration(&hop, target.keepalive, target.bulk, known_hosts.as_ref());
        let mut link = establish(
            stream,
            config,
            peer.clone(),
            known_hosts.clone(),
            prompter.clone(),
            timeout.saturating_sub(start.elapsed()),
            progress.clone(),
        )
        .await?;
        report(&progress, Progress::Authenticating(peer.clone()));
        let handle = Arc::get_mut(&mut link.handle).ok_or(Error::Protocol)?;
        let reply = tokio::select! {
            biased;
            reason = wait_closed(link.closed.clone()) => return Err(reason),
            reply = authenticate(handle, &peer, hop.auth, hop.legacy_algorithms, target.require_credential && peer.is_destination, prompter.as_ref(), timeout) => reply,
        };
        // russh closes the request queue before publishing the disconnect reason.
        if handle.is_closed() {
            return Err(wait_closed(link.closed.clone()).await);
        }
        reply?;
        report(&progress, Progress::Connected(peer));
        links.push(link);
    }
    let link = links.pop().ok_or(Error::Protocol)?;
    Ok(Connection(Arc::new(Inner {
        link,
        jumps: links,
        direct_peer,
        environment: target.environment,
        agent_forwarding: target.agent_forwarding,
        timeout,
    })))
}

fn report(progress: &Option<async_channel::Sender<Progress>>, event: Progress) {
    if let Some(progress) = progress {
        let _ = progress.try_send(event);
    }
}

/// Never reached by a server that respects the windows of a few channels.
const READ_AHEAD: usize = 64 * 1024 * 1024;
/// How much a server can send without waiting. After Ctrl+C a terminal still shows all that is
/// on the way, so this is only as much as terminals need.
const WINDOW: u32 = 256 * 1024;
/// Otherwise a file could not arrive faster than one [`WINDOW`] per round trip.
const BULK_WINDOW: u32 = 4 * 1024 * 1024;

const SSH_RSA: Algorithm = Algorithm::Rsa { hash: None };

fn configuration(
    hop: &Hop,
    keepalive: Option<Duration>,
    bulk: bool,
    known: &dyn KnownHosts,
) -> client::Config {
    let mut config = client::Config::default();
    config.window_size = if bulk { BULK_WINDOW } else { WINDOW };
    config.channel_buffer_size = 16;
    config.max_channels = 128;
    config.keepalive_interval = keepalive.filter(|duration| !duration.is_zero());
    config.keepalive_max = 3;
    config.nodelay = true;

    let keys = config.preferred.key.to_mut();
    if hop.legacy_algorithms {
        config.preferred.cipher.to_mut().extend([
            cipher::AES_256_CBC,
            cipher::AES_192_CBC,
            cipher::AES_128_CBC,
            cipher::TRIPLE_DES_CBC,
        ]);
        config
            .preferred
            .mac
            .to_mut()
            .extend([mac::HMAC_SHA1_ETM, mac::HMAC_SHA1]);
        config
            .preferred
            .kex
            .to_mut()
            .extend([kex::DH_G14_SHA1, kex::DH_G1_SHA1]);
    } else {
        keys.retain(|key| *key != SSH_RSA);
    }
    let entries = known.entries(&hop.endpoint);
    keys.sort_by_key(|algorithm| {
        let has_pin = entries.iter().any(|entry| {
            let key = entry.key.algorithm();
            !entry.revoked
                && entry.matches(&hop.endpoint)
                && (key == *algorithm || key.is_rsa() && matches!(algorithm, Algorithm::Rsa { .. }))
        });
        (!has_pin, *algorithm == SSH_RSA)
    });
    config
}

async fn establish(
    stream: proxy::Stream,
    config: client::Config,
    peer: Peer,
    known_hosts: Arc<dyn KnownHosts>,
    prompter: Arc<dyn Prompter>,
    timeout: Duration,
    progress: Option<async_channel::Sender<Progress>>,
) -> Result<Link, Error> {
    let (stop, stopped) = watch::channel(());
    let (socket, socket_bridge) = tokio::io::duplex(32 * 1024);
    let (closed_tx, closed) = watch::channel(None);
    let (prompt_started, prompt_notice) = oneshot::channel();
    let routes = Arc::new(Routes::default());
    let agent_shells = Arc::new(watch::channel(0).0);
    let binding = Arc::new(OnceLock::new());
    let shell_server = Arc::new(OnceLock::new());
    let handler = Handler {
        shell_server: shell_server.clone(),
        peer,
        known_hosts,
        prompter,
        closed: closed_tx,
        progress,
        banner_budget: 4096,
        stopped: stopped.clone(),
        prompt_started: Some(prompt_started),
        routes: routes.clone(),
        agent_shells: agent_shells.clone(),
        binding: binding.clone(),
    };
    tokio::spawn(bridge(stream, socket_bridge, stopped, closed.clone()));
    let attempt = client::connect_stream(Arc::new(config), socket, handler);
    tokio::pin!(attempt);
    let handle = tokio::select! {
        result = &mut attempt => result?,
        Ok(()) = prompt_notice => attempt.await?,
        _ = tokio::time::sleep(timeout) => return Err(Error::Timeout),
    };
    if let Some(value) = handle.agent_session_binding() {
        let _ = binding.set(value.clone());
    }
    Ok(Link {
        shell_server,
        handle: Arc::new(handle),
        closed,
        routes,
        agent_shells,
        stop,
    })
}

/// Copies between russh and the transport until the session or its owner ends it.
pub(crate) async fn bridge(
    stream: proxy::Stream,
    socket: DuplexStream,
    mut stopped: watch::Receiver<()>,
    closed: watch::Receiver<Option<Error>>,
) {
    let (mut outgoing, mut incoming) = tokio::io::split(socket);
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Ends when russh shuts down its writer, after flushing its last packets.
    let send = async {
        if copy(&mut outgoing, &mut writer).await.is_err() {
            // Keep russh going. It may still have to read what the peer sent.
            let _ = copy(&mut outgoing, &mut sink()).await;
        }
        let _ = writer.shutdown().await;
    };
    tokio::pin!(send);
    let receive = async {
        let _ = copy_ahead(&mut reader, &mut incoming).await;
        let _ = incoming.shutdown().await;
        std::future::pending::<()>().await;
    };
    tokio::select! {
        _ = stopped.changed() => {},
        _ = &mut send => {},
        _ = receive => {},
        // Don't wait for a dead peer to take the last packets.
        _ = wait_closed(closed) => {
            let _ = timeout(GRACE, send).await;
        },
    }
}

/// Copies like `copy`, but goes on reading while the writer is busy.
///
/// russh does not read while it writes. With data on the way in both directions, a server
/// that waits until its own data is taken would otherwise wait forever, and so would russh.
/// The windows of the channels limit how much can pile up.
async fn copy_ahead(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> std::io::Result<()> {
    let mut chunk = vec![0; 64 * 1024];
    let mut waiting = BytesMut::new();
    let mut open = true;
    while open || !waiting.is_empty() {
        tokio::select! {
            read = reader.read(&mut chunk), if open && waiting.len() < READ_AHEAD => {
                // What came before an error still counts.
                let len = read.unwrap_or(0);
                open = len > 0;
                waiting.extend_from_slice(&chunk[..len]);
            }
            written = writer.write(&waiting), if !waiting.is_empty() => {
                waiting.advance(written?);
                if waiting.is_empty() && waiting.capacity() > chunk.len() {
                    waiting = BytesMut::new();
                }
            }
        }
    }
    Ok(())
}

pub(crate) struct Handler {
    shell_server: Arc<OnceLock<bool>>,
    peer: Peer,
    known_hosts: Arc<dyn KnownHosts>,
    prompter: Arc<dyn Prompter>,
    closed: watch::Sender<Option<Error>>,
    progress: Option<async_channel::Sender<Progress>>,
    /// A server may send any number of banners, so this caps their total size.
    banner_budget: usize,
    stopped: watch::Receiver<()>,
    prompt_started: Option<oneshot::Sender<()>>,
    routes: Arc<Routes>,
    agent_shells: Arc<watch::Sender<usize>>,
    binding: Arc<OnceLock<AgentSessionBinding>>,
}

impl Handler {
    async fn verify(
        &mut self,
        presented: &PublicKeyOrCertificate,
        previous: Option<&PublicKeyOrCertificate>,
    ) -> Result<bool, Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = presented else {
            return Err(Error::HostKeyRejected);
        };
        let entries = self.known_hosts.entries(&self.peer.endpoint);
        let mut status = known_hosts::check(&entries, &self.peer.endpoint, key);
        if status == HostKeyStatus::Revoked {
            return Err(Error::HostKeyRejected);
        }
        if status == HostKeyStatus::Known
            || status == HostKeyStatus::Unknown && previous == Some(presented)
        {
            return Ok(true);
        }
        if let Some(previous) = previous
            && status == HostKeyStatus::Unknown
        {
            status = HostKeyStatus::Changed {
                known_fingerprints: vec![
                    previous
                        .public_key()
                        .fingerprint(HashAlg::Sha256)
                        .to_string(),
                ],
            };
        }
        if let Some(notice) = self.prompt_started.take() {
            let _ = notice.send(());
        }
        let prompt = HostKeyPrompt {
            peer: self.peer.clone(),
            key_type: key.algorithm().to_string(),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            openssh_key: key.to_openssh().map_err(|_| Error::Protocol)?,
            status,
        };
        tokio::select! {
            _ = self.stopped.changed() => Err(Error::Cancelled),
            accepted = self.prompter.verify_host_key(prompt) => {
                if accepted { Ok(true) } else { Err(Error::HostKeyRejected) }
            }
        }
    }
}

impl client::Handler for Handler {
    type Error = Error;

    async fn kex_done(
        &mut self,
        _: Option<&[u8]>,
        _: &russh::Names,
        session: &mut client::Session,
    ) -> Result<(), Error> {
        let id = session.remote_sshid();
        if self.peer.is_destination {
            self.shell_server.get_or_init(|| {
                let software = id
                    .strip_prefix(b"SSH-2.0-")
                    .or_else(|| id.strip_prefix(b"SSH-1.99-"));
                software.is_some_and(|s| {
                    [b"OpenSSH".as_slice(), b"dropbear"].iter().any(|prefix| {
                        s.get(..prefix.len())
                            .is_some_and(|part| part.eq_ignore_ascii_case(prefix))
                    })
                })
            });
            self.prompter.identification(id);
        }
        Ok(())
    }

    async fn auth_banner(&mut self, banner: &str, _: &mut client::Session) -> Result<(), Error> {
        let text = display_text(banner, self.banner_budget, true);
        if !text.is_empty() {
            self.banner_budget -= text.len();
            report(&self.progress, Progress::Banner(self.peer.clone(), text));
        }
        Ok(())
    }

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Error> {
        self.verify(key, None).await
    }

    async fn check_server_key_rekey(&mut self, key: RekeyServerKey<'_>) -> Result<bool, Error> {
        self.verify(key.presented, Some(key.previous)).await
    }

    async fn disconnected(&mut self, reason: DisconnectReason<Error>) -> Result<(), Error> {
        let error = match reason {
            DisconnectReason::ReceivedDisconnect(_) => Error::Disconnected,
            DisconnectReason::Error(error) => error,
        };
        self.closed.send_replace(Some(error.clone()));
        Err(error)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<(), Error> {
        self.routes
            .incoming(connected_address, connected_port, channel, reply);
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<client::Msg>,
        reply: ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<(), Error> {
        if *self.agent_shells.borrow() == 0 {
            return Ok(());
        }
        let Some(binding) = self.binding.get().cloned() else {
            return Ok(());
        };
        let mut stopped = self.stopped.clone();
        let mut shells = self.agent_shells.subscribe();
        let closed = self.closed.subscribe();
        tokio::spawn(async move {
            let relay = async {
                let Ok(mut agent) = deadline(Duration::from_secs(5), open_agent()).await else {
                    return;
                };
                let Ok(bound) = deadline(
                    Duration::from_secs(5),
                    bind_agent(&mut agent, &binding, true),
                )
                .await
                else {
                    return;
                };
                reply.accept().await;
                let _ = relay_agent(channel.into_stream(), agent, bound).await;
            };
            tokio::select! {
                biased;
                _ = shells.wait_for(|count| *count == 0) => {},
                _ = wait_closed(closed) => {},
                _ = stopped.changed() => {},
                _ = relay => {},
            }
        });
        Ok(())
    }
}

async fn agent_frame(reader: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let len = reader.read_u32().await?;
    if len > 256 * 1024 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut frame = vec![0; 4 + len as usize];
    frame[..4].copy_from_slice(&len.to_be_bytes());
    reader.read_exact(&mut frame[4..]).await?;
    Ok(frame)
}

pub(crate) async fn relay_agent(
    mut remote: impl AsyncRead + AsyncWrite + Unpin,
    mut agent: impl AsyncRead + AsyncWrite + Unpin,
    bound: bool,
) -> std::io::Result<()> {
    loop {
        let request = agent_frame(&mut remote).await?;
        let message = &request[4..];
        let allowed = matches!(message, [11 | 13, ..])
            || (bound && message.starts_with(crate::auth::SESSION_BIND));
        if allowed {
            agent.write_all(&request).await?;
            agent.flush().await?;
            let response = agent_frame(&mut agent).await?;
            remote.write_all(&response).await?;
        } else {
            remote.write_all(&[0, 0, 0, 1, 5]).await?;
        }
        remote.flush().await?;
    }
}
