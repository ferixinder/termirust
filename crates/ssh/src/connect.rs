use std::sync::{Arc, OnceLock};
use std::time::Duration;

use russh::client::{self, ChannelOpenHandle, DisconnectReason, Handle, RekeyServerKey};
use russh::keys::agent::AgentSessionBinding;
use russh::keys::{Algorithm, HashAlg, PublicKeyOrCertificate};
use russh::{Channel, cipher, kex, mac};
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use crate::auth::{authenticate, open_agent};
use crate::forward::Routes;
use crate::known_hosts;
use crate::runtime::{deadline, run};
use crate::{
    Error, Hop, HostKeyPrompt, HostKeyStatus, KnownHosts, Peer, Progress, Prompter, Target, proxy,
};

/// An authenticated, multiplexed SSH transport. Clones and live channels keep
/// the transport and its jump hosts alive.
#[derive(Clone)]
pub struct Connection(pub(crate) Arc<Inner>);

pub(crate) struct Inner {
    pub(crate) link: Link,
    jumps: Vec<Link>,
    pub(crate) environment: Vec<(String, String)>,
    pub(crate) agent_forwarding: bool,
    pub(crate) timeout: Duration,
}

pub(crate) struct Link {
    pub(crate) handle: Arc<Handle<Handler>>,
    pub(crate) closed: watch::Receiver<Option<Error>>,
    pub(crate) routes: Arc<Routes>,
    pub(crate) agent_shells: Arc<watch::Sender<usize>>,
    pub(crate) stop: watch::Sender<()>,
}

impl Connection {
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
            } else {
                proxy::open(proxy.take(), &hop.endpoint).await
            }
        })
        .await?;
        let config = configuration(&hop, target.keepalive, known_hosts.as_ref());
        let mut link = establish(
            stream,
            config,
            peer.clone(),
            known_hosts.clone(),
            prompter.clone(),
            timeout.saturating_sub(start.elapsed()),
        )
        .await?;
        report(&progress, Progress::Authenticating(peer.clone()));
        let handle = Arc::get_mut(&mut link.handle).ok_or(Error::Protocol)?;
        tokio::select! {
            biased;
            reply = authenticate(handle, &peer, hop.auth, hop.legacy_algorithms, prompter.as_ref(), timeout) => reply?,
            reason = wait_closed(link.closed.clone()) => return Err(reason),
        }
        report(&progress, Progress::Connected(peer));
        links.push(link);
    }
    let link = links.pop().ok_or(Error::Protocol)?;
    Ok(Connection(Arc::new(Inner {
        link,
        jumps: links,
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

const SSH_RSA: Algorithm = Algorithm::Rsa { hash: None };

fn configuration(hop: &Hop, keepalive: Option<Duration>, known: &dyn KnownHosts) -> client::Config {
    let mut config = client::Config::default();
    config.window_size = 256 * 1024;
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
    mut stream: proxy::Stream,
    config: client::Config,
    peer: Peer,
    known_hosts: Arc<dyn KnownHosts>,
    prompter: Arc<dyn Prompter>,
    timeout: Duration,
) -> Result<Link, Error> {
    let (stop, mut stopped) = watch::channel(());
    let (socket, mut bridge) = tokio::io::duplex(32 * 1024);
    let (closed_tx, closed) = watch::channel(None);
    let (prompt_started, prompt_notice) = oneshot::channel();
    let routes = Arc::new(Routes::default());
    let agent_shells = Arc::new(watch::channel(0).0);
    let binding = Arc::new(OnceLock::new());
    let handler = Handler {
        peer,
        known_hosts,
        prompter,
        closed: closed_tx,
        stopped: stopped.clone(),
        prompt_started: Some(prompt_started),
        routes: routes.clone(),
        agent_shells: agent_shells.clone(),
        binding: binding.clone(),
    };
    tokio::spawn(async move {
        tokio::select! {
            _ = stopped.changed() => {},
            _ = tokio::io::copy_bidirectional(&mut bridge, &mut stream) => {},
        }
    });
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
        handle: Arc::new(handle),
        closed,
        routes,
        agent_shells,
        stop,
    })
}

pub(crate) struct Handler {
    peer: Peer,
    known_hosts: Arc<dyn KnownHosts>,
    prompter: Arc<dyn Prompter>,
    closed: watch::Sender<Option<Error>>,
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
        if status == HostKeyStatus::Known || previous == Some(presented) {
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
        let binding = self.binding.clone();
        let mut stopped = self.stopped.clone();
        let mut shells = self.agent_shells.subscribe();
        tokio::spawn(async move {
            let relay = async {
                let Ok(mut agent) = deadline(Duration::from_secs(5), open_agent()).await else {
                    return;
                };
                if let Some(binding) = binding.get() {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        agent.bind_session(binding, true),
                    )
                    .await;
                }
                reply.accept().await;
                let _ = tokio::io::copy_bidirectional(
                    &mut channel.into_stream(),
                    &mut agent.into_inner(),
                )
                .await;
            };
            tokio::select! {
                biased;
                _ = shells.wait_for(|count| *count == 0) => {},
                _ = stopped.changed() => {},
                _ = relay => {},
            }
        });
        Ok(())
    }
}
