use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::keys::ssh_key::{LineEnding, certificate};
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PublicKey};
use russh::server::{self, Auth as ServerAuth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId, MethodSet, Pty};
use termirust_terminal::{Backend, TermSize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

use super::*;
use crate::runtime::{AbortOnDrop, run};

const USER: &str = "test-user";
const PASSWORD: &str = "test-password";
const BIND: &str = "127.0.0.1:0";
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

fn key(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), algorithm).expect("test key")
}

fn endpoint(address: SocketAddr) -> Endpoint {
    Endpoint {
        host: address.ip().to_string(),
        port: address.port(),
    }
}

fn bind() -> SocketAddr {
    BIND.parse().expect("loopback address")
}

fn secret(value: &str) -> Secret {
    Secret::new(value.to_owned())
}

fn key_auth(key: &PrivateKey, passphrase: Option<&str>, cert: Option<String>) -> Auth {
    Auth::Key {
        private_key: secret(&key.to_openssh(LineEnding::LF).expect("private key PEM")),
        passphrase: passphrase.map(secret),
        certificate: cert,
    }
}

fn password() -> Auth {
    Auth::Password(Some(secret(PASSWORD)))
}

fn target(address: SocketAddr, auth: Auth) -> Target {
    Target::new(Hop {
        endpoint: endpoint(address),
        username: USER.to_owned(),
        auth: vec![auth],
        legacy_algorithms: false,
    })
}

struct Prompts {
    accept: bool,
    statuses: Mutex<Vec<(usize, HostKeyStatus)>>,
    passphrase: Option<&'static str>,
    interactive: AtomicUsize,
    delay: Duration,
}

impl Prompts {
    fn new(accept: bool) -> Arc<Self> {
        Arc::new(Self {
            accept,
            statuses: Mutex::default(),
            passphrase: Some(PASSWORD),
            interactive: AtomicUsize::new(0),
            delay: Duration::ZERO,
        })
    }
}

impl Prompter for Prompts {
    fn verify_host_key(&self, prompt: HostKeyPrompt) -> PromptFuture<'_, bool> {
        assert!(prompt.fingerprint.starts_with("SHA256:"));
        assert!(prompt.openssh_key.starts_with(&prompt.key_type));
        self.statuses
            .lock()
            .expect("prompts")
            .push((prompt.peer.hop_index, prompt.status));
        Box::pin(async { self.accept })
    }

    fn password(&self, _: Peer) -> PromptFuture<'_, Option<Secret>> {
        Box::pin(async { Some(secret(PASSWORD)) })
    }

    fn key_passphrase(&self, _: Peer) -> PromptFuture<'_, Option<Secret>> {
        Box::pin(async { self.passphrase.map(secret) })
    }

    fn keyboard_interactive(
        &self,
        prompt: InteractivePrompt,
    ) -> PromptFuture<'_, Option<Vec<Secret>>> {
        assert_eq!(prompt.name, "test challenge");
        assert_eq!(prompt.instructions, "two\nfields");
        assert_eq!(prompt.questions.len(), 2);
        assert_eq!(prompt.questions[0].text, "Password");
        assert_eq!(prompt.questions[1].text, "ü".repeat(512));
        assert!(!prompt.questions[0].echo);
        assert!(prompt.questions[1].echo);
        self.interactive.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            tokio::time::sleep(self.delay).await;
            Some(vec![secret(PASSWORD), secret(USER)])
        })
    }
}

#[derive(Default)]
struct ServerState {
    open_to_all: bool,
    auth_attempts: AtomicUsize,
    disconnect_auth: bool,
    challenge_size: Option<usize>,
    challenge_delay: Duration,
    end_session: bool,
    auth_key: Option<PublicKey>,
    rsa_hash: Option<HashAlg>,
    ca: Option<PublicKey>,
    cols: AtomicUsize,
    flood: bool,
    sent: AtomicUsize,
    closed_channels: AtomicUsize,
}

struct TestServer {
    address: SocketAddr,
    key: PublicKey,
    state: Arc<ServerState>,
    _task: AbortOnDrop,
}

impl TestServer {
    async fn start(state: ServerState, methods: &[MethodKind]) -> Self {
        let key = key(Algorithm::Ed25519);
        Self::start_keys(state, methods, vec![key]).await
    }

    async fn start_keys(state: ServerState, methods: &[MethodKind], keys: Vec<PrivateKey>) -> Self {
        let key = keys[0].public_key().clone();
        let mut config = server::Config::default();
        config.keys = keys;
        config.auth_rejection_time = Duration::ZERO;
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        config.methods = MethodSet::from(methods);
        if let Some(expected) = state.rsa_hash {
            config.preferred.key.to_mut().retain(|algorithm| {
                !matches!(algorithm, Algorithm::Rsa { hash } if *hash != Some(expected))
            });
        }
        let state = Arc::new(state);
        let handler_state = state.clone();
        let listener = TcpListener::bind(BIND).await.expect("SSH listener");
        let address = listener.local_addr().expect("SSH address");
        let task = tokio::spawn(async move {
            let mut children = tokio::task::JoinSet::new();
            let config = Arc::new(config);
            loop {
                tokio::select! {
                    Ok((socket, _)) = listener.accept() => {
                        let handler = ServerHandler {
                            state: handler_state.clone(), forwards: HashMap::new(), sessions: HashSet::new(),
                        };
                        let config = config.clone();
                        children.spawn(async move {
                            if let Ok((_handle, session)) = server::start_stream(config, socket, handler).await {
                                let _ = session.await;
                            }
                        });
                    }
                    _ = children.join_next(), if !children.is_empty() => {},
                }
            }
        });
        Self {
            address,
            key,
            state,
            _task: AbortOnDrop(task.abort_handle()),
        }
    }

    fn record(&self, revoked: bool) -> KnownHost {
        let host = format!("[{}]:{}", self.address.ip(), self.address.port());
        KnownHost::new(&host, self.key.clone(), revoked).expect("known host")
    }
}

struct ServerHandler {
    state: Arc<ServerState>,
    forwards: HashMap<(String, u32), AbortOnDrop>,
    sessions: HashSet<ChannelId>,
}

impl server::Handler for ServerHandler {
    type Error = russh::Error;

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(Some(format!("\x1b[31mHello\u{202e}\n{}", "b".repeat(5000))))
    }

    async fn auth_none(&mut self, _: &str) -> Result<ServerAuth, Self::Error> {
        if self.state.disconnect_auth {
            return Err(russh::Error::Disconnect);
        }
        self.state.auth_attempts.fetch_add(1, Ordering::Relaxed);
        if self.state.open_to_all {
            return Ok(ServerAuth::Accept);
        }
        Ok(ServerAuth::reject())
    }

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<ServerAuth, Self::Error> {
        self.state.auth_attempts.fetch_add(1, Ordering::Relaxed);
        Ok(if user == USER && password == PASSWORD {
            ServerAuth::Accept
        } else {
            ServerAuth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        verified: server::VerifiedPublicKey<'_>,
    ) -> Result<ServerAuth, Self::Error> {
        let accepted = user == USER
            && self.state.auth_key.as_ref() == Some(verified.public_key)
            && self
                .state
                .rsa_hash
                .is_none_or(|hash| *verified.algorithm == Algorithm::Rsa { hash: Some(hash) });
        Ok(if accepted {
            ServerAuth::Accept
        } else {
            ServerAuth::reject()
        })
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        cert: &Certificate,
    ) -> Result<ServerAuth, Self::Error> {
        let trusted = self
            .state
            .ca
            .as_ref()
            .is_some_and(|ca| cert.validate(&[ca.fingerprint(HashAlg::Sha256)]).is_ok());
        let accepted = trusted
            && cert
                .valid_principals()
                .iter()
                .any(|principal| principal == user);
        Ok(if accepted {
            ServerAuth::Accept
        } else {
            ServerAuth::reject()
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<ServerAuth, Self::Error> {
        if let Some(count) = self.state.challenge_size {
            tokio::time::sleep(self.state.challenge_delay).await;
            return Ok(ServerAuth::Partial {
                name: Cow::Borrowed("repeat"),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(vec![(Cow::Borrowed("answer"), false); count]),
            });
        }
        let Some(mut response) = response else {
            return Ok(ServerAuth::Partial {
                name: Cow::Borrowed("\x1b[31mtest\x1b[0m \u{61c}challenge\u{200f}\n"),
                instructions: Cow::Borrowed("two\r\n\u{2066}fields\u{2069}\x7f"),
                prompts: Cow::Owned(vec![
                    (
                        Cow::Borrowed("\x1b]0;secret\x07Pass\u{9b}32mword\u{202e}"),
                        false,
                    ),
                    (Cow::Owned("ü".repeat(800)), true),
                ]),
            });
        };
        let accepted = user == USER
            && response
                .next()
                .is_some_and(|answer| answer == PASSWORD.as_bytes())
            && response
                .next()
                .is_some_and(|answer| answer == USER.as_bytes());
        Ok(if accepted {
            ServerAuth::Accept
        } else {
            ServerAuth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.sessions.insert(channel.id());
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        let Ok(port) = u16::try_from(port) else {
            return Ok(());
        };
        let Ok(mut socket) = TcpStream::connect((host, port)).await else {
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut socket, &mut channel.into_stream()).await;
        });
        Ok(())
    }

    async fn channel_close(&mut self, id: ChannelId, _: &mut Session) -> Result<(), Self::Error> {
        self.sessions.remove(&id);
        self.state.closed_channels.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        term: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        assert_eq!(term, "xterm-256color");
        session.channel_success(id)
    }

    async fn window_change_request(
        &mut self,
        _: ChannelId,
        cols: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.cols.store(cols as usize, Ordering::Relaxed);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        if self.state.end_session {
            for _ in 0..4 {
                session.data(id, b"tail".as_slice())?;
                session.extended_data(id, 1, b"tail".as_slice())?;
            }
            session.exit_status_request(id, 23)?;
            session.eof(id)?;
            session.close(id)?;
            return session.disconnect(russh::Disconnect::ByApplication, "", "");
        }
        if self.state.flood {
            let handle = session.handle();
            let state = self.state.clone();
            tokio::spawn(async move {
                for _ in 0..2048 {
                    if handle.data(id, vec![b'x'; 8192]).await.is_err() {
                        break;
                    }
                    state.sent.fetch_add(8192, Ordering::Relaxed);
                }
            });
        }
        Ok(())
    }

    async fn data(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.sessions.contains(&id) {
            return Ok(());
        }
        session.data(id, data.to_vec())?;
        if data == b"exit" {
            session.exit_status_request(id, 7)?;
            session.eof(id)?;
            session.close(id)?;
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        session.data(id, command.to_vec())?;
        session.extended_data(id, 1, b"stderr".as_slice())?;
        session.exit_status_request(id, 13)?;
        session.close(id)?;
        if self.state.end_session {
            session.disconnect(russh::Disconnect::ByApplication, "", "")?;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        assert_eq!(name, "sftp");
        session.channel_success(id)
    }

    async fn tcpip_forward(
        &mut self,
        host: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let requested = u16::try_from(*port).expect("port");
        let listener = TcpListener::bind((host, requested))
            .await
            .expect("remote listener");
        *port = u32::from(listener.local_addr().expect("remote address").port());
        let handle = session.handle();
        let listen_host = host.to_owned();
        let (key, port) = ((listen_host.clone(), *port), *port);
        let task = tokio::spawn(async move {
            while let Ok((mut socket, origin)) = listener.accept().await {
                let Ok(channel) = handle
                    .channel_open_forwarded_tcpip(
                        listen_host.clone(),
                        port,
                        origin.ip().to_string(),
                        u32::from(origin.port()),
                    )
                    .await
                else {
                    continue;
                };
                tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut socket, &mut channel.into_stream())
                        .await;
                });
            }
        });
        self.forwards.insert(key, AbortOnDrop(task.abort_handle()));
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        host: &str,
        port: u32,
        _: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(self.forwards.remove(&(host.to_owned(), port)).is_some())
    }
}

async fn login(server: &TestServer, auth: Auth) -> Result<Connection, Error> {
    connect(
        target(server.address, auth),
        Arc::new(vec![server.record(false)]),
        Prompts::new(false),
        None,
    )
    .await
}

#[tokio::test]
async fn password_and_remaining_methods() {
    let server = TestServer::start(
        ServerState::default(),
        &[MethodKind::Password, MethodKind::KeyboardInteractive],
    )
    .await;
    login(&server, Auth::Password(None))
        .await
        .expect("password prompt");
    let error = login(&server, Auth::Password(Some(secret("wrong"))))
        .await
        .err();
    assert!(
        matches!(
            &error,
            Some(Error::AuthFailed { remaining }) if remaining == &[MethodKind::KeyboardInteractive]
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn verification_does_not_fall_back_to_password() {
    let accepted = key(Algorithm::Ed25519);
    let state = ServerState {
        auth_key: Some(accepted.public_key().clone()),
        ..Default::default()
    };
    let server = TestServer::start(state, &[MethodKind::PublicKey, MethodKind::Password]).await;
    login(&server, password()).await.expect("current login");
    let other = key(Algorithm::Ed25519);
    assert!(matches!(
        login(&server, key_auth(&other, None, None)).await,
        Err(Error::AuthFailed { .. })
    ));
    login(&server, key_auth(&accepted, None, None))
        .await
        .expect("verified");
}

#[tokio::test]
async fn an_open_server_proves_nothing_about_a_key() {
    let state = ServerState {
        open_to_all: true,
        ..Default::default()
    };
    let server = TestServer::start(state, &[MethodKind::PublicKey]).await;
    let any = key(Algorithm::Ed25519);
    // Such servers exist, and connecting to them has to keep working.
    login(&server, key_auth(&any, None, None))
        .await
        .expect("open server");
    let mut target = target(server.address, key_auth(&any, None, None));
    target.require_credential = true;
    let known = Arc::new(vec![server.record(false)]);
    let result = connect(target, known, Prompts::new(false), None).await;
    assert!(matches!(result, Err(Error::AuthFailed { .. })));
}

#[tokio::test]
async fn public_keys_with_ed25519_and_rsa_sha2() {
    let ed25519 = key(Algorithm::Ed25519);
    let rsa = key(Algorithm::Rsa { hash: None });
    for (key, rsa_hash) in [
        (&ed25519, None),
        (&rsa, Some(HashAlg::Sha256)),
        (&rsa, Some(HashAlg::Sha512)),
    ] {
        let state = ServerState {
            auth_key: Some(key.public_key().clone()),
            rsa_hash,
            ..Default::default()
        };
        let server = TestServer::start(state, &[MethodKind::PublicKey]).await;
        login(&server, key_auth(key, None, None))
            .await
            .expect("public key accepted");
    }
}

#[tokio::test]
async fn encrypted_key_and_wrong_passphrase() {
    let key = key(Algorithm::Ed25519);
    let state = ServerState {
        auth_key: Some(key.public_key().clone()),
        ..Default::default()
    };
    let encrypted = key
        .encrypt(&mut rand::rng(), PASSWORD)
        .expect("encrypted key");
    let server = TestServer::start(state, &[MethodKind::PublicKey]).await;
    assert!(matches!(
        login(&server, key_auth(&encrypted, Some("wrong"), None)).await,
        Err(Error::WrongPassphrase)
    ));
    login(&server, key_auth(&encrypted, Some(PASSWORD), None))
        .await
        .expect("saved passphrase");
    login(&server, key_auth(&encrypted, None, None))
        .await
        .expect("prompted passphrase");
}

/// The public test key of the ssh-key crate, written by puttygen with CRLF line ends.
#[tokio::test]
async fn putty_keys() {
    let public = "AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
    let key = PublicKey::from_openssh(&format!("ssh-ed25519 {public}")).expect("public key");
    let plain = "PuTTY-User-Key-File-3: ssh-ed25519
Encryption: none
Comment: user@example.com
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XF
Sqti
Private-Lines: 1
AAAAILYGwiLRDBba4WxwpNRRc0cuxhfgXGVpINJuVsCPtZHt
Private-MAC: 94140d0344fad6aa1bf7b71e9c93db11ccac8a232f8a51e11c024869d608c82d
";
    let encrypted = "PuTTY-User-Key-File-3: ssh-ed25519
Encryption: aes256-cbc
Comment: user@example.com
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XF
Sqti
Key-Derivation: Argon2id
Argon2-Memory: 8192
Argon2-Passes: 34
Argon2-Parallelism: 1
Argon2-Salt: 63d1d43f7bf7700720496646a2f5ec17
Private-Lines: 1
DyWtExZ3dxFutnb12tIwXBC6kWdozrvP+r6faHKBGDb4+qEar9XBiC0BmGySMHUi
Private-MAC: 52fd00d4ef47ebc506e4e709486c0c6bc0606e24fe2c6cb1b3d168f4da238a66
";
    let server = TestServer::start(
        ServerState {
            auth_key: Some(key),
            ..ServerState::default()
        },
        &[MethodKind::PublicKey],
    )
    .await;
    let auth = |text: &str, passphrase: Option<&str>| Auth::Key {
        private_key: Secret::new(text.replace('\n', "\r\n")),
        passphrase: passphrase.map(secret),
        certificate: None,
    };
    login(&server, auth(plain, None)).await.expect("plain key");
    login(&server, auth(encrypted, Some("123")))
        .await
        .expect("encrypted key");
    // Asks for the passphrase, and gets a wrong one.
    let wrong = login(&server, auth(encrypted, None)).await;
    assert_eq!(wrong.err(), Some(Error::WrongPassphrase));
}

#[tokio::test]
async fn openssh_user_certificate() {
    let ca = key(Algorithm::Ed25519);
    let key = key(Algorithm::Ed25519);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let mut cert = certificate::Builder::new(
        vec![1; 32],
        key.public_key().key_data().clone(),
        now - 60,
        now + 600,
    )
    .expect("builder");
    cert.valid_principal(USER).expect("principal");
    let cert = cert
        .sign(&ca)
        .expect("certificate")
        .to_openssh()
        .expect("encode certificate");
    let state = ServerState {
        ca: Some(ca.public_key().clone()),
        ..Default::default()
    };
    let server = TestServer::start(state, &[MethodKind::PublicKey]).await;
    login(&server, key_auth(&key, None, Some(cert)))
        .await
        .expect("certificate accepted");
}

#[tokio::test]
async fn keyboard_interactive_echo_flags() {
    let server =
        TestServer::start(ServerState::default(), &[MethodKind::KeyboardInteractive]).await;
    let mut prompts = Prompts::new(false);
    Arc::get_mut(&mut prompts).expect("unique prompts").delay = Duration::from_millis(1200);
    let mut config = target(server.address, Auth::KeyboardInteractive);
    config.connect_timeout = Duration::from_secs(1);
    let (progress, events) = async_channel::unbounded();
    let _connection = connect(
        config,
        Arc::new(vec![server.record(false)]),
        prompts.clone(),
        Some(progress),
    )
    .await
    .expect("keyboard-interactive accepted");
    let banner = std::iter::from_fn(|| events.try_recv().ok()).find_map(|event| match event {
        Progress::Banner(peer, text) if peer.is_destination => Some(text),
        _ => None,
    });
    assert_eq!(banner, Some(format!("Hello\n{}", "b".repeat(4090))));
    assert_eq!(prompts.interactive.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn interactive_bounds_empty_rounds_prompt_count_and_total_wait() {
    for (size, delay, error) in [
        (0, 0, Error::Protocol),
        (33, 0, Error::Protocol),
        (0, 150, Error::Timeout),
    ] {
        let state = ServerState {
            challenge_size: Some(size),
            challenge_delay: Duration::from_millis(delay),
            ..Default::default()
        };
        let server = TestServer::start(state, &[MethodKind::KeyboardInteractive]).await;
        let mut config = target(server.address, Auth::KeyboardInteractive);
        config.connect_timeout = Duration::from_secs(1);
        let result = tokio::time::timeout(
            TEST_TIMEOUT,
            connect(
                config,
                Arc::new(vec![server.record(false)]),
                Prompts::new(false),
                None,
            ),
        )
        .await
        .expect("bounded challenge");
        assert_eq!(result.err(), Some(error));
    }
}

#[tokio::test]
async fn disconnect_during_auth_is_not_a_password_failure() {
    let state = ServerState {
        disconnect_auth: true,
        ..Default::default()
    };
    let server = TestServer::start(state, &[MethodKind::Password]).await;
    assert_eq!(
        login(&server, password()).await.err(),
        Some(Error::Disconnected)
    );
    assert_eq!(Error::from(russh::Error::RecvError), Error::Disconnected);
}

#[tokio::test]
async fn host_key_trust_and_revocation_before_any_credentials() {
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let bad_key = key(Algorithm::Ed25519);
    let changed = KnownHost::new(
        &format!("[{}]:{}", server.address.ip(), server.address.port()),
        bad_key.public_key().clone(),
        false,
    )
    .expect("changed record");
    for (records, expected) in [
        (vec![], vec![(0, HostKeyStatus::Unknown)]),
        (
            vec![changed.clone()],
            vec![(
                0,
                HostKeyStatus::Changed {
                    known_fingerprints: vec![
                        bad_key
                            .public_key()
                            .fingerprint(HashAlg::Sha256)
                            .to_string(),
                    ],
                },
            )],
        ),
        (vec![server.record(false), server.record(true)], vec![]),
    ] {
        let prompts = Prompts::new(false);
        let result = connect(
            target(server.address, password()),
            Arc::new(records),
            prompts.clone(),
            None,
        )
        .await;
        assert!(matches!(result, Err(Error::HostKeyRejected)));
        assert_eq!(*prompts.statuses.lock().expect("statuses"), expected);
    }
    assert_eq!(server.state.auth_attempts.load(Ordering::Relaxed), 0);
    let prompts = Prompts::new(true);
    connect(
        target(server.address, password()),
        Arc::new(vec![changed]),
        prompts,
        None,
    )
    .await
    .expect("explicit changed acceptance");
}

#[tokio::test]
async fn rekey_checks_current_revocation_and_replacement() {
    struct Vault(Mutex<Vec<KnownHost>>);
    impl KnownHosts for Vault {
        fn entries(&self, _: &Endpoint) -> Vec<KnownHost> {
            self.0.lock().expect("vault").clone()
        }
    }
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    for revoked in [false, true] {
        let vault = Arc::new(Vault(Mutex::new(vec![server.record(false)])));
        let connection = connect(
            target(server.address, password()),
            vault.clone(),
            Prompts::new(false),
            None,
        )
        .await
        .expect("connection");
        let mut replacement = server.record(revoked);
        if !revoked {
            replacement.key = key(Algorithm::Ed25519).public_key().clone();
        }
        *vault.0.lock().expect("vault") = vec![replacement];
        let handle = connection.0.link.handle.clone();
        run(async move { Ok(handle.rekey_soon().await?) })
            .await
            .expect("rekey");
        assert_eq!(
            tokio::time::timeout(TEST_TIMEOUT, connection.closed())
                .await
                .expect("closure"),
            Error::HostKeyRejected
        );
    }
}

#[tokio::test]
async fn jump_hosts_check_both_keys_and_relay() {
    let jump = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let final_host = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let mut config = target(final_host.address, password());
    config
        .jumps
        .push(target(jump.address, password()).destination);
    let prompts = Prompts::new(true);
    let connection = connect(
        config,
        Arc::new(Vec::<KnownHost>::new()),
        prompts.clone(),
        None,
    )
    .await
    .expect("jump");
    assert_eq!(
        *prompts.statuses.lock().expect("prompts"),
        vec![(0, HostKeyStatus::Unknown), (1, HostKeyStatus::Unknown)]
    );
    assert_eq!(connection.direct_peer(), None);
    let output = connection
        .exec("via jump", 64)
        .await
        .expect("exec through jump");
    assert_eq!(output.stdout, b"via jump");
    let clone = connection.clone();
    let forward = clone.forward_dynamic(bind()).await.expect("listener");
    let events = forward.events();
    connection.disconnect().await.expect("disconnect");
    assert_eq!(clone.closed().await, Error::Disconnected);
    tokio::time::timeout(TEST_TIMEOUT, async {
        while events.recv().await.expect("listener event") != ForwardEvent::Stopped {}
    })
    .await
    .expect("listener stopped");
    assert!(TcpStream::connect(forward.address()).await.is_err());
}

#[test]
fn openssh_patterns_hashes_and_revoked_markers() {
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let glob: KnownHost = format!("*.example,!bad.example,?x.test {KEY} comment")
        .parse()
        .expect("OpenSSH pattern");
    let hashed: KnownHost =
        format!("|1|AAECAwQFBgcICQoLDA0ODxAREhM=|/iIk3xXncyJA1RFYnllh7IWeZBo= {KEY}")
            .parse()
            .expect("OpenSSH hash");
    let mixed: KnownHost = format!("\u{feff}@RevOked [cache.example]:2222 {KEY}")
        .parse()
        .expect("mixed case");
    assert!(mixed.revoked);
    let revoked: KnownHost = format!("@revoked [cache.example]:2222 {KEY}")
        .parse()
        .expect("OpenSSH marker");
    for (host, port, expected) in [
        ("CACHE.example", 22, true),
        ("bad.example", 22, false),
        ("ax.test", 22, true),
        ("abx.test", 22, false),
        ("cache.example", 2222, false),
    ] {
        assert_eq!(
            glob.matches(&Endpoint {
                host: host.to_owned(),
                port
            }),
            expected
        );
    }
    let endpoint = Endpoint {
        host: "cache.example".to_owned(),
        port: 2222,
    };
    let default_port = Endpoint {
        host: "bad.example".to_owned(),
        port: 22,
    };
    let negated: KnownHost = format!("*,!bad.example {KEY}").parse().expect("negation");
    assert!(!negated.matches(&default_port));
    assert!(hashed.matches(&endpoint));
    assert!(!hashed.matches(&Endpoint {
        host: endpoint.host.clone(),
        port: 22
    }));
    let key = hashed.key.clone();
    assert_eq!(
        check_host_key(&[hashed, revoked], &endpoint, &key),
        HostKeyStatus::Revoked
    );
}

#[tokio::test]
async fn prefers_known_host_key_algorithm() {
    let rsa = key(Algorithm::Rsa { hash: None });
    let ed25519 = key(Algorithm::Ed25519);
    let server = TestServer::start_keys(
        ServerState::default(),
        &[MethodKind::Password],
        vec![rsa, ed25519],
    )
    .await;
    login(&server, password())
        .await
        .expect("selected pinned RSA host key");
}

async fn relay_socket(mut a: TcpStream, mut b: TcpStream) {
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
}

#[tokio::test]
async fn socks5_proxy_with_remote_dns_and_credentials() {
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let listener = TcpListener::bind(BIND).await.expect("proxy listener");
    let address = listener.local_addr().expect("proxy address");
    let server_address = server.address;
    let proxy = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("proxy accept");
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.expect("greeting");
        assert_eq!(greeting, [5, 1, 2]);
        socket.write_all(&[5, 2]).await.expect("method");
        let mut auth = [0; 8];
        socket.read_exact(&mut auth).await.expect("credentials");
        assert_eq!(auth, *b"\x01\x03usr\x02pw");
        socket.write_all(&[1, 0]).await.expect("auth success");
        let mut request = [0; 4];
        socket
            .read_exact(&mut request)
            .await
            .expect("connect request");
        assert_eq!(request, [5, 1, 0, 3]);
        let destination = crate::proxy::read_socks_address(&mut socket, 3)
            .await
            .expect("domain");
        assert_eq!(destination.host, "ssh.test.invalid");
        assert_eq!(destination.port, server_address.port());
        let upstream = TcpStream::connect(server_address).await.expect("upstream");
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .expect("success");
        relay_socket(socket, upstream).await;
    });
    let _proxy = AbortOnDrop(proxy.abort_handle());
    let mut config = target(server.address, password());
    config.destination.endpoint.host = "ssh.test.invalid".to_owned();
    config.proxy = Some(Proxy::Socks5 {
        endpoint: endpoint(address),
        credentials: Some(ProxyCredentials {
            username: secret("usr"),
            password: secret("pw"),
        }),
    });
    connect(
        config,
        Arc::new(Vec::<KnownHost>::new()),
        Prompts::new(true),
        None,
    )
    .await
    .expect("SOCKS5 connected");
}

#[tokio::test]
async fn http_connect_proxy_with_basic_auth_and_inline_banner() {
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let listener = TcpListener::bind(BIND).await.expect("proxy listener");
    let address = listener.local_addr().expect("proxy address");
    let server_address = server.address;
    let proxy = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("proxy accept");
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.expect("request"));
        }
        let request = String::from_utf8(request).expect("ASCII");
        assert!(request.starts_with(&format!("CONNECT {server_address} HTTP/1.1\r\n")));
        assert!(request.contains("Proxy-Authorization: Basic dXNyOnB3\r\n"));
        let mut upstream = TcpStream::connect(server_address).await.expect("upstream");
        let mut reply = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
        while !reply.ends_with(b"\r\nSSH-2.0-") {
            reply.push(upstream.read_u8().await.expect("server banner"));
        }
        socket
            .write_all(&reply)
            .await
            .expect("success and SSH banner prefix");
        relay_socket(socket, upstream).await;
    });
    let _proxy = AbortOnDrop(proxy.abort_handle());
    let mut config = target(server.address, password());
    config.proxy = Some(Proxy::HttpConnect {
        endpoint: endpoint(address),
        credentials: Some(ProxyCredentials {
            username: secret("usr"),
            password: secret("pw"),
        }),
    });
    connect(
        config,
        Arc::new(vec![server.record(false)]),
        Prompts::new(false),
        None,
    )
    .await
    .expect("HTTP CONNECT connected");
}

#[tokio::test]
async fn shell_echo_resize_exit_and_closed_writer() {
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let connection = login(&server, password()).await.expect("connection");
    let (
        Backend {
            mut reader,
            mut writer,
            resize,
        },
        status,
    ) = connection
        .open_shell(TermSize::default())
        .await
        .expect("shell");
    resize(TermSize {
        columns: 123,
        ..TermSize::default()
    });
    eventually(|| server.state.cols.load(Ordering::Relaxed) == 123).await;
    let echo = tokio::task::spawn_blocking(move || {
        writer.write_all(b"exit").expect("shell input");
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).expect("shell output");
        assert_eq!(
            writer.write(b"after exit").expect_err("broken pipe").kind(),
            std::io::ErrorKind::BrokenPipe
        );
        bytes
    });
    assert_eq!(
        tokio::time::timeout(TEST_TIMEOUT, status)
            .await
            .expect("exit"),
        Some(7)
    );
    assert_eq!(
        tokio::time::timeout(TEST_TIMEOUT, echo)
            .await
            .expect("echo")
            .expect("worker"),
        b"exit"
    );
    drop(resize);
}

#[tokio::test]
async fn exec_limits_and_sftp_stream() {
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let connection = login(&server, password()).await.expect("connection");
    assert_eq!(connection.direct_peer(), Some(server.address));
    let output = connection.exec("stdout", 12).await.expect("exec");
    assert_eq!(output.stdout, b"stdout");
    assert_eq!(output.stderr, b"stderr");
    assert_eq!(output.exit_status, Some(13));
    assert!(matches!(
        connection.exec("stdout", 11).await,
        Err(Error::OutputLimit)
    ));
    let mut stream = connection.open_sftp_stream().await.expect("subsystem");
    stream.write_all(b"sftp bytes").await.expect("write");
    let mut bytes = [0; 10];
    stream.read_exact(&mut bytes).await.expect("read");
    assert_eq!(&bytes, b"sftp bytes");
    std::thread::spawn(move || drop(stream))
        .join()
        .expect("drop without a Tokio runtime");
}

async fn eventually(mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(TEST_TIMEOUT, async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("condition met before deadline");
}

#[tokio::test]
async fn unread_shell_flood_stops_at_the_window() {
    let state = ServerState {
        flood: true,
        ..Default::default()
    };
    let server = TestServer::start(state, &[MethodKind::Password]).await;
    let connection = login(&server, password()).await.expect("connection");
    let (backend, status) = connection
        .open_shell(TermSize::default())
        .await
        .expect("shell");
    eventually(|| server.state.sent.load(Ordering::Relaxed) >= 256 * 1024).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(server.state.sent.load(Ordering::Relaxed) < 512 * 1024);
    drop(backend.resize);
    assert_eq!(
        tokio::time::timeout(TEST_TIMEOUT, status)
            .await
            .expect("exit"),
        None
    );
    eventually(|| server.state.closed_channels.load(Ordering::Relaxed) == 1).await;
}

#[tokio::test]
async fn failed_writes_do_not_cut_off_received_data() {
    let (writer, broken) = tokio::io::duplex(16);
    drop(broken);
    let (reader, mut peer) = tokio::io::duplex(16);
    let (mut session, socket) = tokio::io::duplex(16);
    let (_stop, stopped) = watch::channel(());
    let (_closed, closed) = watch::channel(None);
    let bridge = tokio::spawn(crate::connect::bridge(
        Box::new(tokio::io::join(reader, writer)),
        socket,
        stopped,
        closed,
    ));
    tokio::time::timeout(TEST_TIMEOUT, async {
        // More than the pipe holds, so this ends after the failed write.
        session.write_all(&[0; 64]).await.expect("still drained");
        peer.write_all(b"last").await.expect("peer data");
        let mut bytes = [0; 4];
        session.read_exact(&mut bytes).await.expect("delivered");
        assert_eq!(&bytes, b"last");
        session.shutdown().await.expect("shutdown");
        bridge.await.expect("bridge ended");
    })
    .await
    .expect("bridge kept running");
}

#[tokio::test]
async fn received_data_never_waits_for_russh() {
    const SENT: usize = 1024 * 1024;
    let (stream, mut peer) = tokio::io::duplex(16);
    let (mut session, socket) = tokio::io::duplex(16);
    let (_stop, stopped) = watch::channel(());
    let (_closed, closed) = watch::channel(None);
    tokio::spawn(crate::connect::bridge(
        Box::new(stream),
        socket,
        stopped,
        closed,
    ));
    tokio::time::timeout(TEST_TIMEOUT, async {
        // Nobody reads from the session yet.
        let sent: Vec<_> = (0..SENT).map(|i| (i % 251) as u8).collect();
        peer.write_all(&sent).await.expect("taken");
        peer.shutdown().await.expect("shutdown");
        let mut received = Vec::new();
        session.read_to_end(&mut received).await.expect("received");
        assert!(received == sent);
    })
    .await
    .expect("bridge blocked");
}

#[tokio::test]
async fn final_packets_survive_transport_shutdown_and_stalled_reader() {
    let state = ServerState {
        end_session: true,
        ..Default::default()
    };
    let server = TestServer::start(state, &[MethodKind::Password]).await;
    let connection = login(&server, password()).await.expect("login");
    let (mut shell, status) = connection
        .open_shell(TermSize::default())
        .await
        .expect("shell");
    tokio::time::timeout(TEST_TIMEOUT, connection.closed())
        .await
        .expect("closed");
    (shell.resize)(TermSize::default());
    assert_eq!(
        tokio::time::timeout(TEST_TIMEOUT, status)
            .await
            .expect("status"),
        Some(23)
    );
    let output = tokio::task::spawn_blocking(move || {
        let mut output = Vec::new();
        shell.reader.read_to_end(&mut output).expect("read");
        output
    })
    .await
    .expect("reader");
    assert_eq!(output, b"tail".repeat(8));

    let connection = login(&server, password()).await.expect("login");
    let output = connection
        .exec("done", 64)
        .await
        .expect("completed command");
    assert_eq!(output.stdout, b"done");
    assert_eq!(output.exit_status, Some(13));
}

#[tokio::test]
async fn dropping_connect_closes_an_inflight_socket() {
    let listener = TcpListener::bind(BIND).await.expect("listener");
    let config = target(listener.local_addr().expect("address"), password());
    let (accepted, started) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("client socket");
        assert_eq!(socket.read_u8().await.expect("SSH identification"), b'S');
        accepted.send(()).expect("started");
        let mut rest = Vec::new();
        socket.read_to_end(&mut rest).await.expect("TCP closed");
    });
    let task = tokio::spawn(connect(
        config,
        Arc::new(Vec::<KnownHost>::new()),
        Prompts::new(false),
        None,
    ));
    tokio::time::timeout(TEST_TIMEOUT, started)
        .await
        .expect("connect in progress")
        .expect("accepted");
    task.abort();
    assert!(task.await.is_err());
    tokio::time::timeout(TEST_TIMEOUT, server)
        .await
        .expect("socket torn down")
        .expect("server task");
}

#[tokio::test]
async fn keepalive_detects_a_blackholed_connection() {
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let listener = TcpListener::bind(BIND).await.expect("TCP relay");
    let mut config = target(listener.local_addr().expect("relay address"), password());
    config.keepalive = Some(Duration::from_millis(100));
    let address = server.address;
    let (blackhole, mut mode) = watch::channel(());
    let task = tokio::spawn(async move {
        let (mut downstream, _) = listener.accept().await.expect("client");
        let mut upstream = TcpStream::connect(address).await.expect("upstream");
        tokio::select! {
            _ = mode.changed() => {},
            _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream) => {},
        }
        // Leave both TCP sockets open without forwarding SSH keepalives.
        std::future::pending::<()>().await;
        drop((upstream, downstream));
    });
    let _task = AbortOnDrop(task.abort_handle());
    let connection = connect(
        config,
        Arc::new(Vec::<KnownHost>::new()),
        Prompts::new(true),
        None,
    )
    .await
    .expect("connection");
    blackhole.send_replace(());
    assert_eq!(
        tokio::time::timeout(TEST_TIMEOUT, connection.closed())
            .await
            .expect("closed"),
        Error::Timeout
    );
    tokio::time::timeout(TEST_TIMEOUT, connection.0.link.stop.closed())
        .await
        .expect("bridge released while connection still held");
}

#[tokio::test]
async fn ipv6_wildcard_excludes_ipv4() {
    let any = std::net::Ipv6Addr::UNSPECIFIED;
    let local = std::net::Ipv4Addr::LOCALHOST;
    assert!(!forward::matches_bind(
        any.into(),
        local.to_ipv6_mapped().into()
    ));
    assert!(forward::matches_bind(
        any.into(),
        std::net::Ipv6Addr::LOCALHOST.into()
    ));
    if TcpListener::bind("[::1]:0").await.is_err() {
        return;
    }
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let connection = login(&server, password()).await.expect("login");
    let listener = connection
        .forward_dynamic((any, 0).into())
        .await
        .expect("IPv6");
    let port = listener.address().port();
    let _ipv4 = TcpListener::bind((local, port))
        .await
        .expect("IPv4 port still free");
    TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port))
        .await
        .expect("IPv6 client");
}

#[tokio::test]
async fn cancelling_socks_success_closes_channel() {
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let connection = login(&server, password()).await.expect("login");
    let target = TcpListener::bind(BIND).await.expect("target");
    let port = target.local_addr().expect("address").port();
    run(async move {
        let channel = connection
            .0
            .link
            .handle
            .channel_open_direct_tcpip("127.0.0.1", port.into(), "127.0.0.1", 0)
            .await?;
        let (mut writer, mut reader) = tokio::io::duplex(1);
        tokio::select! {
            _ = forward::socks_reply(&mut writer, Ok(channel)) => panic!("reply should stall"),
            byte = reader.read_u8() => assert_eq!(byte.expect("first byte"), 5),
        }
        eventually(|| server.state.closed_channels.load(Ordering::Relaxed) == 1).await;
        Ok(())
    })
    .await
    .expect("SOCKS cancellation");
}

#[tokio::test]
async fn agent_binding_only_allows_success_or_explicit_refusal() {
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let connection = login(&server, password()).await.expect("login");
    let binding = connection
        .0
        .link
        .handle
        .agent_session_binding()
        .expect("binding");
    for (response, expected) in [
        (&[0, 0, 0, 1, 6][..], Ok(true)),
        (&[0, 0, 0, 1, 5], Ok(false)),
        (&[0, 0, 0, 1, 28], Ok(false)),
        (&[0, 0, 0, 1, 0], Err(Error::AgentUnavailable)),
        (&[0, 0, 0, 2, 6, 0], Err(Error::AgentUnavailable)),
        (&[255; 4], Err(Error::AgentUnavailable)),
        (&[0, 0, 0, 1], Err(Error::Timeout)),
    ] {
        let (mut agent, mut fake) = tokio::io::duplex(4096);
        fake.write_all(response).await.expect("fake reply");
        let result = crate::runtime::deadline(
            Duration::from_millis(100),
            auth::bind_agent(&mut agent, binding, true),
        )
        .await;
        assert_eq!(result, expected);
        let len = fake.read_u32().await.expect("length");
        let mut request = vec![0; len as usize];
        fake.read_exact(&mut request).await.expect("bind request");
        let mut fields = request.strip_prefix(auth::SESSION_BIND).expect("extension");
        for field in [
            binding.host_key(),
            &binding.session_id()[..],
            binding.signature(),
        ] {
            fields = fields
                .strip_prefix(&(field.len() as u32).to_be_bytes())
                .expect("length");
            fields = fields.strip_prefix(field).expect("field");
        }
        assert_eq!(fields, [1]);
    }
}

#[tokio::test]
async fn proxy_shutdown_closes_child_stdin() {
    let proxy = Proxy::Command {
        program: if cfg!(windows) { "sort.exe" } else { "sort" }.into(),
        args: vec![],
    };
    let mut io = proxy::open(Some(proxy), &endpoint(bind()))
        .await
        .expect("sort process");
    io.write_all(b"line\n").await.expect("input");
    io.shutdown().await.expect("shutdown");
    assert!(io.write_all(b"more").await.is_err());
    let mut output = String::new();
    tokio::time::timeout(TEST_TIMEOUT, io.read_to_string(&mut output))
        .await
        .expect("process saw EOF")
        .expect("output");
    assert_eq!(output.trim(), "line");
}

#[tokio::test]
async fn local_remote_and_dynamic_forwarding() {
    let echo = TcpListener::bind(BIND).await.expect("echo listener");
    let destination = echo.local_addr().expect("echo address");
    let echo = tokio::spawn(async move {
        while let Ok((socket, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = socket.into_split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    let _echo = AbortOnDrop(echo.abort_handle());
    let server = TestServer::start(ServerState::default(), &[MethodKind::Password]).await;
    let connection = login(&server, password()).await.expect("connection");
    let local = connection
        .forward_local(bind(), endpoint(destination))
        .await
        .expect("local forward");
    let remote = connection
        .forward_remote(bind(), endpoint(destination))
        .await
        .expect("remote forward");
    let dynamic = connection
        .forward_dynamic(bind())
        .await
        .expect("dynamic forward");
    for (forward, socks) in [(local, false), (remote, false), (dynamic, true)] {
        let mut socket = TcpStream::connect(forward.address())
            .await
            .expect("forward client");
        if socks {
            socket.write_all(&[5, 1, 0]).await.expect("SOCKS greeting");
            assert_eq!(socket.read_u16().await.expect("SOCKS no-auth"), 0x0500);
            socket
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1])
                .await
                .expect("SOCKS connect");
            socket.write_u16(destination.port()).await.expect("port");
            let mut response = [0; 10];
            socket
                .read_exact(&mut response)
                .await
                .expect("SOCKS response");
            assert_eq!(response[..2], [5, 0]);
        }
        socket.write_all(b"forward").await.expect("forward payload");
        let mut echoed = [0; 7];
        tokio::time::timeout(TEST_TIMEOUT, socket.read_exact(&mut echoed))
            .await
            .expect("echo time")
            .expect("forward echo");
        assert_eq!(&echoed, b"forward");
        assert_eq!(forward.active_connections(), 1);
        let events = forward.events();
        let address = forward.address();
        drop(forward);
        tokio::time::timeout(TEST_TIMEOUT, async {
            while events.recv().await.expect("event") != ForwardEvent::Stopped {}
        })
        .await
        .expect("stopped");
        assert!(TcpStream::connect(address).await.is_err());
        assert_eq!(
            tokio::time::timeout(TEST_TIMEOUT, socket.read(&mut echoed))
                .await
                .expect("stream closed")
                .expect("EOF"),
            0
        );
    }
}

#[tokio::test]
async fn forwarded_agent_filters_requests_and_bounds_both_directions() {
    for bound in [true, false] {
        let (mut remote, channel) = tokio::io::duplex(4096);
        let (agent, mut fake) = tokio::io::duplex(4096);
        let task = tokio::spawn(crate::connect::relay_agent(channel, agent, bound));
        let bind = b"\x1b\0\0\0\x18session-bind@openssh.com\0";
        for (message, allowed) in [
            (&[17][..], false),
            (&[11], true),
            (&[13], true),
            (b"\x1b\0\0\0\x19session-bind@openssh.comx", false),
            (bind, bound),
        ] {
            remote
                .write_u32(message.len() as u32)
                .await
                .expect("length");
            remote.write_all(message).await.expect("request");
            if allowed {
                assert_eq!(fake.read_u32().await.expect("length"), message.len() as u32);
                let mut received = vec![0; message.len()];
                fake.read_exact(&mut received).await.expect("forwarded");
                assert_eq!(received, message);
                fake.write_all(&[0, 0, 0, 1, 6]).await.expect("reply");
            }
            let mut reply = [0; 5];
            remote.read_exact(&mut reply).await.expect("result");
            assert_eq!(reply, [0, 0, 0, 1, if allowed { 6 } else { 5 }]);
        }
        if bound {
            remote.write_all(&[0, 0, 0, 1, 11]).await.expect("request");
            fake.write_u32(262145).await.expect("oversized reply");
        } else {
            remote.write_u32(262145).await.expect("oversized request");
        }
        assert_eq!(
            task.await.expect("relay").expect_err("oversized").kind(),
            std::io::ErrorKind::InvalidData
        );
    }
}
