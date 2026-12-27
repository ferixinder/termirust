//! TLS 1.3 with a key of our own or with the files of the admin.
use std::{
    future::Future,
    io::{self, Write as _},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll, ready},
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use axum::serve::Listener;
use rcgen::PublicKeyData as _;
use rustls::{
    ServerConfig,
    client::verify_server_name,
    crypto::{CryptoProvider, ring},
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject as _,
    },
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use termirust_sync_protocol::{Endpoint, Hash, hash};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{Accept, TlsAcceptor, server::TlsStream};

use crate::settings::{Settings, Tls};

/// The provider that ssh uses too. Its key exchange is not safe against future quantum
/// computers, but the content is encrypted with keys that never go over the wire.
#[expect(deprecated)]
fn provider() -> CryptoProvider {
    ring::default_provider()
}

pub const KEY: &str = "tls-key.der";

#[derive(Clone, Copy, PartialEq)]
pub enum UseKey {
    /// The devices already know it, so a new one would lock them out.
    Existing,
    CreateMissing,
    Replace,
}

/// What clients have to know to reach this server, and what it needs for TLS.
pub fn prepare(settings: &Settings, use_key: UseKey) -> Result<(Endpoint, Option<Certificate>)> {
    let host = host(&settings.origin)?;
    let (fingerprint, certificate) = match &settings.tls {
        Tls::Proxy { .. } => ([0; 32], None),
        Tls::Files { certificate, key } => {
            let current = read(certificate, key, &host)?;
            let files = Some((certificate.clone(), key.clone()));
            ([0; 32], Some(Certificate::new(current, files, host)))
        }
        Tls::SelfSigned => {
            let key = own_key(&settings.data.join(KEY), use_key)?;
            let name = host.to_str().into_owned();
            let certificate = rcgen::CertificateParams::new([name])?.self_signed(&key)?;
            let parsed = ParsedCertificate::try_from(certificate.der())?;
            let public = hash(&parsed.subject_public_key_info());
            let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
            let chain = vec![certificate.der().clone()];
            let current = CertifiedKey::from_der(chain, key, &provider())?;
            (public, Some(Certificate::new(current, None, host)))
        }
    };
    let endpoint = Endpoint::new(&settings.origin, fingerprint)?;
    Ok((endpoint, certificate))
}

fn host(origin: &str) -> Result<ServerName<'static>> {
    let authority = origin.trim_start_matches("https://");
    let host = match authority.rsplit_once(':') {
        Some((host, _)) if !authority.ends_with(']') => host,
        _ => authority,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Ok(ServerName::try_from(host.to_owned())?)
}

/// The key stays when the address changes. The caller holds the lock of the directory.
fn own_key(path: &Path, use_key: UseKey) -> Result<rcgen::KeyPair> {
    let at = || path.display().to_string();
    let is_missing = !path.try_exists().with_context(at)?;
    ensure!(
        !is_missing || use_key != UseKey::Existing,
        "{} is missing, but the devices rely on it. Restore it from a backup. If it is lost, \
         run \"termirust-sync endpoint --new-key\" and enter the new code on every device",
        at()
    );
    if is_missing || use_key == UseKey::Replace {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        write_secret(path, &key.serialize_der())?;
    }
    load(path)
}

/// For the owner only. Complete or not there at all, also when the power fails.
pub fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    let at = || path.display().to_string();
    let draft = path.with_extension("new");
    if draft.try_exists().with_context(at)? {
        std::fs::remove_file(&draft).with_context(at)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&draft).with_context(at)?;
    file.write_all(bytes).with_context(at)?;
    file.sync_all().with_context(at)?;
    drop(file);
    std::fs::rename(&draft, path).with_context(at)
}

fn load(path: &Path) -> Result<rcgen::KeyPair> {
    let bytes = std::fs::read(path).with_context(|| path.display().to_string())?;
    rcgen::KeyPair::try_from(bytes).with_context(|| format!("{} is damaged", path.display()))
}

/// What the devices know about the key in this file.
pub fn fingerprint(path: &Path) -> Result<Hash> {
    Ok(hash(&load(path)?.subject_public_key_info()))
}

fn read(certificate: &Path, key: &Path, host: &ServerName<'_>) -> Result<CertifiedKey> {
    let chain = CertificateDer::pem_file_iter(certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .with_context(|| format!("cannot read {}", certificate.display()))?;
    let first = chain
        .first()
        .context("there is no certificate in the file")?;
    verify_server_name(&ParsedCertificate::try_from(first)?, host)
        .context("the certificate is for another host than the origin")?;
    let key = PrivateKeyDer::from_pem_file(key)
        .with_context(|| format!("cannot read {}", key.display()))?;
    // Fails when the two do not belong together.
    Ok(CertifiedKey::from_der(chain, key, &provider())?)
}

#[derive(Clone, Debug)]
pub struct Certificate {
    current: Arc<RwLock<Arc<CertifiedKey>>>,
    files: Option<(PathBuf, PathBuf)>,
    host: ServerName<'static>,
}

impl ResolvesServerCert for Certificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|current| current.clone())
    }
}

impl Certificate {
    fn new(
        current: CertifiedKey,
        files: Option<(PathBuf, PathBuf)>,
        host: ServerName<'static>,
    ) -> Self {
        Self {
            current: Arc::new(RwLock::new(Arc::new(current))),
            files,
            host,
        }
    }

    /// Public certificates are replaced every few weeks, without anybody restarting this.
    pub async fn keep_fresh(self) {
        while self.files.is_some() {
            tokio::time::sleep(Duration::from_secs(60 * 60)).await;
            if let Err(error) = self.refresh() {
                eprintln!("The certificate files cannot be used, the old ones stay: {error:#}");
            }
        }
    }

    fn refresh(&self) -> Result<()> {
        let Some((certificate, key)) = &self.files else {
            return Ok(());
        };
        let fresh = Arc::new(read(certificate, key, &self.host)?);
        if let Ok(mut current) = self.current.write() {
            *current = fresh;
        }
        Ok(())
    }

    fn acceptor(self) -> Result<TlsAcceptor> {
        let config = ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(self));
        ensure!(config.max_early_data_size == 0, "early data is on");
        Ok(TlsAcceptor::from(Arc::new(config)))
    }
}

/// Accepts connections for the relay.
pub struct Door {
    tcp: TcpListener,
    tls: Option<TlsAcceptor>,
    /// Without TLS only these get in.
    peers: Vec<IpAddr>,
}

impl Door {
    pub fn new(
        tcp: TcpListener,
        certificate: Option<Certificate>,
        peers: Vec<IpAddr>,
    ) -> Result<Self> {
        Ok(Self {
            tcp,
            tls: certificate.map(Certificate::acceptor).transpose()?,
            peers,
        })
    }
}

impl Listener for Door {
    type Io = Stream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Stream, SocketAddr) {
        loop {
            let (tcp, peer) = Listener::accept(&mut self.tcp).await;
            if let Some(tls) = &self.tls {
                return (Stream::Greeting(Box::new(tls.accept(tcp))), peer);
            }
            let ip = peer.ip().to_canonical();
            if self.peers.iter().any(|known| known.to_canonical() == ip) {
                return (Stream::Plain(tcp), peer);
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

/// The handshake belongs to the first read. So a slow client only holds up itself, and
/// the time limits of the connection count for it too.
pub enum Stream {
    Plain(TcpStream),
    Greeting(Box<Accept<TcpStream>>),
    Secure(Box<TlsStream<TcpStream>>),
}

trait Io: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Io for T {}

impl Stream {
    fn open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Pin<&mut dyn Io>>> {
        if let Self::Greeting(accept) = self {
            let stream = ready!(Pin::new(accept).poll(cx))?;
            *self = Self::Secure(Box::new(stream));
        }
        Poll::Ready(match self {
            Self::Plain(stream) => Ok(Pin::new(stream)),
            Self::Secure(stream) => Ok(Pin::new(stream)),
            Self::Greeting(_) => Err(io::ErrorKind::NotConnected.into()),
        })
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.get_mut().open(cx))?.poll_read(cx, buffer)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.get_mut().open(cx))?.poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            // Nothing was written yet.
            Self::Greeting(_) => Poll::Ready(Ok(())),
            stream => ready!(stream.open(cx))?.poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            // The connection is dropped without waiting for the client.
            Self::Greeting(_) => Poll::Ready(Ok(())),
            stream => ready!(stream.open(cx))?.poll_shutdown(cx),
        }
    }
}
