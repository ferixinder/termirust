//! TLS 1.3 with a key of our own or with the files of the admin.
use std::{
    io::Write as _,
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use crate::http;
use anyhow::{Context as _, Result, ensure};
use rustls::{
    DigitallySignedStruct, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    client::verify_server_name,
    crypto::{CryptoProvider, ring},
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
        pem::PemObject as _,
    },
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use termirust_sync_protocol::{Endpoint, hash};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::settings::{Settings, Tls};

/// The provider that ssh uses too. Its key exchange is not safe against future quantum
/// computers, but the content is encrypted with keys that never go over the wire.
#[expect(deprecated)]
pub fn provider() -> CryptoProvider {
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

pub fn host(origin: &str) -> Result<ServerName<'static>> {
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
    let at = || "cannot access the self-signed TLS key";
    let is_missing = !path.try_exists().with_context(at)?;
    ensure!(
        !is_missing || use_key != UseKey::Existing,
        "the TLS key is missing. Restore it or run termirust-sync endpoint --new-key"
    );
    if is_missing || use_key == UseKey::Replace {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        // Complete or not there at all, also when the power fails.
        let draft = path.with_extension("new");
        if draft.try_exists().with_context(at)? {
            std::fs::remove_file(&draft).with_context(at)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        // On Windows the file inherits the data directory ACL.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&draft).with_context(at)?;
        file.write_all(&key.serialize_der()).with_context(at)?;
        file.sync_all().with_context(at)?;
        drop(file);
        std::fs::rename(&draft, path).with_context(at)?;
    }
    #[cfg(unix)]
    ensure!(
        std::os::unix::fs::PermissionsExt::mode(&path.metadata()?.permissions()) & 0o077 == 0,
        "the TLS key must be private, set its permissions to 600"
    );
    let bytes = std::fs::read(path).with_context(at)?;
    rcgen::KeyPair::try_from(bytes).context("the self-signed TLS key is damaged")
}

fn read(certificate: &Path, key: &Path, host: &ServerName<'_>) -> Result<CertifiedKey> {
    let chain = CertificateDer::pem_file_iter(certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .context("cannot read the TLS certificate chain")?;
    let first = chain
        .first()
        .context("there is no certificate in the file")?;
    verify_server_name(&ParsedCertificate::try_from(first)?, host)
        .context("the certificate is for another host than the origin")?;
    let key = PrivateKeyDer::from_pem_file(key).context("cannot read the TLS private key")?;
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
    async fn keep_fresh(self) {
        while self.files.is_some() {
            tokio::time::sleep(Duration::from_secs(60 * 60)).await;
            // Keep the old pair if renewal is incomplete.
            let _ = self.refresh();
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
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(self));
        config.max_early_data_size = 0;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(config)))
    }
}

pub async fn run(
    settings: &Settings,
    listener: TcpListener,
    certificate: Option<Certificate>,
) -> Result<()> {
    let completed = Arc::new(AtomicU64::new(0));
    let mut options = http::Options {
        completed: completed.clone(),
        ..http::Options::default()
    };
    if let Some(certificate) = certificate {
        options.tls = Some(certificate.clone().acceptor()?);
        tokio::spawn(certificate.keep_fresh());
    } else if let Tls::Proxy { peers, header } = &settings.tls {
        options.proxy = Some((peers.clone(), header.clone()));
        options.proxy_only = true;
    } else {
        anyhow::bail!("missing TLS certificate");
    }
    let server = http::serve(
        listener,
        settings.data.join("relay.db"),
        settings.accounts,
        options,
    );
    tokio::pin!(server);
    loop {
        tokio::select! {
            result = &mut server => return Ok(result?),
            _ = tokio::time::sleep(Duration::from_secs(60)) => {
                let count = completed.swap(0, Ordering::Relaxed);
                if count != 0 {
                    eprintln!("Requests in the last minute: {count}");
                }
            }
        }
    }
}

/// For the local health check. The expected key comes from our own database or PEM file.
#[derive(Debug)]
pub enum LocalPin {
    Single([u8; 32]),
    Chain([u8; 32]),
}

impl ServerCertVerifier for LocalPin {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let parsed = ParsedCertificate::try_from(leaf)?;
        let (Self::Single(pin) | Self::Chain(pin)) = self;
        if (matches!(self, Self::Single(_)) && !chain.is_empty())
            || hash(&parsed.subject_public_key_info()) != *pin
        {
            return Err(rustls::Error::General("unexpected TLS identity".into()));
        }
        verify_server_name(&parsed, name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 required".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signature,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
