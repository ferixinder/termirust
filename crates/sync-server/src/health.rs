//! The local probe sends no credentials or account data.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use rustls::{
    ClientConfig,
    pki_types::{CertificateDer, pem::PemObject},
    server::ParsedCertificate,
};
use termirust_sync_protocol::hash;
use termirust_sync_server::{
    settings::{Settings, Tls},
    tls,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

pub fn check(settings: &Settings) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), probe(settings))
                .await
                .context("health check timed out")?
                .context("no HTTP answer from the listener")
        })
}

async fn probe(settings: &Settings) -> Result<()> {
    let mut address = settings.listen;
    if address.ip().is_unspecified() {
        address.set_ip(match address.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    let stream = TcpStream::connect(address).await?;
    let pin = match &settings.tls {
        Tls::Proxy { .. } => return request(stream).await,
        Tls::SelfSigned => {
            tls::LocalPin::Single(super::reopen(settings)?.config()?.endpoint.fingerprint)
        }
        Tls::Files { certificate, .. } => {
            let leaf = CertificateDer::from_pem_file(certificate)?;
            let parsed = ParsedCertificate::try_from(&leaf)?;
            tls::LocalPin::Chain(hash(&parsed.subject_public_key_info()))
        }
    };
    let config = ClientConfig::builder_with_provider(Arc::new(tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pin))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    request(
        connector
            .connect(tls::host(&settings.origin)?, stream)
            .await?,
    )
    .await
}

async fn request(mut stream: impl AsyncRead + AsyncWrite + Unpin) -> Result<()> {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    stream.flush().await?;
    let mut status = [0; 13];
    stream.read_exact(&mut status).await?;
    ensure!(
        matches!(&status[..9], b"HTTP/1.1 " | b"HTTP/1.0 ")
            && axum::http::StatusCode::from_bytes(&status[9..12]).is_ok()
            && status[12] == b' ',
        "invalid HTTP status"
    );
    Ok(())
}
