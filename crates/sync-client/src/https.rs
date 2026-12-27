//! Requests over TLS 1.3 to exactly one server.
use std::io::{ErrorKind, Read as _};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::blocking::{Body, Client};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme, version};
use rustls_platform_verifier::BuilderVerifierExt as _;
use termirust_sync_protocol::{Endpoint, Hash, hash};
use zeroize::Zeroizing;

use crate::remote::{Answer, Ask, Transport};
use crate::{Error, Result};

/// Enough for the largest snapshot over a slow line.
const LONGEST_ANSWER: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 600 });

/// Connects to servers with a normal certificate or with the one from the setup code.
#[derive(Default)]
pub struct Https(Option<Open>);

struct Open {
    origin: String,
    /// `None` when any key is taken.
    fingerprint: Option<Hash>,
    client: Client,
}

fn offline(err: impl std::error::Error) -> Error {
    // The outer error only names the address.
    let mut cause: &dyn std::error::Error = &err;
    while let Some(next) = cause.source() {
        cause = next;
    }
    Error::Offline(cause.to_string())
}

impl Transport for Https {
    fn connect(&mut self, endpoint: &Endpoint) -> Result<()> {
        self.open(endpoint.origin(), Some(endpoint.fingerprint))
    }

    fn meet(&mut self, origin: &str) -> Result<()> {
        self.open(origin, None)
    }

    fn send(&mut self, ask: Ask<'_>) -> Result<Answer> {
        let Some(Open { origin, client, .. }) = &self.0 else {
            return Err(Error::Off);
        };
        let url = format!("{origin}{}", ask.path);
        let mut request = if ask.post {
            let body = Body::from(ask.body.to_vec());
            let request = client.post(url).body(body);
            request.header(CONTENT_TYPE, "application/octet-stream")
        } else {
            client.get(url)
        };
        if let Some(token) = ask.token {
            let token = Zeroizing::new(URL_SAFE_NO_PAD.encode(token.0.as_ref()));
            let bearer = Zeroizing::new(format!("Bearer {}", *token));
            let mut value = HeaderValue::from_str(&bearer).map_err(offline)?;
            value.set_sensitive(true);
            request = request.header(AUTHORIZATION, value);
        }
        let response = request.send().map_err(offline)?;
        let retry_after = response.headers().get(RETRY_AFTER);
        let retry_after = retry_after.and_then(|wait| wait.to_str().ok()?.parse().ok());
        let status = response.status().as_u16();
        // One more, so that the caller sees that it is too long.
        let mut body = Vec::new();
        let mut rest = response.take(ask.limit as u64 + 1);
        // The time limit of the client only counts for each piece.
        let until = Instant::now() + LONGEST_ANSWER;
        let mut piece = Zeroizing::new(vec![0; 64 * 1024]);
        loop {
            // Only one read each time, so that a server that sends byte by byte is noticed.
            let count = match rest.read(&mut piece) {
                Ok(0) => break,
                Ok(count) => count,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(offline(err)),
            };
            body.extend_from_slice(&piece[..count]);
            if Instant::now() > until {
                return Err(Error::Offline("the answer takes too long".into()));
            }
        }
        Ok(Answer {
            status,
            retry_after,
            body,
        })
    }
}

impl Https {
    fn open(&mut self, origin: &str, fingerprint: Option<Hash>) -> Result<()> {
        let is_same = |open: &Open| open.origin == origin && open.fingerprint == fingerprint;
        if self.0.as_ref().is_some_and(is_same) {
            return Ok(());
        }
        // Nothing stays open to a server that is not asked any more.
        self.0 = None;
        let client = Client::builder()
            .use_preconfigured_tls(tls(fingerprint)?)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(offline)?;
        self.0 = Some(Open {
            origin: origin.to_owned(),
            fingerprint,
            client,
        });
        Ok(())
    }
}

// What the relay gets is encrypted before, so this layer needs no protection against future
// quantum computers. The alternative would add a C library to the build.
#[expect(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls(fingerprint: Option<Hash>) -> Result<ClientConfig> {
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])
        .map_err(offline)?;
    let builder = if fingerprint == Some([0; 32]) {
        // Also accepts authorities that the user has added to this computer.
        builder.with_platform_verifier().map_err(offline)?
    } else {
        let verifier = Arc::new(Pinned {
            fingerprint,
            provider,
        });
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
    };
    Ok(builder.with_no_client_auth())
}

/// Accepts only the key from the setup code, for the name that was asked for. The dates do
/// not matter: the key decides, and a wrong clock must not lock anybody out.
#[derive(Debug)]
struct Pinned {
    /// `None` takes any key and any name, for messages that protect themselves.
    fingerprint: Option<Hash>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let certificate = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| CertificateError::BadEncoding)?;
        let Some(fingerprint) = self.fingerprint else {
            return Ok(ServerCertVerified::assertion());
        };
        if !intermediates.is_empty() || hash(&certificate.subject_public_key_info()) != fingerprint
        {
            return Err(CertificateError::UnknownIssuer.into());
        }
        certificate
            .verify_is_valid_for_subject_name(server_name)
            .map_err(|_| CertificateError::NotValidForName)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let algorithms = &self.provider.signature_verification_algorithms;
        algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::{Ipv4Addr, TcpListener};
    use std::thread;

    use rustls::pki_types::PrivateKeyDer;
    use rustls::{ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion};

    use super::*;

    struct Server {
        port: u16,
        fingerprint: Hash,
    }

    /// Answers `count` connections, each with the same text.
    fn serve(
        names: &[&str],
        versions: &[&'static SupportedProtocolVersion],
        answer: &'static str,
        count: usize,
    ) -> Server {
        let names: Vec<_> = names.iter().map(|&name| name.to_owned()).collect();
        let made = rcgen::generate_simple_self_signed(names).expect("certificate");
        let certificate = made.cert.der().clone();
        let parsed = webpki::EndEntityCert::try_from(&certificate).expect("parsed");
        let fingerprint = hash(&parsed.subject_public_key_info());
        let key = PrivateKeyDer::try_from(made.signing_key.serialize_der()).expect("key");
        let config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(versions)
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .expect("config");
        let config = Arc::new(config);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let port = listener.local_addr().expect("address").port();
        thread::spawn(move || {
            for stream in listener.incoming().take(count) {
                let connection = ServerConnection::new(config.clone()).expect("connection");
                let mut stream = StreamOwned::new(connection, stream.expect("accepted"));
                let mut head = [0; 1024];
                // Refused connections end here.
                if stream.read(&mut head).is_ok() {
                    let _ = stream.write_all(answer.as_bytes());
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                }
            }
        });
        Server { port, fingerprint }
    }

    fn get(server: &Server, host: &str, fingerprint: Hash, limit: usize) -> Result<Answer> {
        let origin = format!("https://{host}:{}", server.port);
        let mut https = Https::default();
        https.connect(&Endpoint::new(&origin, fingerprint)?)?;
        https.send(Ask {
            post: false,
            path: "/v1/accounts",
            token: None,
            body: &[],
            limit,
        })
    }

    const ANSWER: &str = "HTTP/1.1 429 X\r\nRetry-After: 60\r\nContent-Length: 5\r\n\r\nhello";

    #[test]
    fn only_the_known_key_and_name_are_accepted() {
        let server = serve(&["localhost"], &[&version::TLS13], ANSWER, 4);
        let answer = get(&server, "localhost", server.fingerprint, 5).expect("answered");
        assert_eq!(answer.status, 429);
        assert_eq!(answer.retry_after, Some(60));
        assert_eq!(answer.body, b"hello");
        for (host, fingerprint) in [
            ("localhost", [1; 32]),
            ("localhost", [0; 32]),
            ("127.0.0.1", server.fingerprint),
        ] {
            let result = get(&server, host, fingerprint, 5);
            assert!(matches!(result, Err(Error::Offline(_))), "{host}");
        }
    }

    #[test]
    fn a_first_meeting_does_not_make_a_server_known() {
        let server = serve(&["localhost"], &[&version::TLS13], ANSWER, 3);
        let origin = format!("https://localhost:{}", server.port);
        let mut https = Https::default();
        let ask = || Ask {
            post: true,
            path: "/v1/signin",
            token: None,
            body: &[],
            limit: 5,
        };
        https.meet(&origin).expect("ready");
        assert_eq!(https.send(ask()).expect("answered").status, 429);
        for fingerprint in [[0; 32], [1; 32]] {
            let endpoint = Endpoint::new(&origin, fingerprint).expect("endpoint");
            https.connect(&endpoint).expect("ready");
            assert!(matches!(https.send(ask()), Err(Error::Offline(_))));
        }
    }

    #[test]
    fn a_server_cannot_answer_forever() {
        let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).expect("made");
        let certificate = made.cert.der().clone();
        let parsed = webpki::EndEntityCert::try_from(&certificate).expect("parsed");
        let fingerprint = hash(&parsed.subject_public_key_info());
        let key = PrivateKeyDer::try_from(made.signing_key.serialize_der()).expect("key");
        let config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&version::TLS13])
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .expect("config");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let port = listener.local_addr().expect("address").port();
        thread::spawn(move || {
            let connection = ServerConnection::new(Arc::new(config)).expect("connection");
            let (stream, _) = listener.accept().expect("accepted");
            let mut stream = StreamOwned::new(connection, stream);
            let _ = stream.read(&mut [0; 1024]);
            let _ = stream.write_all(b"HTTP/1.1 200 X\r\nContent-Length: 1000\r\n\r\n");
            // Ends when the client hangs up, or else after ten seconds.
            for _ in 0..100 {
                let sent = stream.write_all(b"x").and_then(|()| stream.flush());
                if sent.is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        let start = Instant::now();
        let server = Server { port, fingerprint };
        let result = get(&server, "localhost", fingerprint, 1000);
        assert!(matches!(result, Err(Error::Offline(_))));
        assert!(start.elapsed() < Duration::from_secs(8));
    }

    #[test]
    fn older_versions_are_refused() {
        let server = serve(&["localhost"], &[&version::TLS12], ANSWER, 1);
        assert!(get(&server, "localhost", server.fingerprint, 5).is_err());
    }

    #[test]
    fn redirects_and_long_answers_go_nowhere() {
        let answer = "HTTP/1.1 302 X\r\nLocation: https://localhost/\r\n\
                      Content-Length: 5\r\n\r\nhello";
        let server = serve(&["localhost"], &[&version::TLS13], answer, 1);
        let answer = get(&server, "localhost", server.fingerprint, 2).expect("answered");
        assert_eq!(answer.status, 302);
        assert_eq!(answer.body.len(), 3);
    }
}
