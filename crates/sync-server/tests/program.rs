//! Runs the real program the way an admin would.
use std::{
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::Arc,
    time::Duration,
};

use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, ring, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
    version::{TLS12, TLS13},
};
use tempfile::TempDir;
use termirust_sync_protocol::{EndpointChange, Hash, SetupCode, hash};

struct Admin {
    dir: TempDir,
    port: u16,
    vars: Vec<(&'static str, String)>,
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Admin {
    fn new() -> Self {
        let free = TcpListener::bind("127.0.0.1:0").expect("bound");
        let port = free.local_addr().expect("address").port();
        let dir = tempfile::tempdir().expect("temp dir");
        let data = dir.path().join("data").display().to_string();
        let vars = vec![
            ("TERMIRUST_SYNC_DATA", data),
            ("TERMIRUST_SYNC_ORIGIN", format!("https://localhost:{port}")),
            ("TERMIRUST_SYNC_LISTEN", format!("127.0.0.1:{port}")),
        ];
        Self { dir, port, vars }
    }

    fn set(&mut self, name: &'static str, value: impl Into<String>) {
        self.vars.retain(|(old, _)| *old != name);
        self.vars.push((name, value.into()));
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_termirust-sync"));
        command.env_clear().args(args);
        // Windows cannot open sockets without it.
        command.envs(std::env::var_os("SystemRoot").map(|root| ("SystemRoot", root)));
        command.envs(self.vars.iter().map(|(name, value)| (name, value)));
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("started")
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {error}");
        String::from_utf8(output.stdout).expect("text")
    }

    fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?}");
        String::from_utf8(output.stderr).expect("text")
    }

    fn serve(&self) -> Running {
        let mut command = self.command(&["serve"]);
        let running = Running(command.stdout(Stdio::null()).spawn().expect("started"));
        for _ in 0..200 {
            if self.run(&["health"]).status.success() {
                return running;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the server does not answer");
    }

    /// The status line and the hash of the public key that the server showed.
    fn get(&self, tls13: bool) -> Result<(String, Hash), std::io::Error> {
        let seen = Arc::new(Seen::default());
        let versions = if tls13 { &[&TLS13] } else { &[&TLS12] };
        let config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(versions)
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(seen.clone())
            .with_no_client_auth();
        let name = ServerName::try_from("localhost").expect("name");
        let client = ClientConnection::new(Arc::new(config), name).expect("client");
        let tcp = TcpStream::connect(("127.0.0.1", self.port))?;
        tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut stream = StreamOwned::new(client, tcp);
        stream.write_all(b"GET /v1/none HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        let mut answer = [0; 12];
        stream.read_exact(&mut answer)?;
        let key = seen.0.lock().expect("lock").expect("a certificate");
        Ok((String::from_utf8_lossy(&answer).into_owned(), key))
    }
}

#[expect(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

#[derive(Debug, Default)]
struct Seen(std::sync::Mutex<Option<Hash>>);

impl ServerCertVerifier for Seen {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let parsed = ParsedCertificate::try_from(certificate)?;
        rustls::client::verify_server_name(&parsed, name)?;
        *self.0.lock().expect("lock") = Some(hash(&parsed.subject_public_key_info()));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let schemes = provider().signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signature, &schemes)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let schemes = provider().signature_verification_algorithms;
        schemes.supported_schemes()
    }
}

fn change(code: &str) -> EndpointChange {
    EndpointChange::decode(code.trim()).expect("a code")
}

#[test]
fn a_server_without_a_domain_keeps_its_key() {
    let mut admin = Admin::new();
    let code = SetupCode::decode(admin.ok(&["enroll"]).trim()).expect("a setup code");
    let pin = change(&admin.ok(&["endpoint"])).endpoint;
    assert_eq!(code.endpoint, pin);
    assert_eq!(pin.origin(), format!("https://localhost:{}", admin.port));
    admin.fails(&["health"]);

    let running = admin.serve();
    let (status, key) = admin.get(true).expect("answered");
    assert_eq!(status, "HTTP/1.1 404");
    assert!(pin == termirust_sync_protocol::Endpoint::new(pin.origin(), key).expect("endpoint"));
    assert!(admin.get(false).is_err());
    // Nobody who only says hello keeps others out.
    let _idle: Vec<_> = (0..4)
        .map(|_| TcpStream::connect(("127.0.0.1", admin.port)).expect("connected"))
        .collect();
    admin.get(true).expect("answered");
    // Works next to the running server.
    admin.ok(&["enroll"]);
    assert_eq!(admin.ok(&["accounts"]), "");
    drop(running);

    // A new address needs consent, because the devices have to hear of it.
    admin.set("TERMIRUST_SYNC_ORIGIN", "https://localhost");
    for args in [&["serve"][..], &["enroll"], &["endpoint"]] {
        assert!(admin.fails(args).contains("endpoint --apply"), "{args:?}");
    }
    let new = change(&admin.ok(&["endpoint", "--apply"]));
    assert_eq!(new.instance, code.instance);
    assert_eq!(new.endpoint.origin(), "https://localhost");
    assert_eq!(change(&admin.ok(&["endpoint"])).endpoint, new.endpoint);
    let _running = admin.serve();
    assert_eq!(admin.get(true).expect("answered").1, key);
}

#[test]
fn a_backup_is_a_whole_server() {
    let mut admin = Admin::new();
    let old = admin.ok(&["endpoint"]);
    let copy = admin.dir.path().join("copy");
    let path = copy.display().to_string();
    let running = admin.serve();
    // Named like something that a backup could use, but not made by one.
    let others = ["copy.new", "copy.old"].map(|name| admin.dir.path().join(name));
    for other in &others {
        std::fs::create_dir(other).expect("created");
        std::fs::write(other.join("mine"), "").expect("written");
    }
    admin.ok(&["backup", &path]);
    // The key of the sign-in is a file of its own, so that it can be kept elsewhere.
    let sign_in = |dir: &Path| std::fs::read(dir.join("sign-in.key")).expect("the key");
    let original = sign_in(&admin.dir.path().join("data"));
    assert_eq!(original.len(), 128);
    assert_eq!(sign_in(&copy), original);
    // Only over an older one, and only on request.
    admin.fails(&["backup", &path]);
    admin.ok(&["backup", &path, "--replace"]);
    // This is what completion in a shell makes of it.
    admin.ok(&["backup", &format!("{path}/"), "--replace"]);
    for other in &others {
        assert!(other.join("mine").exists());
        std::fs::remove_dir_all(other).expect("deleted");
    }
    // A copy without the right key does not replace one that has it.
    let key = admin.dir.path().join("data").join("tls-key.der");
    let bytes = std::fs::read(&key).expect("the key");
    std::fs::remove_file(&key).expect("deleted");
    admin.fails(&["backup", &path, "--replace"]);
    std::fs::write(&key, "damaged").expect("written");
    admin.fails(&["backup", &path, "--replace"]);
    assert_eq!(
        std::fs::read(copy.join("tls-key.der")).expect("kept"),
        bytes
    );
    std::fs::write(&key, bytes).expect("restored");
    let mut names: Vec<_> = std::fs::read_dir(admin.dir.path())
        .expect("listed")
        .map(|entry| entry.expect("listed").file_name())
        .filter(|name| name.to_string_lossy().starts_with("copy"))
        .collect();
    assert_eq!(names.pop().expect("a copy"), "copy");
    assert!(names.is_empty());
    let data = admin.dir.path().join("data").display().to_string();
    let parent = admin.dir.path().display().to_string();
    for wrong in [&data, &parent] {
        admin.fails(&["backup", wrong, "--replace"]);
    }
    drop(running);
    // The passwords are worth nothing without their key.
    let key = admin.dir.path().join("data").join("sign-in.key");
    std::fs::remove_file(&key).expect("deleted");
    admin.ok(&["backup", &path, "--replace"]);
    let db = rusqlite::Connection::open(admin.dir.path().join("data").join("relay.db"));
    let entry =
        "PRAGMA foreign_keys=OFF; INSERT INTO signins VALUES(x'01','name',x'02',x'03',x'04')";
    db.expect("opened").execute_batch(entry).expect("written");
    admin.fails(&["backup", &path, "--replace"]);
    std::fs::write(&key, "damaged").expect("written");
    admin.fails(&["backup", &path, "--replace"]);
    std::fs::write(&key, original).expect("restored");
    admin.ok(&["backup", &path, "--replace"]);
    admin.set("TERMIRUST_SYNC_DATA", path);
    assert_eq!(admin.ok(&["endpoint"]), old);
}

#[test]
fn commands_at_the_same_time_agree_on_one_key() {
    for _ in 0..5 {
        let admin = Admin::new();
        let mut started = Vec::new();
        for args in [["endpoint"], ["enroll"], ["endpoint"], ["enroll"]] {
            let mut command = admin.command(&args);
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            started.push((args, command.spawn().expect("started")));
        }
        let endpoint = change(&admin.ok(&["endpoint"])).endpoint;
        for (args, child) in started {
            let output = child.wait_with_output().expect("finished");
            assert!(output.status.success(), "{args:?}");
            let code = String::from_utf8(output.stdout).expect("text");
            let same = match args {
                ["enroll"] => SetupCode::decode(code.trim()).expect("a code").endpoint,
                _ => change(&code).endpoint,
            };
            assert_eq!(same, endpoint);
        }
    }
}

#[test]
fn an_interrupted_first_start_can_be_repeated() {
    let admin = Admin::new();
    let data = admin.dir.path().join("data");
    std::fs::create_dir_all(&data).expect("created");
    std::fs::write(data.join("relay.db"), "").expect("written");
    let code = admin.ok(&["endpoint"]);
    assert_eq!(admin.ok(&["endpoint"]), code);
}

#[test]
fn a_key_is_only_replaced_on_request() {
    let admin = Admin::new();
    let old = change(&admin.ok(&["endpoint"])).endpoint;
    let key = admin.dir.path().join("data").join("tls-key.der");
    let bytes = std::fs::read(&key).expect("the key");
    std::fs::remove_file(&key).expect("deleted");
    for args in [&["serve"][..], &["enroll"], &["endpoint", "--apply"]] {
        assert!(admin.fails(args).contains("is missing"), "{args:?}");
    }
    assert!(!key.exists());
    std::fs::write(&key, bytes).expect("restored");
    assert_eq!(change(&admin.ok(&["endpoint", "--apply"])).endpoint, old);

    let new = change(&admin.ok(&["endpoint", "--new-key"])).endpoint;
    assert!(new != old && new.origin() == old.origin());
    assert_eq!(change(&admin.ok(&["endpoint"])).endpoint, new);
    let _running = admin.serve();
    assert_eq!(admin.get(true).expect("answered").1, new.fingerprint);
}

#[test]
fn accounts_are_named_exactly() {
    let admin = Admin::new();
    admin.ok(&["enroll"]);
    let account = "0123456789abcdef0123456789abcdef";
    assert!(admin.fails(&["delete", account]).contains("--yes"));
    for args in [
        &["delete", account, "--yes"][..],
        &["disable", account],
        &["enable", account],
        &["enable", "+123456789abcdef0123456789abcdef"],
        &["disable", "all"],
        &["restart"],
        &[],
    ] {
        admin.fails(args);
    }
    assert!(admin.ok(&["--help"]).contains("backup DIRECTORY"));
}

fn write_certificate(dir: &Path, host: &str) -> (String, String) {
    let made = rcgen::generate_simple_self_signed([host.to_owned()]).expect("certificate");
    let (certificate, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&certificate, made.cert.pem()).expect("written");
    std::fs::write(&key, made.signing_key.serialize_pem()).expect("written");
    let text = |path: &Path| path.display().to_string();
    (text(&certificate), text(&key))
}

#[test]
fn certificate_files_have_to_fit() {
    let mut admin = Admin::new();
    let (certificate, key) = write_certificate(admin.dir.path(), "other.example");
    admin.set("TERMIRUST_SYNC_TLS", "files");
    admin.set("TERMIRUST_SYNC_CERTIFICATE", certificate);
    admin.set("TERMIRUST_SYNC_KEY", key);
    assert!(admin.fails(&["endpoint"]).contains("another host"));
    write_certificate(admin.dir.path(), "localhost");
    // Clients ask the authorities about this one.
    let expected = [0; 32];
    let endpoint = change(&admin.ok(&["endpoint"])).endpoint;
    let public = termirust_sync_protocol::Endpoint::new(endpoint.origin(), expected);
    assert!(endpoint == public.expect("endpoint"));
    let _running = admin.serve();
    assert_eq!(admin.get(true).expect("answered").0, "HTTP/1.1 404");
}

#[test]
fn only_the_proxy_gets_in_without_tls() {
    let mut admin = Admin::new();
    admin.set("TERMIRUST_SYNC_TLS", "proxy");
    admin.set("TERMIRUST_SYNC_CLIENT_IP_HEADER", "x-real-ip");
    let ask = |port: u16| {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connected");
        let _ = stream
            .write_all(b"GET /v1/none HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 192.0.2.7\r\n\r\n");
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        String::from_utf8_lossy(&answer).into_owned()
    };
    admin.set("TERMIRUST_SYNC_TRUSTED_PROXIES", "192.0.2.1");
    let running = admin.serve();
    assert_eq!(ask(admin.port), "");
    drop(running);
    admin.set("TERMIRUST_SYNC_TRUSTED_PROXIES", "127.0.0.1");
    let _running = admin.serve();
    assert!(ask(admin.port).starts_with("HTTP/1.1 404"));
}
