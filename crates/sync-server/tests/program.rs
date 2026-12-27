//! Runs the real program the way an admin would.
use std::{
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Command, Output, Stdio},
    sync::Arc,
    time::Duration,
};

use rustls::{
    ClientConfig, ClientConnection, StreamOwned,
    pki_types::ServerName,
    version::{TLS12, TLS13},
};
use tempfile::TempDir;
use termirust_sync_protocol::{EndpointChange, Hash, SetupCode};
use termirust_sync_server::{settings::Settings, tls};

struct Admin {
    dir: TempDir,
    port: u16,
    vars: Vec<(&'static str, String)>,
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

    fn serve(&self) -> tokio::runtime::Runtime {
        self.ok(&["endpoint"]);
        let settings = Settings::parse("", |key| {
            self.vars
                .iter()
                .find(|(name, _)| *name == format!("TERMIRUST_SYNC_{key}"))
                .map(|(_, v)| v.clone())
        })
        .expect("settings");
        let (_, certificate) = tls::prepare(&settings, tls::UseKey::Existing).expect("TLS");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind(settings.listen))
            .expect("bind");
        runtime.spawn(async move {
            tls::run(&settings, listener, certificate)
                .await
                .expect("serve")
        });
        self.ok(&["health"]);
        runtime
    }

    fn connect(
        &self,
        tls13: bool,
        pin: Hash,
        host: &str,
    ) -> std::io::Result<StreamOwned<ClientConnection, TcpStream>> {
        let versions = if tls13 { &[&TLS13] } else { &[&TLS12] };
        let config = ClientConfig::builder_with_provider(Arc::new(tls::provider()))
            .with_protocol_versions(versions)
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(tls::LocalPin::Single(pin)))
            .with_no_client_auth();
        let name = ServerName::try_from(host.to_owned()).expect("name");
        let mut client = ClientConnection::new(Arc::new(config), name).expect("client");
        let mut tcp = TcpStream::connect(("127.0.0.1", self.port))?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
        client.complete_io(&mut tcp)?;
        Ok(StreamOwned::new(client, tcp))
    }

    fn get(&self, pin: Hash, host: &str) {
        let mut stream = self.connect(true, pin, host).expect("verified");
        stream
            .write_all(b"GET /v1/none HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("send");
        let mut answer = [0; 12];
        stream.read_exact(&mut answer).expect("answer");
        assert_eq!(&answer, b"HTTP/1.1 404");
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
    let key = pin.fingerprint;
    admin.get(key, "localhost");
    assert!(admin.connect(true, [0; 32], "localhost").is_err());
    let error = admin
        .connect(false, key, "localhost")
        .expect_err("TLS 1.2 was accepted");
    assert!(error.to_string().contains("ProtocolVersion"), "{error}");
    // Nobody who only says hello keeps others out.
    let _idle: Vec<_> = (0..4)
        .map(|_| TcpStream::connect(("127.0.0.1", admin.port)).expect("connected"))
        .collect();
    admin.get(key, "localhost");
    // Works next to the running server.
    admin.ok(&["enroll"]);
    assert_eq!(admin.ok(&["accounts"]), "");
    drop(running);

    // A new address needs consent, because the devices have to hear of it.
    admin.set("TERMIRUST_SYNC_ORIGIN", "https://127.0.0.1");
    for args in [&["serve"][..], &[], &["enroll"], &["endpoint"]] {
        assert!(admin.fails(args).contains("endpoint --apply"), "{args:?}");
    }
    let new = change(&admin.ok(&["endpoint", "--apply"]));
    assert_eq!(new.instance, code.instance);
    assert_eq!(new.endpoint.origin(), "https://127.0.0.1");
    assert_eq!(change(&admin.ok(&["endpoint"])).endpoint, new.endpoint);
    let _running = admin.serve();
    admin.get(key, "127.0.0.1");
    assert!(admin.connect(true, key, "localhost").is_err());
}

#[test]
fn a_backup_is_a_whole_server() {
    let mut admin = Admin::new();
    let old = admin.ok(&["endpoint"]);
    let copy = admin.dir.path().join("copy");
    let path = copy.display().to_string();
    let running = admin.serve();
    let file = admin.dir.path().join("snapshot.db");
    let destination = file.to_str().expect("path");
    let output = admin.run(&["backup", destination]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("TLS key"));
    admin.fails(&["backup", destination]);
    let copy_db = termirust_sync_server::Relay::reopen(&file).expect("restore");
    assert_eq!(copy_db.config().expect("endpoint"), change(&old));
    admin.ok(&["backup", &path, "--replace"]);
    // Only over an older one, and only on request.
    admin.fails(&["backup", &path]);
    admin.ok(&["backup", &path, "--replace"]);
    // This is what completion in a shell makes of it.
    admin.ok(&["backup", &format!("{path}/"), "--replace"]);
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            key.metadata().expect("key").permissions().mode() & 0o777,
            0o600
        );
    }
    let bytes = std::fs::read(&key).expect("the key");
    std::fs::remove_file(&key).expect("deleted");
    for args in [&["serve"][..], &["enroll"], &["endpoint", "--apply"]] {
        assert!(admin.fails(args).contains("is missing"), "{args:?}");
    }
    assert!(!key.exists());
    std::fs::write(&key, bytes).expect("restored");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
            .expect("private key");
    }
    assert_eq!(change(&admin.ok(&["endpoint", "--apply"])).endpoint, old);

    let replacement = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    std::fs::write(&key, replacement.serialize_der()).expect("replace key");
    assert!(admin.fails(&["serve"]).contains("endpoint --apply"));
    let changed = change(&admin.ok(&["endpoint", "--apply"])).endpoint;
    assert_ne!(changed.fingerprint, old.fingerprint);

    let new = change(&admin.ok(&["endpoint", "--new-key"])).endpoint;
    assert!(new != changed && new.origin() == old.origin());
    assert_eq!(change(&admin.ok(&["endpoint"])).endpoint, new);
    let _running = admin.serve();
    admin.get(new.fingerprint, "localhost");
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
    admin.ok(&["health"]);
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
    assert!(ask(admin.port).starts_with("HTTP/1.1 403"));
    drop(running);
    admin.set("TERMIRUST_SYNC_TRUSTED_PROXIES", "127.0.0.1");
    let _running = admin.serve();
    assert!(ask(admin.port).starts_with("HTTP/1.1 404"));
}

#[test]
fn enroll_login_and_revoke_over_pinned_tls() -> anyhow::Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use termirust_sync_protocol::{Action, Chain, Context, Id, Keys, Login, Secret, relay};

    let admin = Admin::new();
    let _server = admin.serve();
    let output = admin.run(&["enroll"]);
    assert!(output.status.success());
    let code = SetupCode::decode(str::from_utf8(&output.stdout)?.trim())?;
    assert!(String::from_utf8_lossy(&output.stderr).contains("15 minutes"));
    let ctx = Context {
        instance: code.instance,
        account: Id::generate()?,
        vault: Id::generate()?,
    };
    let account = format!("{:032x}", u128::from_be_bytes(ctx.account.bytes()));
    let owner = Keys::device(Id::generate()?, &Secret::generate()?, &Secret::generate()?)?;
    let recovery = Keys::recovery(ctx, &Secret::generate()?)?;
    let mut chain = Chain::new(ctx);
    let proposal = chain.propose_manifest(
        Action::Create,
        &owner,
        recovery.bundle(),
        &[owner.bundle()],
        b"",
    )?;
    let upload = relay::Upload {
        header: &proposal.header,
        blob: &proposal.blob,
    }
    .encode_account(&code.token)?;
    let expected = chain.verify_manifest(&proposal.header)?.pin().encode()?;

    let request = |route: &str,
                   body: &[u8],
                   token: &str,
                   expected: u16|
     -> anyhow::Result<Vec<u8>> {
        let mut stream = admin.connect(true, code.endpoint.fingerprint, "localhost")?;
        let method = if token.is_empty() { "POST" } else { "GET" };
        let path = if route.is_empty() {
            String::new()
        } else {
            format!("/{account}/{route}")
        };
        write!(
            stream,
            "{method} /v1/accounts{path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{token}\r\n",
            body.len()
        )?;
        stream.write_all(body)?;
        stream.flush()?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response)?;
        assert!(
            response.starts_with(format!("HTTP/1.1 {expected} ").as_bytes()),
            "{route} expected {expected}"
        );
        let end = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("headers");
        Ok(response.split_off(end + 4))
    };
    assert_eq!(request("", upload.as_ref(), "", 201)?, expected);
    let login = || -> anyhow::Result<String> {
        let challenge = request(
            "challenge",
            &relay::challenge_request(owner.bundle().id()),
            "",
            200,
        )?;
        let proof = Login::sign(ctx, &code.endpoint, &owner, relay::read_hash(&challenge)?)?;
        let token = request("session", &proof.encode(), "", 200)?;
        Ok(format!(
            "Authorization: Bearer {}\r\n",
            URL_SAFE_NO_PAD.encode(token)
        ))
    };
    let session = login()?;
    assert_eq!(request("head", &[], &session, 200)?, expected);
    let listed = admin.ok(&["accounts"]);
    assert!(listed.starts_with(&format!("{account} enabled ")) && listed.trim().ends_with(" MiB"));

    let backup = admin.dir.path().join("live.db");
    admin.ok(&["backup", backup.to_str().expect("path")]);
    let restored = rusqlite::Connection::open(backup)?;
    assert_eq!(
        restored.query_row("SELECT count(*) FROM accounts", [], |row| row
            .get::<_, u32>(0))?,
        1
    );
    assert_eq!(
        restored.query_row("SELECT count(*) FROM sessions", [], |row| row
            .get::<_, u32>(0))?,
        0
    );
    admin.ok(&["disable", &account]);
    assert!(admin.ok(&["accounts"]).contains("disabled"));
    request("head", &[], &session, 401)?;
    admin.ok(&["enable", &account]);
    request("head", &[], &session, 401)?;
    let session = login()?;
    admin.fails(&["delete", &account]);
    assert_eq!(request("head", &[], &session, 200)?, expected);
    let mut confirm = admin
        .command(&["delete", &account])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    writeln!(confirm.stdin.take().expect("input"), "{account}")?;
    assert!(confirm.wait()?.success());
    request("head", &[], &session, 401)?;
    assert!(admin.ok(&["accounts"]).is_empty());
    Ok(())
}

#[test]
fn invalid_settings_never_print_source_lines() {
    let admin = Admin::new();
    let path = admin.dir.path().join("server.toml");
    std::fs::write(&path, "unknown = 'secret-canary'").expect("write");
    let error = admin.fails(&["--config", path.to_str().expect("path"), "serve"]);
    assert_eq!(error.lines().count(), 1);
    assert!(!error.contains("secret-canary"));
}

#[test]
fn health_needs_an_http_response() {
    let mut admin = Admin::new();
    admin.set("TERMIRUST_SYNC_TLS", "proxy");
    admin.set("TERMIRUST_SYNC_TRUSTED_PROXIES", "127.0.0.1");
    admin.set("TERMIRUST_SYNC_CLIENT_IP_HEADER", "x-real-ip");
    let listener = TcpListener::bind(("127.0.0.1", admin.port)).expect("bind");
    let mut probe = admin
        .command(&["health"])
        .stderr(Stdio::null())
        .spawn()
        .expect("probe");
    let (mut tcp, _) = listener.accept().expect("accept");
    tcp.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let mut method = [0; 3];
    tcp.read_exact(&mut method).expect("request");
    assert_eq!(&method, b"GET");
    tcp.write_all(b"not HTTP at all").expect("response");
    assert!(!probe.wait().expect("finished").success());
}
