use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{advance, pause, resume, timeout},
};

use super::*;

struct Web {
    addr: SocketAddr,
    now: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<Result<()>>,
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    use std::fmt::Write;

    let mut out = String::new();
    for b in bytes.as_ref() {
        write!(out, "{b:02x}").expect("string write");
    }
    out
}

fn token(t: &Hash) -> String {
    format!("Authorization: Bearer {}\r\n", URL_SAFE_NO_PAD.encode(t))
}

fn ip(value: &str) -> String {
    format!("X-Client: {value}\r\n")
}

impl Web {
    async fn start(dir: &TempDir, trusted: bool) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");
        let now = Arc::new(AtomicU64::new(2));
        let clock = now.clone();
        let proxy = if trusted {
            Ipv4Addr::LOCALHOST
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        let options = http::Options {
            proxy: Some((
                vec![proxy.into()],
                axum::http::HeaderName::from_static("x-client"),
            )),
            connections: 40,
            requests: 16,
            clock: Arc::new(move || Duration::from_secs(clock.load(Ordering::SeqCst))),
            ..http::Options::default()
        };
        let task = tokio::spawn(http::serve(
            listener,
            dir.path().join("sync.db"),
            1,
            options,
        ));
        Self { addr, now, task }
    }

    async fn stop(self) {
        self.task.abort();
        assert!(self.task.await.expect_err("cancelled").is_cancelled());
        tokio::task::yield_now().await;
    }

    async fn send(&self, request: &[u8]) -> TcpStream {
        let mut socket = TcpStream::connect(self.addr).await.expect("connect");
        socket.write_all(request).await.expect("send");
        socket
    }

    async fn raw(&self, request: &[u8], status: u16) -> Vec<u8> {
        let mut response = Vec::new();
        let mut stream = self.send(request).await;
        timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .expect("response deadline")
            .expect("read");
        let end = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("headers");
        let headers = str::from_utf8(&response[..end])
            .expect("ascii")
            .to_ascii_lowercase();
        assert!(
            headers.starts_with(&format!("http/1.1 {status} ")),
            "{headers}"
        );
        assert!(headers.contains("content-type: application/octet-stream"));
        assert!(headers.contains("cache-control: no-store"));
        assert!(!headers.contains("content-encoding:"));
        assert!(!headers.contains("access-control-"));
        if status == 429 {
            assert!(headers.contains("retry-after: 60"));
        }
        let body = response.split_off(end + 4);
        if status >= 400 || status == 204 {
            assert!(body.is_empty());
        }
        body
    }

    async fn post(&self, path: &str, headers: &str, bytes: &[u8], status: u16) -> Vec<u8> {
        let mut request = format!("POST /v1/accounts{path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\n{headers}Content-Length: {}\r\n\r\n", bytes.len()).into_bytes();
        request.extend_from_slice(bytes);
        self.raw(&request, status).await
    }

    async fn get(&self, path: &str, headers: &str, status: u16) -> Vec<u8> {
        self.raw(
            format!("GET /v1/accounts{path} HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n")
                .as_bytes(),
            status,
        )
        .await
    }

    async fn login(&self, c: &Client, keys: &Keys, endpoint: &Endpoint) -> Result<String> {
        let a = hex(c.a.bytes());
        let d = relay::challenge_request(keys.bundle().id());
        let h = self.post(&format!("/{a}/challenge"), "", &d, 200).await;
        let proof = Login::sign(c.chain.context(), endpoint, keys, relay::read_hash(&h)?)?.encode();
        let path = format!("/{a}/session");
        let t = self.post(&path, "", &proof, 200).await;
        self.post(&path, "", &proof, 401).await;
        Ok(token(&relay::read_hash(&t)?))
    }
}

#[tokio::test]
async fn from_setup_code_to_rotation() -> Test {
    let (dir, mut db) = database();
    let mut c = Client::pending(&mut db)?;
    let other = Client::pending(&mut db)?;
    let endpoint = db.config()?.endpoint;
    let web = Web::start(&dir, false).await;
    let a = format!("/{}", hex(c.a.bytes()));
    for _ in 0..2 {
        assert_eq!(
            web.post("", "", c.body.as_ref(), 201).await,
            c.genesis.encode()?
        );
    }
    web.post("", "", other.body.as_ref(), 507).await;
    let owner = web.login(&c, &c.owner, &endpoint).await?;
    let recovery = web.login(&c, &c.recovery, &endpoint).await?;
    assert_eq!(
        web.get(&format!("{a}/head"), &owner, 200).await,
        c.genesis.encode()?
    );

    let second = device()?;
    let (trusted, invite, commitment) =
        Trusted::commit(&c.chain, &endpoint, c.genesis.head, &c.owner)?;
    let pairs = format!("{a}/pairs");
    let q = format!("{pairs}/{}", hex(invite.slot));
    let reply = format!("{q}/reply");
    let open = format!("{q}/open");
    web.post(&pairs, &recovery, &commitment.encode(), 403).await;
    assert!(
        web.post(&pairs, &owner, &commitment.encode(), 201)
            .await
            .is_empty()
    );
    web.post(&pairs, &owner, &commitment.encode(), 409).await;
    web.get(&reply, &owner, 404).await;
    let digest = relay::read_hash(&web.get(&q, "", 200).await)?;
    let (joined, b2) = NewDevice::fix(invite, digest).join(&second)?;
    let mut bad = b2;
    bad[223] ^= 1;
    web.post(&reply, "", &bad, 422).await;
    web.post(&reply, "", &b2, 204).await;
    let received = web.get(&reply, &owner, 200).await;
    let (opening, compare) = trusted.accept(&received)?.open()?;
    web.post(&open, &owner, &opening, 204).await;
    let (digits, confirm) = compare.digits();
    let (other, accept) = joined.verify(&web.get(&open, "", 200).await)?.digits();
    assert_eq!(digits, other);
    let bundle = confirm.confirm(true, c.chain.pin())?;
    let epoch = c.epoch(Action::Add, vec![c.owner.bundle(), bundle])?;
    let body = upload(&epoch).encode_epoch()?;
    let epochs = format!("{a}/epochs");
    let m = c.chain.verify_manifest(&epoch.header)?;
    assert_eq!(
        web.post(&epochs, &owner, &body, 201).await,
        m.pin().encode()?
    );
    web.get(&open, "", 410).await;
    web.get(&format!("{a}/head"), &owner, 401).await;
    let guest = web.login(&c, &second, &endpoint).await?;
    let owner = web.login(&c, &c.owner, &endpoint).await?;
    assert_eq!(
        web.post(&epochs, &owner, &body, 200).await,
        m.pin().encode()?
    );
    let after = format!("{a}/after/{}/{}", hex([0; 32]), hex(m.pin().head));
    let page = web.get(&after, &guest, 200).await;
    let objects = relay::decode_after(&page)?;
    let history = accept.confirm(true)?.advance(objects[0])?;
    let Object::Manifest(add) = objects[1] else {
        panic!("missing add")
    };
    let (_, verified) = history.verify_add(add)?;
    let blob = web
        .get(&format!("{a}/blob/{}", hex(verified.digest())), &guest, 200)
        .await;
    verified.open(&second, &blob)?;
    c.key = m.open(&c.owner, &blob)?.0;
    let batch = c.batch()?;
    let body = upload(&batch).encode_batch()?;
    let pin = c.chain.verify_batch(&batch.header)?.pin();
    for status in [201, 200] {
        assert_eq!(
            web.post(&format!("{a}/batches"), &owner, &body, status)
                .await,
            pin.encode()?
        );
    }
    assert_eq!(
        web.get(&format!("{a}/blob/{}", hex(hash(&batch.blob))), &guest, 200)
            .await,
        batch.blob
    );
    for n in 1..=4 {
        web.post(&pairs, &owner, &slot(n), if n == 4 { 429 } else { 201 })
            .await;
    }
    db.db.execute_batch("DROP TABLE challenges")?;
    web.post(&format!("{a}/challenge"), "", &[1; 16], 503).await;
    web.stop().await;
    Ok(())
}

fn post_headers(path: &str, headers: &str) -> String {
    format!(
        "POST /v1/accounts{path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\n{headers}\r\n"
    )
}

#[tokio::test]
async fn strict_wire_and_streaming_caps() -> Test {
    let (dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let owner = token(&c.login(&mut db, &c.owner)?);
    let web = Web::start(&dir, false).await;
    let a = format!("/{}", hex(c.a.bytes()));
    let head = format!("{a}/head");
    web.get(&head, &owner, 200).await;
    web.get(&format!("{head}?"), &owner, 400).await;
    web.get(&format!("{head}/"), &owner, 404).await;
    web.get(&format!("/{}/head", "AA".repeat(16)), &owner, 400)
        .await;
    web.get(&format!("{a}/blob/{}", "a".repeat(63)), &owner, 400)
        .await;
    web.get(&format!("{a}/pairs/%61{}", "a".repeat(31)), &owner, 400)
        .await;
    web.get(&head, &format!("{owner}Origin: null\r\n"), 403)
        .await;
    web.get(&head, &format!("{owner}{owner}"), 401).await;
    web.get(&head, &owner.replace("\r\n", "=\r\n"), 401).await;
    web.get(&head, &format!("{owner}Content-Length: 1\r\n"), 400)
        .await;
    web.raw(format!("GET /v1/accounts{head} HTTP/1.1\r\n{owner}Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n").as_bytes(),400).await;
    let challenge = format!("{a}/challenge");
    web.post(&challenge, "Content-Encoding: gzip\r\n", &[1; 16], 400)
        .await;
    web.post(&challenge, "", &[0; relay::MAX_CONTROL], 400)
        .await;
    web.post(&challenge, "", &[0; relay::MAX_CONTROL + 1], 413)
        .await;
    let coded = post_headers(&challenge, "Transfer-Encoding: gzip, chunked\r\n");
    web.raw(
        format!("{coded}10\r\n0123456789abcdef\r\n0\r\n\r\n").as_bytes(),
        400,
    )
    .await;
    let chunks = post_headers(&challenge, "Transfer-Encoding: chunked\r\n");
    web.raw(
        format!("{chunks}1\r\na\r\nf\r\n{}\r\n0\r\n\r\n", "a".repeat(15)).as_bytes(),
        200,
    )
    .await;
    web.raw(
        format!("{chunks}800\r\n{}\r\n1\r\nb\r\n0\r\n\r\n", "a".repeat(2048)).as_bytes(),
        413,
    )
    .await;
    for (path, cap, blob_cap, offset) in [
        (
            String::new(),
            relay::MAX_ACCOUNT_BODY,
            protocol::MAX_SNAPSHOT,
            32,
        ),
        (
            format!("{a}/epochs"),
            relay::MAX_EPOCH_BODY,
            protocol::MAX_SNAPSHOT,
            0,
        ),
        (
            format!("{a}/batches"),
            relay::MAX_BATCH_BODY,
            protocol::MAX_BATCH,
            0,
        ),
    ] {
        let headers = format!("{owner}Content-Length: {}\r\n", cap + 1);
        web.raw(post_headers(&path, &headers).as_bytes(), 413).await;
        for (prefix, limit) in [(offset, protocol::MAX_HEADER), (offset + 4, blob_cap)] {
            let mut request =
                post_headers(&path, &format!("{owner}Transfer-Encoding: chunked\r\n")).into_bytes();
            request.extend_from_slice(format!("{:x}\r\n", prefix + 3).as_bytes());
            request.extend(vec![0; prefix]);
            let size = ((limit + 1) as u32).to_be_bytes();
            request.extend_from_slice(&size[..3]);
            request.extend_from_slice(b"\r\n1\r\n");
            request.push(size[3]);
            request.extend_from_slice(b"\r\n");
            // No final chunk: the response must precede the missing data.
            web.raw(&request, 413).await;
        }
    }
    web.stop().await;
    Ok(())
}

#[tokio::test]
async fn rolling_limits_follow_ips_accounts_sessions_and_devices() -> Test {
    let (dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let t1 = token(&c.login(&mut db, &c.owner)?);
    let t2 = token(&c.login(&mut db, &c.owner)?);
    let a = format!("/{}", hex(c.a.bytes()));
    let b = format!("/{}", hex(Id::generate()?.bytes()));
    let web = Web::start(&dir, true).await;
    let first = ip("2001:db8::1");
    let same = ip("2001:db8::ffff");
    let other = ip("2001:db8:0:1::1");
    let q = format!("pairs/{}", hex([2; 16]));
    for (route, limit, status) in [
        ("challenge", 20, 200),
        ("session", 20, 401),
        (&format!("{q}/reply"), 10, 404),
    ] {
        let path = format!("{a}/{route}");
        for _ in 0..limit {
            web.post(&path, &first, &[1; 16], status).await;
        }
        web.post(&path, &other, &[1; 16], 429).await;
        web.post(&format!("{b}/{route}"), &same, &[1; 16], 429)
            .await;
        web.post(&format!("{b}/{route}"), &other, &[1; 16], status)
            .await;
    }
    let head = format!("{a}/head");
    let guest = format!("{a}/{q}");
    for _ in 0..60 {
        web.get(&guest, &first, 404).await;
    }
    web.get(&guest, &same, 429).await;
    web.get(&guest, &other, 404).await;
    for _ in 0..120 {
        web.get(&head, &format!("{first}{t1}"), 200).await;
    }
    web.get(&head, &format!("{same}{t2}"), 429).await;
    web.get(&head, &format!("{other}{t1}"), 429).await;
    web.get(&head, &format!("{other}{t2}"), 200).await;
    let batches = format!("{a}/batches");
    for _ in 0..60 {
        web.post(&batches, &format!("{first}{t1}"), &[], 400).await;
    }
    let headers = format!("{other}{t2}Content-Length: 100\r\n");
    web.raw(post_headers(&batches, &headers).as_bytes(), 429)
        .await;

    web.post("", &first, &[], 400).await;
    web.now.store(30, Ordering::SeqCst);
    for _ in 0..4 {
        web.post("", &first, &[], 400).await;
    }
    web.now.store(61, Ordering::SeqCst);
    web.post("", &same, &[], 429).await;
    web.now.store(62, Ordering::SeqCst);
    web.post("", &same, &[], 400).await;
    web.post("", &first, &[], 429).await;
    web.post(&batches, &format!("{other}{t2}"), &[], 400).await;
    web.stop().await;
    Ok(())
}

#[tokio::test]
async fn only_single_trusted_ips_count_and_a_flood_cannot_evict_live_keys() {
    let (dir, _db) = database();
    let path = format!("/{}/pairs/{}", "11".repeat(16), "22".repeat(16));
    let direct = Web::start(&dir, false).await;
    for n in 1..=61 {
        direct
            .get(
                &path,
                &ip(&format!("192.0.2.{n}")),
                if n <= 60 { 404 } else { 429 },
            )
            .await;
    }
    direct.stop().await;
    let web = Web::start(&dir, true).await;
    let first = ip("192.0.2.1");
    for bad in [
        "",
        &format!("{first}{first}"),
        &ip("1.1.1.1, 2.2.2.2"),
        &ip("unknown"),
    ] {
        web.get(&path, bad, 400).await;
    }
    for _ in 0..60 {
        web.get(&path, &first, 404).await;
    }
    for n in 1..=4096 {
        let address = format!("2001:db8:{n:x}::1");
        web.get(&path, &ip(&address), if n < 4096 { 404 } else { 429 })
            .await;
    }
    web.get(&path, &ip("::ffff:192.0.2.1"), 429).await;
    web.get(&path, &ip("2001:db8:1::1"), 404).await;
    web.now.store(62, Ordering::SeqCst);
    web.get(&path, &ip("192.0.2.2"), 404).await;
    web.stop().await;
}

async fn elapse(secs: u64) {
    pause();
    advance(Duration::from_secs(secs)).await;
    resume();
}

async fn closed(mut stream: TcpStream) {
    let mut buf = [0; 1];
    let read = timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("deadline");
    assert!(matches!(read, Ok(0) | Err(_)));
}

#[tokio::test]
async fn slow_headers_bodies_and_connection_limits() -> Test {
    let (dir, _db) = database();
    let web = Web::start(&dir, false).await;
    let path = format!("/{}/challenge", "11".repeat(16));
    let pending = "Expect: 100-continue\r\nContent-Length: 16\r\n";
    let mut bodies = Vec::new();
    for n in 0..16 {
        let route = if n < 2 { "" } else { &path };
        let mut stream = web.send(post_headers(route, pending).as_bytes()).await;
        let mut buf = [0; 25];
        timeout(Duration::from_secs(2), stream.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"HTTP/1.1 100 Continue\r\n\r\n");
        bodies.push(stream);
        if n == 1 {
            web.raw(post_headers("", pending).as_bytes(), 429).await;
        }
    }
    web.raw(post_headers(&path, pending).as_bytes(), 429).await;
    elapse(61).await;
    for stream in bodies {
        closed(stream).await;
    }
    web.post(&path, "", &[1; 16], 200).await;

    // Occupy the whole pool behind a competing SQLite writer. Time out the
    // handlers while their blocking jobs still own the four connections.
    let mut db = Relay::reopen(dir.path().join("sync.db"))?;
    let writer = db.write()?;
    let mut blocked = Vec::new();
    for _ in 0..4 {
        let mut stream = web.send(post_headers(&path, pending).as_bytes()).await;
        let mut buf = [0; 25];
        timeout(Duration::from_secs(2), stream.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"HTTP/1.1 100 Continue\r\n\r\n");
        stream.write_all(&[1; 16]).await?;
        blocked.push(stream);
    }
    let probe = format!("/{}/pairs/{}", "11".repeat(16), "22".repeat(16));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        timeout(Duration::from_millis(100), web.get(&probe, "", 404))
            .await
            .is_err()
    );
    elapse(61).await;
    for stream in blocked {
        closed(stream).await;
    }
    drop(writer);
    web.post(&path, "", &[1; 16], 200).await;

    let mut partial = Vec::new();
    for _ in 0..32 {
        partial.push(web.send(b"GET /v1/accounts HTTP/1.1\r\nHost: ").await);
    }
    let mut waiting = web
        .send(b"GET /v1/accounts HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    assert!(
        timeout(Duration::from_millis(100), waiting.read_u8())
            .await
            .is_err()
    );
    elapse(11).await;
    for stream in partial {
        closed(stream).await;
    }
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), waiting.read_to_end(&mut response)).await??;
    assert!(response.starts_with(b"HTTP/1.1 404"));
    for oversized in [
        "X: a\r\n".repeat(33),
        format!("X: {}\r\n", "a".repeat(16384)),
    ] {
        let mut stream = web
            .send(format!("GET / HTTP/1.1\r\n{oversized}\r\n").as_bytes())
            .await;
        let mut status = [0; 12];
        timeout(Duration::from_secs(2), stream.read_exact(&mut status)).await??;
        assert_eq!(&status, b"HTTP/1.1 431");
    }
    web.stop().await;
    Ok(())
}

#[tokio::test]
async fn one_network_cannot_take_all_connections() -> Test {
    let (dir, _db) = database();
    let request = b"GET /v1/accounts HTTP/1.1\r\nHost: localhost\r\nX-Client: 192.0.2.1\r\n\r\n";
    for is_proxy in [false, true] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let mut options = http::Options::default();
        if is_proxy {
            let header = axum::http::HeaderName::from_static("x-client");
            options.proxy = Some((vec![Ipv4Addr::LOCALHOST.into()], header));
        }
        let task = tokio::spawn(http::serve(
            listener,
            dir.path().join("sync.db"),
            1,
            options,
        ));
        let mut idle = Vec::new();
        for _ in 0..8 {
            idle.push(TcpStream::connect(addr).await?);
        }
        let mut stream = TcpStream::connect(addr).await?;
        // The end of the connection can come before all of it was sent.
        let _ = stream.write_all(request).await;
        if is_proxy {
            let mut answer = Vec::new();
            timeout(Duration::from_secs(2), stream.read_to_end(&mut answer)).await??;
            assert!(answer.starts_with(b"HTTP/1.1 404"));
        } else {
            closed(stream).await;
            // Places are free again as soon as somebody leaves.
            let mut released = idle.pop().expect("held connection");
            released.write_all(request).await?;
            timeout(
                Duration::from_secs(2),
                released.read_to_end(&mut Vec::new()),
            )
            .await??;
            let mut stream = TcpStream::connect(addr).await?;
            stream.write_all(request).await?;
            let mut answer = Vec::new();
            timeout(Duration::from_secs(2), stream.read_to_end(&mut answer)).await??;
            assert!(answer.starts_with(b"HTTP/1.1 404"));
        }
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn stalled_tls_handshakes_count_towards_the_peer_limit_and_expire() -> Test {
    let dir = tempfile::tempdir()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let settings = settings::Settings {
        data: dir.path().to_owned(),
        origin: "https://localhost".into(),
        listen: addr,
        accounts: 8,
        tls: settings::Tls::SelfSigned,
    };
    let (endpoint, certificate) = tls::prepare(&settings, tls::UseKey::CreateMissing)?;
    Relay::open(dir.path().join("relay.db"), endpoint)?;
    let task = tokio::spawn(async move { tls::run(&settings, listener, certificate).await });
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(TcpStream::connect(addr).await?);
    }
    closed(TcpStream::connect(addr).await?).await;
    elapse(11).await;
    for stream in held {
        closed(stream).await;
    }
    task.abort();
    Ok(())
}

#[tokio::test]
async fn one_client_behind_the_proxy_cannot_take_all_requests() -> Test {
    let (dir, _db) = database();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let header = axum::http::HeaderName::from_static("x-client");
    let options = http::Options {
        proxy: Some((vec![Ipv4Addr::LOCALHOST.into()], header)),
        ..http::Options::default()
    };
    let task = tokio::spawn(http::serve(
        listener,
        dir.path().join("sync.db"),
        1,
        options,
    ));
    let path = format!("/{}/challenge", "11".repeat(16));
    let start = async |client: &str, admitted: bool| -> std::io::Result<TcpStream> {
        let headers =
            format!("X-Client: {client}\r\nExpect: 100-continue\r\nContent-Length: 16\r\n");
        let mut stream = TcpStream::connect(addr).await?;
        stream
            .write_all(post_headers(&path, &headers).as_bytes())
            .await?;
        if admitted {
            let mut interim = [0; 25];
            timeout(Duration::from_secs(5), stream.read_exact(&mut interim)).await??;
            assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        Ok(stream)
    };
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(start("192.0.2.1", true).await?);
    }
    for (client, status) in [("192.0.2.1", "429"), ("192.0.2.2", "200")] {
        let mut stream = start(client, status == "200").await?;
        if status == "200" {
            stream.write_all(&[1; 16]).await?;
        }
        let mut answer = [0; 12];
        timeout(Duration::from_secs(5), stream.read_exact(&mut answer)).await??;
        assert_eq!(answer, format!("HTTP/1.1 {status}").as_bytes(), "{client}");
    }
    // Places come back when somebody gives up.
    for mut stream in held {
        stream.shutdown().await?;
        let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut Vec::new())).await?;
    }
    let mut stream = start("192.0.2.1", true).await?;
    stream.write_all(&[1; 16]).await?;
    let mut answer = [0; 12];
    timeout(Duration::from_secs(5), stream.read_exact(&mut answer)).await??;
    assert_eq!(&answer, b"HTTP/1.1 200");
    task.abort();
    Ok(())
}
