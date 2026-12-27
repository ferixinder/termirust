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

use termirust_sync_protocol::signin::{
    Attempt, Locker, Password, Registration, Setup, UserName,
    messages::{self, Entry},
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
            signin: Some(Arc::new(Setup::generate().expect("setup"))),
            clock: Arc::new(move || Duration::from_secs(clock.load(Ordering::SeqCst))),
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

    async fn sign_in(&self, path: &str, headers: &str, bytes: &[u8], status: u16) -> Vec<u8> {
        let length = bytes.len();
        let start = format!("POST /v1/signin{path} HTTP/1.1\r\nHost: localhost\r\n");
        let kind = "Content-Type: application/octet-stream\r\n";
        let mut request =
            format!("{start}{kind}{headers}Content-Length: {length}\r\n\r\n").into_bytes();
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
        "X: a\r\n".repeat(65),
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
            idle.pop();
            tokio::time::sleep(Duration::from_millis(100)).await;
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
    let start = async |client: &str| -> std::io::Result<TcpStream> {
        let headers = format!("X-Client: {client}\r\nContent-Length: 16\r\n");
        let mut stream = TcpStream::connect(addr).await?;
        stream
            .write_all(post_headers(&path, &headers).as_bytes())
            .await?;
        Ok(stream)
    };
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(start("192.0.2.1").await?);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    for (client, status) in [("192.0.2.1", "429"), ("192.0.2.2", "200")] {
        let mut stream = start(client).await?;
        // The refusal can come first.
        let _ = stream.write_all(&[1; 16]).await;
        let mut answer = [0; 12];
        timeout(Duration::from_secs(5), stream.read_exact(&mut answer)).await??;
        assert_eq!(answer, format!("HTTP/1.1 {status}").as_bytes(), "{client}");
    }
    // Places come back when somebody gives up.
    drop(held);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut stream = start("192.0.2.1").await?;
    stream.write_all(&[1; 16]).await?;
    let mut answer = [0; 12];
    timeout(Duration::from_secs(5), stream.read_exact(&mut answer)).await??;
    assert_eq!(&answer, b"HTTP/1.1 200");
    task.abort();
    Ok(())
}

fn name(text: &str) -> UserName {
    UserName::new(text).expect("name")
}

fn password(text: &str) -> Password {
    Password::new(text).expect("password")
}

/// Sets a password over the wire. The relay cannot look into the locker.
async fn set_password(
    web: &Web,
    client: &Client,
    bearer: &str,
    (name, password): (&UserName, &Password),
    (before, device): (Option<Id>, Id),
    status: u16,
) -> Test {
    let path = format!("/{}/signin", hex(client.a.bytes()));
    let (registration, request) = Registration::start(name, password)?;
    let body = messages::encode_registration(name, &request)?;
    let answer = web.post(&format!("{path}/start"), bearer, &body, 200).await;
    let locker = Locker {
        context: client.chain.context(),
        genesis: client.genesis.head,
        pin: client.chain.pin(),
        device,
        signing: Secret::generate()?,
        wrapping: Secret::generate()?,
    };
    let response = messages::decode_registration_answer(&answer)?;
    let (record, locker) = registration.finish(response, &locker)?;
    let entry = Entry {
        name: name.clone(),
        before,
        device,
        record,
        locker,
    };
    let body = entry.encode()?;
    web.post(&path, bearer, &body, status).await;
    if status == 204 {
        // The same again after a lost answer.
        web.post(&path, bearer, &body, 204).await;
    }
    Ok(())
}

async fn sign_in(
    web: &Web,
    headers: &str,
    name: &UserName,
    password: &Password,
) -> std::result::Result<Option<(Endpoint, Locker)>, Box<dyn std::error::Error>> {
    let (attempt, request) = Attempt::start(name, password)?;
    let body = messages::encode_login(name, &request)?;
    let answer = web.sign_in("", headers, &body, 200).await;
    let (login, response) = messages::decode_login_answer(&answer)?;
    let path = format!("/{}", hex(login));
    let Ok((proven, proof)) = attempt.finish(response) else {
        // A guesser would not even ask.
        web.sign_in(&path, headers, &[1; 64], 401).await;
        return Ok(None);
    };
    let answer = web.sign_in(&path, headers, &proof, 200).await;
    // Works once.
    web.sign_in(&path, headers, &proof, 401).await;
    Ok(Some(proven.open(&answer)?))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_signs_in_until_its_device_leaves() -> Test {
    let (dir, mut db) = database();
    let mut client = Client::new(&mut db)?;
    let endpoint = db.config()?.endpoint;
    let web = Web::start(&dir, true).await;
    let current = format!("/{}/signin", hex(client.a.bytes()));
    let mut addresses = (1..).map(|n| ip(&format!("192.0.2.{n}")));
    let mut from = || addresses.next().expect("address");
    let (ferit, right) = (name("ferit"), password("correct horse battery"));

    // Only for a device on the list.
    let signin = || Keys::signin(&Secret::generate()?, &Secret::generate()?);
    let (first, second) = (signin()?, signin()?);
    let id = |keys: &Keys| keys.bundle().id().expect("id");
    let owner = client.login(&mut db, &client.owner)?;
    let bearer = |bearer: &Hash, from: String| format!("{}{from}", token(bearer));
    web.get(&current, &bearer(&owner, from()), 404).await;
    let head = bearer(&owner, from());
    set_password(
        &web,
        &client,
        &head,
        (&ferit, &right),
        (None, id(&first)),
        409,
    )
    .await?;
    // No computer can be the sign-in device.
    let computer = (None, id(&client.owner));
    set_password(&web, &client, &head, (&ferit, &right), computer, 409).await?;
    let listed = |all: &[&Keys]| all.iter().map(|keys| keys.bundle()).collect::<Vec<_>>();
    let add = client.epoch(Action::Add, listed(&[&client.owner, &first]))?;
    client.advance(&mut db, &owner, &add)?;
    let owner = client.login(&mut db, &client.owner)?;
    let head = bearer(&owner, from());
    set_password(
        &web,
        &client,
        &head,
        (&ferit, &right),
        (None, id(&first)),
        204,
    )
    .await?;
    let known = web.get(&current, &bearer(&owner, from()), 200).await;
    assert_eq!(
        messages::decode_current(&known)?,
        (ferit.clone(), id(&first))
    );

    // A wrong password and an unknown name get the same kind of answers.
    let wrong = password("correct horse batterz");
    assert!(sign_in(&web, &from(), &ferit, &wrong).await?.is_none());
    let nobody = name("nobody");
    assert!(sign_in(&web, &from(), &nobody, &right).await?.is_none());
    let opened = sign_in(&web, &from(), &ferit, &right).await?;
    let (place, locker) = opened.expect("signed in");
    assert_eq!(place, endpoint);
    assert_eq!(locker.device, id(&first));

    // Another computer was faster, or did not know about the one before.
    let add = client.epoch(Action::Add, listed(&[&client.owner, &first, &second]))?;
    client.advance(&mut db, &owner, &add)?;
    let owner = client.login(&mut db, &client.owner)?;
    let new = password("another good password");
    let head = bearer(&owner, from());
    set_password(
        &web,
        &client,
        &head,
        (&ferit, &new),
        (None, id(&second)),
        409,
    )
    .await?;
    let change = (Some(id(&first)), id(&second));
    set_password(&web, &client, &head, (&ferit, &new), change, 204).await?;
    assert!(sign_in(&web, &from(), &ferit, &right).await?.is_none());
    assert!(sign_in(&web, &from(), &ferit, &new).await?.is_some());

    // A login that has begun does not outlive a lock.
    let (attempt, request) = Attempt::start(&ferit, &new)?;
    let body = messages::encode_login(&ferit, &request)?;
    let answer = web.sign_in("", &from(), &body, 200).await;
    let (login, response) = messages::decode_login_answer(&answer)?;
    let (_, proof) = attempt.finish(response)?;
    db.disable(client.a)?;
    let path = format!("/{}", hex(login));
    web.sign_in(&path, &from(), &proof, 401).await;
    assert!(sign_in(&web, &from(), &ferit, &new).await?.is_none());
    db.enable(client.a)?;
    assert!(sign_in(&web, &from(), &ferit, &new).await?.is_some());

    // The one before leaves without a trace, and the current one takes the password along.
    let owner = client.login(&mut db, &client.owner)?;
    let remove = client.epoch(Action::Remove, listed(&[&client.owner, &second]))?;
    client.advance(&mut db, &owner, &remove)?;
    assert!(db.has_signins()?);
    let owner = client.login(&mut db, &client.owner)?;
    let remove = client.epoch(Action::Remove, listed(&[&client.owner]))?;
    client.advance(&mut db, &owner, &remove)?;
    assert!(!db.has_signins()?);
    assert!(sign_in(&web, &from(), &ferit, &new).await?.is_none());
    web.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn guesses_are_counted_when_they_begin() -> Test {
    let (dir, mut db) = database();
    Client::new(&mut db)?;
    let web = Web::start(&dir, true).await;
    let guess = |name: &UserName| -> Result<Vec<u8>> {
        let (_, request) = Attempt::start(name, &password("correct horse battery"))?;
        Ok(messages::encode_login(name, &request)?)
    };
    let nobody = name("nobody");
    let body = guess(&nobody)?;
    // Three that wait for their second request, then no more from there.
    for status in [200, 200, 200, 429] {
        web.sign_in("", &ip("192.0.2.1"), &body, status).await;
    }
    // Ten in a minute for each name, from wherever.
    for n in 0..6 {
        web.sign_in("", &ip(&format!("192.0.2.1{n}")), &body, 200)
            .await;
    }
    web.sign_in("", &ip("192.0.2.20"), &body, 429).await;
    let other = guess(&name("somebody"))?;
    web.sign_in("", &ip("192.0.2.20"), &other, 200).await;
    // Nine have begun so far. One hundred in a day.
    let mut left = 100 - 9;
    let mut n = 0;
    while left > 0 {
        web.now.fetch_add(61, Ordering::SeqCst);
        for _ in 0..left.min(10) {
            n += 1;
            let from = ip(&format!("198.51.100.{}", n % 250));
            web.sign_in("", &from, &body, 200).await;
            left -= 1;
        }
    }
    web.now.fetch_add(61, Ordering::SeqCst);
    web.sign_in("", &ip("203.0.113.1"), &body, 429).await;
    web.sign_in("", &ip("203.0.113.1"), &other, 200).await;
    web.now.fetch_add(24 * 60 * 60, Ordering::SeqCst);
    web.sign_in("", &ip("203.0.113.1"), &body, 200).await;

    // Nonsense costs nothing but a place in the count of the address.
    web.sign_in("", &ip("203.0.113.2"), &body[1..], 400).await;
    web.sign_in(
        &format!("/{}", "0".repeat(32)),
        &ip("203.0.113.2"),
        &[1; 63],
        400,
    )
    .await;
    web.sign_in(
        &format!("/{}", "0".repeat(32)),
        &ip("203.0.113.2"),
        &[1; 64],
        401,
    )
    .await;
    web.stop().await;
    Ok(())
}

/// Asks as a browser does. Returns the status, the headers and the body.
async fn browse(web: &Web, request: &str, headers: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    let length = match request.starts_with("GET") {
        true => String::new(),
        false => format!("Content-Length: {}\r\n", body.len()),
    };
    let start = format!("{request} HTTP/1.1\r\nHost: localhost\r\n{headers}{length}\r\n");
    let mut stream = web.send(&[start.as_bytes(), body].concat()).await;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("read");
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n");
    let content = answer.split_off(end.expect("headers") + 4);
    let head = String::from_utf8(answer).expect("text");
    let status = head[9..12].parse().expect("status");
    (status, head, content)
}

const ORIGIN: &str = "Origin: https://relay.example\r\n";
const JSON: &str = "Content-Type: application/json\r\n";

/// Signs in on the page. Returns the cookie as a header.
async fn enter(
    web: &Web,
    from: &str,
    name: &UserName,
    password: &Password,
) -> std::result::Result<String, Box<dyn std::error::Error>> {
    let (attempt, request) = Attempt::start(name, password)?;
    let body = messages::encode_login(name, &request)?;
    let headers = format!("{from}{ORIGIN}Content-Type: application/octet-stream\r\n");
    let (status, _, answer) = browse(web, "POST /web/login", &headers, &body).await;
    assert_eq!(status, 200);
    let (login, response) = messages::decode_login_answer(&answer)?;
    let (_, proof) = attempt.finish(response)?;
    let path = format!("POST /web/login/{}", hex(login));
    let (status, head, body) = browse(web, &path, &headers, &proof).await;
    // Not even the encrypted locker comes back.
    assert_eq!((status, body.len()), (204, 0));
    let mut lines = head.lines();
    let cookie = lines.find_map(|line| line.strip_prefix("set-cookie: "));
    let (value, rules) = cookie.expect("cookie").split_once(';').expect("rules");
    for rule in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(rules.contains(rule), "{rules}");
    }
    let (status, head, _) = browse(web, &path, &headers, &proof).await;
    assert_eq!((status, head.contains("set-cookie")), (401, false));
    Ok(format!("{from}Cookie: a=b; {value}\r\n"))
}

async fn state(web: &Web, session: &str) -> Option<serde_json::Value> {
    let (status, head, body) = browse(web, "GET /web/state", session, &[]).await;
    if status == 401 {
        return None;
    }
    assert_eq!(status, 200);
    assert!(head.contains("content-type: application/json") && head.contains("no-store"));
    Some(serde_json::from_slice(&body).expect("json"))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_page_shows_and_locks_computers() -> Test {
    let (dir, mut db) = database();
    let mut client = Client::new(&mut db)?;
    let second = Client::new(&mut db)?;
    let endpoint = db.config()?.endpoint;
    let web = Web::start(&dir, true).await;
    let mut addresses = (1..).map(|n| ip(&format!("192.0.2.{n}")));
    let mut from = || addresses.next().expect("address");

    for (path, kind) in [
        ("/", "text/html; charset=utf-8"),
        ("/panel.js", "text/javascript; charset=utf-8"),
        ("/signin.wasm", "application/wasm"),
    ] {
        let (status, head, body) = browse(&web, &format!("GET {path}"), &from(), &[]).await;
        assert_eq!((status, body.is_empty()), (200, false));
        assert!(head.contains(&format!("content-type: {kind}\r\n")));
        assert!(head.contains("content-security-policy: default-src 'none';"));
        assert!(head.contains("x-content-type-options: nosniff"));
    }

    // The first computer sets a password and says its name.
    let first = Keys::signin(&Secret::generate()?, &Secret::generate()?)?;
    let listed = |all: &[&Keys]| all.iter().map(|keys| keys.bundle()).collect::<Vec<_>>();
    let owner = client.login(&mut db, &client.owner)?;
    let add = client.epoch(Action::Add, listed(&[&client.owner, &first]))?;
    client.advance(&mut db, &owner, &add)?;
    let owner = client.login(&mut db, &client.owner)?;
    let device = client.owner.bundle().id().expect("id");
    let head = format!("{}{}", token(&owner), from());
    let (ferit, right) = (name("ferit"), password("correct horse battery"));
    let entry = (None, first.bundle().id().expect("id"));
    set_password(&web, &client, &head, (&ferit, &right), entry, 204).await?;
    let path = format!("/{}/name", hex(client.a.bytes()));
    web.post(&path, &head, "Büro <b>".as_bytes(), 204).await;
    web.post(&path, &head, b"line\nbreak", 400).await;
    web.post(&path, &head, &[b'a'; 65], 400).await;
    web.post(&path, &from(), b"name", 401).await;

    assert!(state(&web, &from()).await.is_none());
    let session = enter(&web, &from(), &ferit, &right).await?;
    let shown = state(&web, &session).await.expect("signed in");
    assert_eq!(
        (&shown["name"], &shown["admin"]),
        (&"ferit".into(), &true.into())
    );
    // The one of the password is not among them.
    let computers = shown["computers"].as_array().expect("a list");
    assert_eq!(computers.len(), 1);
    assert_eq!(computers[0]["name"], "Büro <b>");
    assert_eq!(computers[0]["id"], hex(device.bytes()));
    assert!(computers[0]["seen"].is_number());
    assert_eq!(shown["accounts"].as_array().expect("a list").len(), 2);

    // Only from the page itself.
    let lock = |locked: bool, device: Id| {
        let device = hex(device.bytes());
        format!("{{\"device\":\"{device}\",\"locked\":{locked}}}").into_bytes()
    };
    let own = format!("{session}{ORIGIN}{JSON}");
    let body = lock(true, device);
    for (headers, status) in [
        (format!("{session}{JSON}"), 403),
        (
            format!("{session}Origin: https://evil.example\r\n{JSON}"),
            403,
        ),
        (
            format!("{session}{ORIGIN}Content-Type: text/plain\r\n"),
            400,
        ),
        (format!("{}{ORIGIN}{JSON}", from()), 401),
    ] {
        assert_eq!(
            browse(&web, "POST /web/lock", &headers, &body).await.0,
            status
        );
    }
    let heads = format!("/{}/head", hex(client.a.bytes()));
    web.get(&heads, &head, 200).await;

    // A locked computer is out at once, and knows why once it has proven who it is.
    let (status, ..) = browse(&web, "POST /web/lock", &own, &body).await;
    assert_eq!(status, 204);
    web.get(&heads, &head, 401).await;
    assert!(matches!(
        client.login(&mut db, &client.owner),
        Err(Error::Forbidden)
    ));
    let shown = state(&web, &session).await.expect("signed in");
    assert_eq!(shown["computers"][0]["locked"], true);
    browse(&web, "POST /web/lock", &own, &lock(false, device)).await;
    let owner = client.login(&mut db, &client.owner)?;
    // Neither the one of the password nor one of somebody else.
    let foreign = second.owner.bundle().id().expect("id");
    for other in [first.bundle().id().expect("id"), foreign] {
        let (status, ..) = browse(&web, "POST /web/lock", &own, &lock(true, other)).await;
        assert_eq!(status, 404);
    }

    // The admin locks others out, but not themselves.
    let disable = |account: Id| {
        let account = hex(account.bytes());
        format!("{{\"account\":\"{account}\",\"disabled\":true}}").into_bytes()
    };
    let guest = second.login(&mut db, &second.owner)?;
    let (status, ..) = browse(&web, "POST /web/account", &own, &disable(second.a)).await;
    assert_eq!(status, 204);
    assert!(db.head(second.a, &guest, 2).is_err());
    let (status, ..) = browse(&web, "POST /web/account", &own, &disable(client.a)).await;
    assert_eq!(status, 403);
    let (status, _, code) = browse(&web, "POST /web/enroll", &own, b"{}").await;
    assert_eq!(status, 200);
    let code: serde_json::Value = serde_json::from_slice(&code)?;
    let code = termirust_sync_protocol::SetupCode::decode(code["code"].as_str().expect("code"))?;
    assert_eq!(code.endpoint, endpoint);
    db.set_admin(client.a, false)?;
    let shown = state(&web, &session).await.expect("signed in");
    assert!(shown["accounts"].is_null());
    for (path, body) in [("account", disable(second.a)), ("enroll", b"{}".to_vec())] {
        let (status, ..) = browse(&web, &format!("POST /web/{path}"), &own, &body).await;
        assert_eq!(status, 403);
    }

    // Signing out ends one session, and time and another password end them all.
    let other = enter(&web, &from(), &ferit, &right).await?;
    let (status, head, _) = browse(&web, "POST /web/logout", &own, b"{}").await;
    assert_eq!((status, head.contains("Max-Age=0")), (204, true));
    assert!(state(&web, &session).await.is_none());
    assert!(state(&web, &other).await.is_some());
    // The new password has the same device.
    let bearer = client.login(&mut db, &client.owner)?;
    let head = format!("{}{}", token(&bearer), from());
    let same = first.bundle().id().expect("id");
    let new = password("another good password");
    let change = (Some(same), same);
    set_password(&web, &client, &head, (&ferit, &new), change, 204).await?;
    assert!(state(&web, &other).await.is_none());
    let other = enter(&web, &from(), &ferit, &new).await?;
    assert!(state(&web, &other).await.is_some());
    web.now.fetch_add(60 * 60, Ordering::SeqCst);
    assert!(state(&web, &other).await.is_none());
    let last = enter(&web, &from(), &ferit, &new).await?;
    assert!(state(&web, &last).await.is_some());
    db.disable(client.a)?;
    assert!(state(&web, &last).await.is_none());
    // Letting the account in again does not bring the sessions back.
    db.enable(client.a)?;
    assert!(state(&web, &last).await.is_none());
    let last = enter(&web, &from(), &ferit, &new).await?;
    assert!(state(&web, &last).await.is_some());
    // The files have a limit of their own.
    let visitor = from();
    for n in 0..=120 {
        let (status, ..) = browse(&web, "GET /panel.css", &visitor, &[]).await;
        assert_eq!(status, if n < 120 { 200 } else { 429 });
    }
    let remove = client.epoch(Action::Remove, listed(&[&client.owner]))?;
    let owner = client.login(&mut db, &client.owner).unwrap_or(owner);
    client.advance(&mut db, &owner, &remove)?;
    assert!(state(&web, &last).await.is_none());
    web.stop().await;
    Ok(())
}
