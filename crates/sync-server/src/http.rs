//! HTTP/1 transport for the personal sync relay.
mod limits;
mod wire;

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Router,
    extract::{Request, State},
    http::{HeaderName, StatusCode, header},
    response::{IntoResponse, Response},
    serve::Listener,
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use termirust_sync_protocol::{Id, Secret, hash, relay};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::{AbortHandle, JoinSet, spawn_blocking},
    time::timeout,
};

use self::{
    limits::{Key, Limits},
    wire::Operation,
};
use crate::{Error, Relay, Result, auth};

pub struct Options {
    pub tls: Option<tokio_rustls::TlsAcceptor>,
    /// Refuse relay requests from peers outside the proxy list.
    pub proxy_only: bool,
    pub completed: Arc<AtomicU64>,
    /// Only these exact listener peers may supply a single bare client IP.
    pub proxy: Option<(Vec<IpAddr>, HeaderName)>,
    /// At once from one network that is not a proxy, so that it cannot take all 32 places.
    pub connections: usize,
    /// At once for one client, also behind a proxy, of 16 for all.
    pub requests: usize,
    /// Unix time for SQLite and rolling limits. Transport deadlines use Tokio time.
    pub clock: Arc<dyn Fn() -> Duration + Send + Sync>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            tls: None,
            proxy_only: false,
            completed: Arc::default(),
            proxy: None,
            connections: 8,
            requests: 4,
            clock: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
            }),
        }
    }
}

struct Server {
    options: Options,
    requests: Arc<Semaphore>,
    uploads: Arc<Semaphore>,
    limits: Mutex<Limits>,
    active: Arc<Mutex<Vec<IpAddr>>>,
    idle: tokio::sync::Mutex<mpsc::Receiver<Relay>>,
    recycle: mpsc::Sender<Relay>,
}

// Keep permits through response writes, including backpressure from a slow reader.
struct Connection {
    peer: IpAddr,
    refused: bool,
    request: OnceLock<OwnedSemaphorePermit>,
    upload: OnceLock<OwnedSemaphorePermit>,
    active: OnceLock<Active>,
}

/// A client with a request in progress.
struct Active {
    client: IpAddr,
    all: Arc<Mutex<Vec<IpAddr>>>,
}

impl Drop for Active {
    fn drop(&mut self) {
        if let Ok(mut all) = self.all.lock()
            && let Some(index) = all.iter().position(|client| *client == self.client)
        {
            all.swap_remove(index);
        }
    }
}

/// Serve an initialized database on a TCP listener or a listener yielding TLS streams.
/// Drop the future to stop accepting and cancel all connections.
pub async fn serve(
    mut listener: impl Listener<Addr = SocketAddr>,
    path: PathBuf,
    account_limit: u32,
    options: Options,
) -> Result<()> {
    let (recycle, idle) = mpsc::channel(4);
    let pool = recycle.clone();
    spawn_blocking(move || {
        for _ in 0..pool.max_capacity() {
            let mut relay = Relay::reopen(&path)?;
            relay.account_limit = account_limit;
            pool.try_send(relay).map_err(|_| Error::Unavailable)?;
        }
        Ok::<_, Error>(())
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    let state = Arc::new(Server {
        options,
        requests: Arc::new(Semaphore::new(16)),
        uploads: Arc::new(Semaphore::new(2)),
        limits: Mutex::default(),
        active: Arc::default(),
        idle: tokio::sync::Mutex::new(idle),
        recycle,
    });
    // Match raw path segments ourselves: no percent decoding or implicit HEAD.
    let router = Router::new().fallback(handle).with_state(state.clone());
    let mut connections = JoinSet::new();
    let mut open: Vec<(IpAddr, AbortHandle)> = Vec::new();
    loop {
        if connections.len() >= 32 {
            connections.join_next().await;
        }
        let (stream, peer) = listener.accept().await;
        let ip = peer.ip().to_canonical();
        let proxies = state.options.proxy.iter().flat_map(|(ips, _)| ips);
        let is_proxy = proxies.into_iter().any(|proxy| proxy.to_canonical() == ip);
        let refused = state.options.proxy_only && !is_proxy;
        // A local health probe can receive a 403, never access the relay.
        if refused && !ip.is_loopback() {
            continue;
        }
        let network = limits::network(ip);
        open.retain(|(_, connection)| !connection.is_finished());
        let same = open.iter().filter(|(other, _)| *other == network);
        if !is_proxy && same.count() >= state.options.connections {
            continue;
        }
        let app = router.clone().layer(Extension(Arc::new(Connection {
            peer: ip,
            refused,
            request: OnceLock::new(),
            upload: OnceLock::new(),
            active: OnceLock::new(),
        })));
        let tls = state.options.tls.clone();
        let connection = connections.spawn(async move {
            if let Some(tls) = tls {
                if let Ok(Ok(stream)) = timeout(Duration::from_secs(10), tls.accept(stream)).await {
                    respond(stream, app).await;
                }
            } else {
                respond(stream, app).await;
            }
        });
        if !is_proxy {
            open.push((network, connection));
        }
    }
}

async fn respond(stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin, app: Router) {
    let mut http = http1::Builder::new();
    http.keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_headers(32)
        .max_buf_size(16 * 1024);
    let connection = http.serve_connection(TokioIo::new(stream), TowerToHyperService::new(app));
    let _ = timeout(Duration::from_secs(60), connection).await;
}

async fn handle(
    State(server): State<Arc<Server>>,
    Extension(conn): Extension<Arc<Connection>>,
    request: Request,
) -> Response {
    let (status, bytes) = server
        .process(&conn, request)
        .await
        .unwrap_or_else(|error| {
            (
                StatusCode::from_u16(error.status()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                Vec::new(),
            )
        });
    server.options.completed.fetch_add(1, Ordering::Relaxed);
    let mut response = (
        status,
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response();
    if status == StatusCode::TOO_MANY_REQUESTS {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
    }
    response
}

type Reply = (StatusCode, Vec<u8>);

fn reserve(slot: &OnceLock<OwnedSemaphorePermit>, limit: &Arc<Semaphore>) -> Result<()> {
    let permit = limit
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Throttled)?;
    slot.set(permit).map_err(|_| Error::Unavailable)
}

impl Server {
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Relay, i64) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let mut db = self
            .idle
            .lock()
            .await
            .recv()
            .await
            .ok_or(Error::Unavailable)?;
        let recycle = self.recycle.clone();
        let clock = self.options.clock.clone();
        // Cancellation drops the join handle. The worker still returns the connection.
        spawn_blocking(move || {
            let now = i64::try_from(clock().as_secs()).map_err(|_| Error::Unavailable);
            let result = now.and_then(|time| work(&mut db, time));
            let _ = recycle.try_send(db);
            result
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }

    fn enter(&self, conn: &Connection, client: IpAddr) -> Result<()> {
        let mut all = self.active.lock().map_err(|_| Error::Unavailable)?;
        if all.iter().filter(|other| **other == client).count() >= self.options.requests {
            return Err(Error::Throttled);
        }
        all.push(client);
        let active = Active {
            client,
            all: self.active.clone(),
        };
        conn.active.set(active).map_err(|_| Error::Unavailable)
    }

    fn charge(&self, key: Key) -> Result<()> {
        self.limits
            .lock()
            .map_err(|_| Error::Unavailable)?
            .charge((self.options.clock)(), key)
    }

    async fn process(&self, conn: &Connection, request: Request) -> Result<Reply> {
        if conn.refused {
            return Err(Error::Forbidden);
        }
        reserve(&conn.request, &self.requests)?;
        let (parts, body) = request.into_parts();
        let ip = wire::client(&parts, conn.peer, &self.options)?;
        self.enter(conn, ip)?;
        let route = wire::route(&parts)?;
        let cap = match route {
            None => relay::MAX_ACCOUNT_BODY,
            Some((_, Operation::Batch)) => relay::MAX_BATCH_BODY,
            Some((_, Operation::Epoch)) => relay::MAX_EPOCH_BODY,
            _ => relay::MAX_CONTROL,
        };
        if cap > relay::MAX_CONTROL {
            reserve(&conn.upload, &self.uploads)?;
        }
        let Some((account, op)) = route else {
            self.charge(Key::Enroll(ip))?;
            let bytes = wire::read(&parts, body, cap).await?;
            return self
                .run(move |db, now| {
                    Ok((
                        StatusCode::CREATED,
                        db.enroll(&bytes, now)?.pin.encode()?.to_vec(),
                    ))
                })
                .await;
        };
        let token = self.admit(ip, account, op, &parts.headers).await?;
        let bytes = wire::read(&parts, body, cap).await?;
        self.run(move |db, now| {
            let bearer = token.as_ref().map_or(&[][..], |s| s.0.as_slice());
            op.execute(db, account, bearer, &bytes, now)
        })
        .await
    }

    async fn admit(
        &self,
        ip: IpAddr,
        account: Id,
        op: Operation,
        headers: &axum::http::HeaderMap,
    ) -> Result<Option<Secret>> {
        use Operation::*;
        match op {
            Challenge => {
                self.charge(Key::ChallengeIp(ip))?;
                self.charge(Key::ChallengeAccount(account))?;
                return Ok(None);
            }
            Session => {
                self.charge(Key::LoginIp(ip))?;
                self.charge(Key::LoginAccount(account))?;
                return Ok(None);
            }
            Commitment(_) | Opening(_) => {
                self.charge(Key::Anonymous(ip))?;
                return Ok(None);
            }
            Pairs | PostOpen(_) | PostReply(_) => {
                self.charge(Key::PairIp(ip))?;
                self.charge(Key::PairAccount(account))?;
                if matches!(op, PostReply(_)) {
                    return Ok(None);
                }
            }
            Head | After(..) | Blob(_) | Reply(_) => self.charge(Key::Read(ip))?,
            Batch | Epoch => (),
        }
        let token = wire::bearer(headers)?;
        // Never trust the upload's claimed author. Relay reauthorizes inside the transaction.
        let (token, device) = self
            .run(move |db, now| {
                let access = auth::authorize(&db.db, account, token.0.as_ref(), now)?;
                Ok((token, access.device))
            })
            .await?;
        self.charge(match op {
            Batch | Epoch | Pairs | PostOpen(_) => Key::Write(account, device),
            _ => Key::Session(hash(token.0.as_ref())),
        })?;
        Ok(Some(token))
    }
}
