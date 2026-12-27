//! HTTP/1 transport for the personal sync relay.
mod limits;
mod page;
mod wire;

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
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
use termirust_sync_protocol::{
    Id, Secret, hash, relay,
    signin::{
        LOGIN_PROOF, Setup,
        messages::{self, LoginId},
    },
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::{AbortHandle, JoinSet, spawn_blocking},
    time::timeout,
};
use zeroize::Zeroizing;

use self::{
    limits::{Key, Limits},
    wire::{Operation, Route},
};
use crate::{
    Error, Relay, Result, auth,
    panel::Sessions,
    signin::{Failures, Logins, Owner},
};

pub struct Options {
    /// Only these exact listener peers may supply a single bare client IP.
    pub proxy: Option<(Vec<IpAddr>, HeaderName)>,
    /// At once from one network that is not a proxy, so that it cannot take all 32 places.
    pub connections: usize,
    /// At once for one client, also behind a proxy, of 16 for all.
    pub requests: usize,
    /// For logins with a password. Without it there are none.
    pub signin: Option<Arc<Setup>>,
    /// Unix time for SQLite and rolling limits. Transport deadlines use Tokio time.
    pub clock: Arc<dyn Fn() -> Duration + Send + Sync>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            proxy: None,
            connections: 8,
            requests: 4,
            signin: None,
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
    logins: Mutex<Logins>,
    failures: Mutex<Failures>,
    sessions: Mutex<Sessions>,
    active: Clients,
    /// Those that load parts of the page, which needs several at once.
    loading: Clients,
    idle: tokio::sync::Mutex<mpsc::Receiver<Relay>>,
    recycle: mpsc::Sender<Relay>,
}

// Keep permits through response writes, including backpressure from a slow reader.
struct Connection {
    peer: IpAddr,
    request: OnceLock<OwnedSemaphorePermit>,
    upload: OnceLock<OwnedSemaphorePermit>,
    active: OnceLock<Active>,
}

/// Once for each request in progress.
type Clients = Arc<Mutex<Vec<IpAddr>>>;

/// A client with a request in progress.
struct Active {
    client: IpAddr,
    all: Clients,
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
        logins: Mutex::default(),
        failures: Mutex::default(),
        sessions: Mutex::default(),
        active: Arc::default(),
        loading: Arc::default(),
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
        let network = limits::network(ip);
        open.retain(|(_, connection)| !connection.is_finished());
        let same = open.iter().filter(|(other, _)| *other == network);
        if !is_proxy && same.count() >= state.options.connections {
            continue;
        }
        let app = router.clone().layer(Extension(Arc::new(Connection {
            peer: ip,
            request: OnceLock::new(),
            upload: OnceLock::new(),
            active: OnceLock::new(),
        })));
        let connection = connections.spawn(async move {
            // A single deadline covers the request line through the last response byte.
            let mut http = http1::Builder::new();
            http.keep_alive(false)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                // Browsers send about 20, and proxies add theirs.
                .max_headers(64)
                .max_buf_size(16 * 1024);
            let connection =
                http.serve_connection(TokioIo::new(stream), TowerToHyperService::new(app));
            let _ = timeout(Duration::from_secs(60), connection).await;
        });
        open.push((network, connection));
    }
}

async fn handle(
    State(server): State<Arc<Server>>,
    Extension(conn): Extension<Arc<Connection>>,
    request: Request,
) -> Response {
    if let Some(page) = page::Page::of(&request) {
        return page.answer(&server, &conn, request).await;
    }
    let (status, bytes) = server
        .process(&conn, request)
        .await
        .unwrap_or_else(|error| {
            (
                StatusCode::from_u16(error.status()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                Vec::new(),
            )
        });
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
            if db.has_remains {
                db.scrub();
            }
            let _ = recycle.try_send(db);
            result
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }

    fn enter(&self, conn: &Connection, client: IpAddr) -> Result<()> {
        self.join(conn, client, &self.active, self.options.requests)
    }

    fn join(&self, conn: &Connection, client: IpAddr, clients: &Clients, max: usize) -> Result<()> {
        let mut all = clients.lock().map_err(|_| Error::Unavailable)?;
        if all.iter().filter(|other| **other == client).count() >= max {
            return Err(Error::Throttled);
        }
        all.push(client);
        let active = Active {
            client,
            all: clients.clone(),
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
        reserve(&conn.request, &self.requests)?;
        let (parts, body) = request.into_parts();
        let ip = wire::client(&parts, conn.peer, &self.options)?;
        self.enter(conn, ip)?;
        let route = wire::route(&parts)?;
        let cap = match route {
            Route::Enroll => relay::MAX_ACCOUNT_BODY,
            Route::Account(_, Operation::Batch) => relay::MAX_BATCH_BODY,
            Route::Account(_, Operation::Epoch) => relay::MAX_EPOCH_BODY,
            _ => relay::MAX_CONTROL,
        };
        if cap > relay::MAX_CONTROL {
            reserve(&conn.upload, &self.uploads)?;
        }
        let (account, op) = match route {
            Route::Account(account, op) => (account, op),
            Route::Enroll => {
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
            }
            Route::Login => {
                self.charge(Key::SignInIp(ip))?;
                let bytes = wire::read(&parts, body, cap).await?;
                return Ok((StatusCode::OK, self.login(ip, bytes).await?));
            }
            Route::Proof(login) => {
                self.charge(Key::Anonymous(ip))?;
                let bytes = wire::read(&parts, body, cap).await?;
                return Ok((StatusCode::OK, self.prove(login, bytes).await?.0));
            }
        };
        let token = self.admit(ip, account, op, &parts.headers).await?;
        let bytes = wire::read(&parts, body, cap).await?;
        let setup = self.options.signin.clone();
        self.run(move |db, now| {
            let bearer = token.as_ref().map_or(&[][..], |s| s.0.as_slice());
            op.execute(db, setup.as_deref(), account, bearer, &bytes, now)
        })
        .await
    }

    /// Everything is counted before anything is computed.
    async fn login(&self, ip: IpAddr, body: Zeroizing<Vec<u8>>) -> Result<Vec<u8>> {
        let setup = self.options.signin.clone().ok_or(Error::Missing)?;
        let (name, _) = messages::decode_login(&body)?;
        let hashed = hash(name.as_str().as_bytes());
        self.charge(Key::SignInName(hashed))?;
        let now = (self.options.clock)();
        let logins = || self.logins.lock().map_err(|_| Error::Unavailable);
        logins()?.has_room(now, ip)?;
        let failures = self.failures.lock();
        let charged = failures
            .map_err(|_| Error::Unavailable)?
            .charge(now, hashed)?;
        let (mut login, response) = self
            .run(move |db, _| {
                let (name, request) = messages::decode_login(&body)?;
                db.signin_start(&setup, name, request)
            })
            .await?;
        login.charged = charged;
        let id = logins()?.keep(now, ip, login)?;
        Ok(messages::encode_login_answer(id, &response)?)
    }

    async fn prove(&self, id: LoginId, proof: Zeroizing<Vec<u8>>) -> Result<(Vec<u8>, Owner)> {
        if proof.len() != LOGIN_PROOF {
            return Err(Error::Invalid);
        }
        let logins = self.logins.lock();
        let login = logins
            .map_err(|_| Error::Unavailable)?
            .take((self.options.clock)(), id)?;
        let (name, charged) = (login.name(), login.charged);
        let answer = self
            .run(move |db, _| db.signin_finish(login, &proof))
            .await?;
        let failures = self.failures.lock();
        failures
            .map_err(|_| Error::Unavailable)?
            .forgive(name, charged);
        Ok(answer)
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
            Session | Removal => {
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
            SignIn => self.charge(Key::Read(ip))?,
            Register => self.charge(Key::Register(account))?,
            Batch | Epoch | SetSignIn | Name => (),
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
            Batch | Epoch | Pairs | PostOpen(_) | Register | SetSignIn | Name => {
                Key::Write(account, device)
            }
            _ => Key::Session(hash(token.0.as_ref())),
        })?;
        Ok(Some(token))
    }
}
