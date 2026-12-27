//! The page of the server, on which its users look after their computers. See "The page of the
//! server" in docs/SYNC.md.
use axum::{
    body::Body,
    extract::Request,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use termirust_sync_protocol::{Id, Secret, hash, relay, signin::messages::LoginId};
use zeroize::Zeroizing;

use super::{Connection, Key, Server, reserve, wire};
use crate::{
    Error, Result,
    panel::{Change, SESSION},
    signin::Owner,
};

const COOKIE: &str = "__Host-termirust";
const JSON: &str = "application/json";
const BYTES: &str = "application/octet-stream";

/// Nothing comes from elsewhere, and nobody else can show the page as a part of theirs.
const POLICY: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
    worker-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; \
    base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// What a browser can ask for.
pub(super) enum Page {
    File(&'static str, &'static [u8]),
    Login,
    Proof(LoginId),
    Logout,
    State,
    Lock,
    Account,
    Enroll,
}

struct Answer {
    status: StatusCode,
    kind: &'static str,
    body: Vec<u8>,
    cookie: Option<String>,
}

impl Answer {
    fn done() -> Self {
        Self {
            status: StatusCode::NO_CONTENT,
            ..Self::new(BYTES, Vec::new())
        }
    }

    fn new(kind: &'static str, body: Vec<u8>) -> Self {
        Self {
            status: StatusCode::OK,
            kind,
            body,
            cookie: None,
        }
    }

    fn with_cookie(self, value: &str, seconds: u64) -> Self {
        let rules = "Path=/; Secure; HttpOnly; SameSite=Strict";
        Self {
            cookie: Some(format!("{COOKIE}={value}; Max-Age={seconds}; {rules}")),
            ..self
        }
    }
}

impl Page {
    pub fn of(request: &Request) -> Option<Self> {
        let path = request.uri().path();
        if request.method() == Method::GET {
            return Some(match path {
                "/web/state" => Self::State,
                _ => file(path)?,
            });
        }
        if request.method() != Method::POST {
            return None;
        }
        Some(match path {
            "/web/login" => Self::Login,
            "/web/logout" => Self::Logout,
            "/web/lock" => Self::Lock,
            "/web/account" => Self::Account,
            "/web/enroll" => Self::Enroll,
            _ => Self::Proof(wire::hex(path.strip_prefix("/web/login/")?).ok()?),
        })
    }

    pub async fn answer(self, server: &Server, conn: &Connection, request: Request) -> Response {
        let answer = match self {
            Self::File(kind, bytes) => {
                let admitted = server.admit_file(conn, &request);
                admitted.map(|()| (StatusCode::OK, kind, Body::from(bytes), None))
            }
            page => server.page(page, conn, request).await.map(|answer| {
                let body = Body::from(answer.body);
                (answer.status, answer.kind, body, answer.cookie)
            }),
        };
        let (status, kind, body, cookie) = answer.unwrap_or_else(|err| {
            let status = StatusCode::from_u16(err.status());
            let status = status.unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
            (status, BYTES, Body::empty(), None)
        });
        let mut response = (status, body).into_response();
        let headers = response.headers_mut();
        for (name, value) in [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, POLICY),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        for name in ["cross-origin-opener-policy", "cross-origin-resource-policy"] {
            headers.insert(name, HeaderValue::from_static("same-origin"));
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        }
        if let Some(cookie) = cookie.and_then(|cookie| HeaderValue::try_from(cookie).ok()) {
            headers.insert(header::SET_COOKIE, cookie);
        }
        response
    }
}

fn file(path: &str) -> Option<Page> {
    const SCRIPT: &str = "text/javascript; charset=utf-8";
    let (kind, bytes): (_, &[u8]) = match path {
        "/" => (
            "text/html; charset=utf-8",
            include_bytes!("../page/index.html"),
        ),
        "/panel.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../page/panel.css"),
        ),
        "/panel.js" => (SCRIPT, include_bytes!("../page/panel.js")),
        "/worker.js" => (SCRIPT, include_bytes!("../page/worker.js")),
        "/icon.svg" => ("image/svg+xml", include_bytes!("../page/icon.svg")),
        // Both come from the build script.
        "/signin.js" => (
            SCRIPT,
            include_bytes!(concat!(env!("OUT_DIR"), "/page/signin.js")),
        ),
        "/signin.wasm" => (
            "application/wasm",
            include_bytes!(concat!(env!("OUT_DIR"), "/page/signin_bg.wasm")),
        ),
        _ => return None,
    };
    Some(Page::File(kind, bytes))
}

fn token(headers: &HeaderMap) -> Result<Secret> {
    let cookies = headers.get_all(header::COOKIE).iter();
    let cookies = cookies.filter_map(|value| value.to_str().ok());
    let mut cookies = cookies.flat_map(|value| value.split(';'));
    let value = cookies
        .find_map(|cookie| cookie.trim().strip_prefix(COOKIE)?.strip_prefix('='))
        .filter(|value| value.len() == 43)
        .ok_or(Error::Unauthorized)?;
    let mut bytes = Zeroizing::new([0; 32]);
    let decoded = URL_SAFE_NO_PAD.decode_slice(value, bytes.as_mut());
    decoded.map_err(|_| Error::Unauthorized)?;
    Ok(Secret(bytes))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock<'a> {
    device: &'a str,
    locked: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Disable<'a> {
    account: &'a str,
    disabled: bool,
}

fn json<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| Error::Invalid)
}

fn id(text: &str) -> Result<Id> {
    Ok(Id::new(wire::hex(text)?)?)
}

/// At once for one client. Browsers ask for up to six.
const FILES: usize = 8;

impl Server {
    /// Apart from the other requests, which the page would keep out otherwise.
    fn admit_file(&self, conn: &Connection, request: &Request) -> Result<()> {
        let ip = wire::address(request.headers(), conn.peer, &self.options)?;
        self.join(conn, ip, &self.loading, FILES)?;
        self.charge(Key::File(ip))
    }

    async fn page(&self, page: Page, conn: &Connection, request: Request) -> Result<Answer> {
        reserve(&conn.request, &self.requests)?;
        let (parts, body) = request.into_parts();
        let ip = wire::address(&parts.headers, conn.peer, &self.options)?;
        self.enter(conn, ip)?;
        let kind = match page {
            Page::Login | Page::Proof(_) => BYTES,
            _ => JSON,
        };
        wire::check(&parts, kind)?;
        self.charge(match page {
            Page::Login => Key::SignInIp(ip),
            Page::State => Key::Read(ip),
            _ => Key::Anonymous(ip),
        })?;
        if parts.method == Method::POST {
            self.check_origin(&parts).await?;
        }
        let body = wire::read(&parts, body, relay::MAX_CONTROL).await?;
        match page {
            Page::Login => return Ok(Answer::new(BYTES, self.login(ip, body).await?)),
            Page::Proof(login) => {
                // The locker stays here: the page needs nothing that is in it.
                let (_, owner) = self.prove(login, body).await?;
                let sessions = self.sessions.lock();
                let token = sessions
                    .map_err(|_| Error::Unavailable)?
                    .start((self.options.clock)(), owner)?;
                let value = Zeroizing::new(URL_SAFE_NO_PAD.encode(token.0.as_ref()));
                return Ok(Answer::done().with_cookie(&value, SESSION.as_secs()));
            }
            _ => (),
        }

        let token = token(&parts.headers)?;
        let owner = self.owner(&token)?;
        match page {
            Page::Logout => {
                let sessions = self.sessions.lock();
                sessions.map_err(|_| Error::Unavailable)?.end(&token);
                Ok(Answer::done().with_cookie("", 0))
            }
            Page::Lock => {
                let lock: Lock<'_> = json(&body)?;
                let (device, locked) = (id(lock.device)?, lock.locked);
                self.apply(owner, Change::Lock { device, locked }).await
            }
            Page::Account => {
                let change: Disable<'_> = json(&body)?;
                let (account, disabled) = (id(change.account)?, change.disabled);
                self.apply(owner, Change::Disable { account, disabled })
                    .await
            }
            Page::Enroll => {
                self.charge(Key::Register(owner.account))?;
                let code = self.run(move |db, now| db.panel_enroll(owner, now)).await?;
                let code = serde_json::json!({ "code": code }).to_string();
                Ok(Answer::new(JSON, code.into_bytes()))
            }
            _ => {
                let state = self.run(move |db, _| db.panel(owner)).await?;
                let state = serde_json::to_vec(&state).map_err(|_| Error::Unavailable)?;
                Ok(Answer::new(JSON, state))
            }
        }
    }

    async fn apply(&self, owner: Owner, change: Change) -> Result<Answer> {
        self.run(move |db, _| db.panel_change(owner, &change))
            .await?;
        Ok(Answer::done())
    }

    fn owner(&self, token: &Secret) -> Result<Owner> {
        let sessions = self.sessions.lock();
        let owner = sessions
            .map_err(|_| Error::Unavailable)?
            .find((self.options.clock)(), token)?;
        self.charge(Key::Session(hash(token.0.as_ref())))?;
        Ok(owner)
    }

    /// Other pages must not be able to do anything in the name of somebody who has signed in
    /// here. Browsers always say where such a request comes from.
    async fn check_origin(&self, parts: &Parts) -> Result<()> {
        let origin = wire::single(&parts.headers, &header::ORIGIN).ok_or(Error::Forbidden)?;
        let endpoint = self.run(|db, _| db.config()).await?.endpoint;
        match origin == endpoint.origin() {
            true => Ok(()),
            false => Err(Error::Forbidden),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_own_cookie_counts() {
        let value = URL_SAFE_NO_PAD.encode([7; 32]);
        let with = |cookies: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, cookies.parse().expect("header"));
            token(&headers).map(|token| *token.0)
        };
        let own = format!("a=b; {COOKIE}={value}; c=d");
        assert_eq!(with(&own), Ok([7; 32]));
        assert!(with(&format!("x{COOKIE}={value}")).is_err());
        assert!(with(&format!("{COOKIE}x={value}")).is_err());
        assert!(with(&format!("{COOKIE}={value}x")).is_err());
    }
}
