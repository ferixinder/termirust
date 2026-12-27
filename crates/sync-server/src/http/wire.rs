use std::{future::poll_fn, net::IpAddr, pin::Pin};

use axum::{
    body::{Body, HttpBody},
    http::{HeaderMap, HeaderName, Method, StatusCode, header, request::Parts},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use termirust_sync_protocol::{
    Hash, Id, MAX_BATCH, MAX_HEADER, MAX_SNAPSHOT, Secret, Slot, relay,
    signin::{Setup, messages::LoginId},
};
use zeroize::Zeroizing;

use super::{Options, Reply, limits};
use crate::{Error, Relay, Result};

pub(super) fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(super) fn client(parts: &Parts, peer: IpAddr, options: &Options) -> Result<IpAddr> {
    // No browser has anything to do here. For the page see `page`.
    if parts.headers.contains_key(header::ORIGIN) {
        return Err(Error::Forbidden);
    }
    check(parts, "application/octet-stream")?;
    address(&parts.headers, peer, options)
}

/// Whether the request is one that can be read. `kind` is that of the content.
pub(super) fn check(parts: &Parts, kind: &str) -> Result<()> {
    let headers = &parts.headers;
    if parts.uri.query().is_some()
        || headers.contains_key(header::CONTENT_ENCODING)
        || (headers.contains_key(header::TRANSFER_ENCODING)
            && !single(headers, &header::TRANSFER_ENCODING)
                .is_some_and(|s| s.eq_ignore_ascii_case("chunked")))
        || (parts.method == Method::POST
            && !single(headers, &header::CONTENT_TYPE)
                .is_some_and(|s| s.eq_ignore_ascii_case(kind)))
    {
        return Err(Error::Invalid);
    }
    // Waiting for a body that nobody needs would only keep a place taken.
    if parts.method == Method::GET
        && (headers.contains_key(header::TRANSFER_ENCODING)
            || headers
                .get(header::CONTENT_LENGTH)
                .is_some_and(|n| n != "0"))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// The network of the client, also behind a proxy.
pub(super) fn address(headers: &HeaderMap, peer: IpAddr, options: &Options) -> Result<IpAddr> {
    let ip = match &options.proxy {
        Some((trusted, name)) if trusted.iter().any(|ip| ip.to_canonical() == peer) => {
            single(headers, name)
                .and_then(|s| s.parse().ok())
                .ok_or(Error::Invalid)?
        }
        _ => peer,
    };
    Ok(limits::network(ip))
}

pub(super) fn bearer(headers: &HeaderMap) -> Result<Secret> {
    let token = single(headers, &header::AUTHORIZATION)
        .and_then(|s| s.split_once(' '))
        .filter(|(scheme, value)| scheme.eq_ignore_ascii_case("Bearer") && value.len() == 43)
        .ok_or(Error::Unauthorized)?
        .1;
    let mut bytes = Zeroizing::new([0; 32]);
    URL_SAFE_NO_PAD
        .decode_slice(token, bytes.as_mut())
        .map_err(|_| Error::Unauthorized)?;
    Ok(Secret(bytes))
}

#[derive(Clone, Copy)]
pub(super) enum Operation {
    Challenge,
    Session,
    Removal,
    Head,
    After(Hash, Hash),
    Blob(Hash),
    Batch,
    Epoch,
    Pairs,
    Commitment(Slot),
    PostReply(Slot),
    Reply(Slot),
    PostOpen(Slot),
    Opening(Slot),
    Register,
    SetSignIn,
    SignIn,
    Name,
}

pub(super) enum Route {
    Enroll,
    /// The first and the second request of a login with a password.
    Login,
    Proof(LoginId),
    Account(Id, Operation),
}

pub(super) fn hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Error::Invalid);
    }
    let mut result = [0; N];
    for (i, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| Error::Invalid)?;
    }
    Ok(result)
}

pub(super) fn route(parts: &Parts) -> Result<Route> {
    use Operation::*;
    let path = parts.uri.path();
    if parts.method == Method::POST {
        match path {
            "/v1/accounts" => return Ok(Route::Enroll),
            "/v1/signin" => return Ok(Route::Login),
            _ => (),
        }
        if let Some(login) = path.strip_prefix("/v1/signin/") {
            return Ok(Route::Proof(hex(login)?));
        }
    }
    let (id, tail) = path
        .strip_prefix("/v1/accounts/")
        .and_then(|p| p.split_once('/'))
        .ok_or(Error::Missing)?;
    let segments: Vec<_> = tail.split('/').take(4).collect();
    let op = match (parts.method.as_str(), segments.as_slice()) {
        ("POST", ["challenge"]) => Challenge,
        ("POST", ["session"]) => Session,
        ("POST", ["removal"]) => Removal,
        ("GET", ["head"]) => Head,
        ("GET", ["after", h, target]) => After(hex(h)?, hex(target)?),
        ("GET", ["blob", d]) => Blob(hex(d)?),
        ("POST", ["batches"]) => Batch,
        ("POST", ["epochs"]) => Epoch,
        ("POST", ["pairs"]) => Pairs,
        ("GET", ["pairs", q]) => Commitment(hex(q)?),
        ("POST", ["pairs", q, "reply"]) => PostReply(hex(q)?),
        ("GET", ["pairs", q, "reply"]) => Reply(hex(q)?),
        ("POST", ["pairs", q, "open"]) => PostOpen(hex(q)?),
        ("GET", ["pairs", q, "open"]) => Opening(hex(q)?),
        ("POST", ["signin", "start"]) => Register,
        ("POST", ["signin"]) => SetSignIn,
        ("GET", ["signin"]) => SignIn,
        ("POST", ["name"]) => Name,
        _ => return Err(Error::Missing),
    };
    Ok(Route::Account(Id::new(hex(id)?)?, op))
}

impl Operation {
    pub(super) fn execute(
        self,
        db: &mut Relay,
        setup: Option<&Setup>,
        a: Id,
        token: &[u8],
        body: &[u8],
        now: i64,
    ) -> Result<Reply> {
        use Operation::*;
        let data = match self {
            Challenge => db.challenge(a, body, now)?.to_vec(),
            Session => db.session(a, body, now)?.0.to_vec(),
            Removal => db.removal(a, body)?,
            Head => db.head(a, token, now)?.encode()?.to_vec(),
            After(h, target) => db.after(a, token, h, target, now)?,
            Blob(d) => db.blob(a, token, d, now)?,
            Batch | Epoch => {
                let commit = if matches!(self, Batch) {
                    db.batches(a, token, body, now)?
                } else {
                    db.epochs(a, token, body, now)?
                };
                let status = if commit.created {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                };
                return Ok((status, commit.pin.encode()?.to_vec()));
            }
            Pairs => {
                db.pairs(a, token, body, now)?;
                return Ok((StatusCode::CREATED, vec![]));
            }
            Commitment(q) => db.commitment(a, q, now)?.to_vec(),
            PostReply(q) => {
                db.post_reply(a, q, body, now)?;
                return Ok((StatusCode::NO_CONTENT, vec![]));
            }
            Reply(q) => db.reply(a, token, q, now)?.to_vec(),
            PostOpen(q) => {
                db.post_open(a, token, q, body, now)?;
                return Ok((StatusCode::NO_CONTENT, vec![]));
            }
            Opening(q) => db.opening(a, q, now)?,
            Register => {
                let setup = setup.ok_or(Error::Missing)?;
                db.signin_register(a, token, setup, body, now)?
            }
            SetSignIn => {
                db.signin_set(a, token, body, now)?;
                return Ok((StatusCode::NO_CONTENT, vec![]));
            }
            SignIn => db.signin_current(a, token, now)?,
            Name => {
                db.name_computer(a, token, body, now)?;
                return Ok((StatusCode::NO_CONTENT, vec![]));
            }
        };
        Ok((StatusCode::OK, data))
    }
}

pub(super) async fn read(parts: &Parts, mut body: Body, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    let get = parts.method == Method::GET;
    if let Some(length) = single(&parts.headers, &header::CONTENT_LENGTH) {
        let length: u64 = length.parse().map_err(|_| Error::Invalid)?;
        if get && length != 0 {
            return Err(Error::Invalid);
        }
        if length > cap as u64 {
            return Err(Error::TooLarge);
        }
    }
    let mut bytes = Zeroizing::new(Vec::new());
    // Length fields may straddle frames. Check each as soon as all four bytes arrive.
    let mut field = match cap {
        relay::MAX_ACCOUNT_BODY => Some((32, MAX_HEADER)),
        relay::MAX_EPOCH_BODY | relay::MAX_BATCH_BODY => Some((0, MAX_HEADER)),
        _ => None,
    };
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let chunk = frame
            .map_err(|_| Error::Invalid)?
            .into_data()
            .map_err(|_| Error::Invalid)?;
        if get && !chunk.is_empty() {
            return Err(Error::Invalid);
        }
        if chunk.len() > cap - bytes.len() {
            return Err(Error::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
        while let Some((offset, max)) = field {
            let Some(raw) = bytes.get(offset..offset + 4) else {
                break;
            };
            let len = u32::from_be_bytes(raw.try_into().map_err(|_| Error::Invalid)?) as usize;
            if len > max {
                return Err(Error::TooLarge);
            }
            field = (max == MAX_HEADER).then_some((
                offset + 4 + len,
                if cap == relay::MAX_BATCH_BODY {
                    MAX_BATCH
                } else {
                    MAX_SNAPSHOT
                },
            ));
        }
    }
    Ok(bytes)
}
