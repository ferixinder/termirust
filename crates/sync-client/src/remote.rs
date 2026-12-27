//! Calls to the relay, independent of how the bytes get there.
use std::fmt::Write as _;

use termirust_sync_protocol::relay::{self, Upload};
use termirust_sync_protocol::{Context, Endpoint, Hash, Id, Keys, Login, Pin, Secret, Slot};

use crate::{Error, Result};

pub struct Ask<'a> {
    pub post: bool,
    /// Starts with `/v1/`.
    pub path: &'a str,
    /// Goes into the `Authorization` header as unpadded base64url.
    pub token: Option<&'a Secret>,
    pub body: &'a [u8],
    /// The most bytes the answer may have.
    pub limit: usize,
}

pub struct Answer {
    pub status: u16,
    pub retry_after: Option<u32>,
    pub body: Vec<u8>,
}

/// One request at a time. Failures to get an answer are [`Error::Offline`].
pub trait Transport: Send {
    /// Where the next requests go. Never anywhere else, also not after a redirect.
    fn connect(&mut self, endpoint: &Endpoint) -> Result<()>;
    fn send(&mut self, ask: Ask<'_>) -> Result<Answer>;
}

impl Transport for Box<dyn Transport> {
    fn connect(&mut self, endpoint: &Endpoint) -> Result<()> {
        self.as_mut().connect(endpoint)
    }

    fn send(&mut self, ask: Ask<'_>) -> Result<Answer> {
        self.as_mut().send(ask)
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing to a string cannot fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}

pub(crate) struct Remote<'a> {
    pub transport: &'a mut dyn Transport,
    pub context: Context,
    pub endpoint: Endpoint,
    /// Kept between runs, but never stored.
    pub token: Option<Secret>,
}

impl Remote<'_> {
    pub fn connect(&mut self) -> Result<()> {
        self.transport.connect(&self.endpoint)
    }

    fn call(&mut self, ask: Ask<'_>) -> Result<Vec<u8>> {
        let limit = ask.limit;
        let answer = self.transport.send(ask)?;
        match answer.status {
            200 | 201 | 204 if answer.body.len() <= limit => Ok(answer.body),
            200 | 201 | 204 => Err(termirust_sync_protocol::Error::Framing.into()),
            429 | 503 => Err(Error::Busy {
                wait: answer.retry_after.unwrap_or(5).min(300),
            }),
            status => Err(Error::Refused(status)),
        }
    }

    fn open_call(&mut self, post: bool, path: &str, body: &[u8], limit: usize) -> Result<Vec<u8>> {
        let path = self.path(path);
        self.call(Ask {
            post,
            path: &path,
            token: None,
            body,
            limit,
        })
    }

    fn path(&self, rest: &str) -> String {
        format!("/v1/accounts/{}/{rest}", hex(&self.context.account.bytes()))
    }

    pub fn login(&mut self, keys: &Keys) -> Result<()> {
        self.token = None;
        let device = relay::challenge_request(keys.bundle().id());
        let challenge = self.open_call(true, "challenge", &device, 32)?;
        let challenge = relay::read_hash(&challenge)?;
        let login = Login::sign(self.context, &self.endpoint, keys, challenge)?;
        let token = self.open_call(true, "session", &login.encode(), 32)?;
        let token = zeroize::Zeroizing::new(token);
        self.token = Some(Secret::decode(&token)?);
        Ok(())
    }

    /// Logs in when needed. Every change of the devices ends all sessions.
    fn member_call(
        &mut self,
        keys: &Keys,
        post: bool,
        path: &str,
        body: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>> {
        let path = self.path(path);
        for is_retry in [false, true] {
            if self.token.is_none() {
                self.login(keys).map_err(|err| match err {
                    Error::Refused(401) => Error::Removed,
                    err => err,
                })?;
            }
            let token = self.token.take();
            let result = self.call(Ask {
                post,
                path: &path,
                token: token.as_ref(),
                body,
                limit,
            });
            match result {
                Err(Error::Refused(401)) if !is_retry => (),
                Err(Error::Refused(401)) => return Err(Error::Removed),
                result => {
                    self.token = token;
                    return result;
                }
            }
        }
        Err(Error::Removed)
    }

    pub fn enroll(&mut self, token: &Secret, upload: Upload<'_>) -> Result<Pin> {
        let body = upload.encode_account(token)?;
        let pin = self.call(Ask {
            post: true,
            path: "/v1/accounts",
            token: None,
            body: body.as_ref(),
            limit: 80,
        })?;
        Ok(Pin::decode(&pin)?)
    }

    pub fn head(&mut self, keys: &Keys) -> Result<Pin> {
        Ok(Pin::decode(&self.member_call(
            keys,
            false,
            "head",
            &[],
            80,
        )?)?)
    }

    pub fn after(&mut self, keys: &Keys, head: Hash, target: Hash) -> Result<Vec<u8>> {
        let path = format!("after/{}/{}", hex(&head), hex(&target));
        let page = self.member_call(keys, false, &path, &[], relay::MAX_AFTER);
        page.map_err(|err| match err {
            // It does not know the point this device had already verified.
            Error::Refused(409) => Error::Rollback,
            err => err,
        })
    }

    pub fn blob(&mut self, keys: &Keys, digest: Hash, limit: usize) -> Result<Vec<u8>> {
        self.member_call(keys, false, &format!("blob/{}", hex(&digest)), &[], limit)
    }

    pub fn submit(&mut self, keys: &Keys, is_epoch: bool, upload: Upload<'_>) -> Result<Pin> {
        let (path, body) = if is_epoch {
            ("epochs", upload.encode_epoch()?)
        } else {
            ("batches", upload.encode_batch()?)
        };
        Ok(Pin::decode(
            &self.member_call(keys, true, path, &body, 80)?,
        )?)
    }

    pub fn post_pair(&mut self, keys: &Keys, commitment: &[u8]) -> Result<()> {
        self.member_call(keys, true, "pairs", commitment, 0)?;
        Ok(())
    }

    pub fn commitment(&mut self, slot: Slot) -> Result<Hash> {
        let path = format!("pairs/{}", hex(&slot));
        let commitment = pending(self.open_call(false, &path, &[], 32))?;
        Ok(relay::read_hash(&commitment.ok_or(Error::Expired)?)?)
    }

    pub fn post_reply(&mut self, slot: Slot, reply: &[u8]) -> Result<()> {
        let path = format!("pairs/{}/reply", hex(&slot));
        self.open_call(true, &path, reply, 0)?;
        Ok(())
    }

    /// `None` as long as the other side has not answered.
    pub fn reply(&mut self, keys: &Keys, slot: Slot) -> Result<Option<Vec<u8>>> {
        let path = format!("pairs/{}/reply", hex(&slot));
        pending(self.member_call(keys, false, &path, &[], relay::MAX_CONTROL))
    }

    pub fn post_opening(&mut self, keys: &Keys, slot: Slot, opening: &[u8]) -> Result<()> {
        let path = format!("pairs/{}/open", hex(&slot));
        self.member_call(keys, true, &path, opening, 0)?;
        Ok(())
    }

    pub fn opening(&mut self, slot: Slot) -> Result<Option<Vec<u8>>> {
        let path = format!("pairs/{}/open", hex(&slot));
        pending(self.open_call(false, &path, &[], relay::MAX_CONTROL))
    }
}

fn pending<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Error::Refused(404)) => Ok(None),
        Err(Error::Refused(410)) => Err(Error::Expired),
        Err(err) => Err(err),
    }
}

/// How people compare devices.
pub(crate) fn short_id(id: Id) -> String {
    hex(&id.bytes()[..4])
}
