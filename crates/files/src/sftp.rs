//! A small SFTP v3 client (draft-ietf-secsh-filexfer-02). Any number of
//! requests can be in flight. Replies are matched by request ID.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout};

use crate::names::check_path;
use crate::{Access, Entry, Error, Kind, Listing, Metadata, Result};

/// What every server must accept.
const DEFAULT_CHUNK: usize = 32 * 1024;
/// What OpenSSH offers through limits@openssh.com.
pub(crate) const MAX_CHUNK: usize = 255 * 1024;
const MAX_PACKET: usize = 256 * 1024;
/// How long the server may stay silent while a request waits for its reply.
const SILENCE: Duration = Duration::from_secs(60);

const INIT: u8 = 1;
const VERSION: u8 = 2;
const OPEN: u8 = 3;
const CLOSE: u8 = 4;
const READ: u8 = 5;
const WRITE: u8 = 6;
const LSTAT: u8 = 7;
const SETSTAT: u8 = 9;
const OPENDIR: u8 = 11;
const READDIR: u8 = 12;
const REMOVE: u8 = 13;
const MKDIR: u8 = 14;
const RMDIR: u8 = 15;
const REALPATH: u8 = 16;
const STAT: u8 = 17;
const RENAME: u8 = 18;
const STATUS: u8 = 101;
const HANDLE: u8 = 102;
const DATA: u8 = 103;
const NAME: u8 = 104;
const ATTRS: u8 = 105;
const EXTENDED: u8 = 200;
const EXTENDED_REPLY: u8 = 201;

const ATTR_SIZE: u32 = 1;
const ATTR_OWNER: u32 = 2;
const ATTR_PERMISSIONS: u32 = 4;
const ATTR_TIMES: u32 = 8;
const ATTR_EXTENDED: u32 = 0x8000_0000;

/// Length, type, request ID and body. The session fills in length and ID.
struct Request(Vec<u8>);

impl Request {
    fn new(kind: u8) -> Self {
        Self(vec![0, 0, 0, 0, kind, 0, 0, 0, 0])
    }

    fn u32(mut self, value: u32) -> Self {
        self.0.extend(value.to_be_bytes());
        self
    }

    fn u64(mut self, value: u64) -> Self {
        self.0.extend(value.to_be_bytes());
        self
    }

    fn string(self, value: impl AsRef<[u8]>) -> Self {
        let value = value.as_ref();
        let mut request = self.u32(value.len() as u32);
        request.0.extend(value);
        request
    }

    fn attributes(self, mode: Option<u32>, seconds: Option<u32>) -> Self {
        let mut flags = 0;
        if mode.is_some() {
            flags |= ATTR_PERMISSIONS;
        }
        if seconds.is_some() {
            flags |= ATTR_TIMES;
        }
        let mut request = self.u32(flags);
        if let Some(mode) = mode {
            request = request.u32(mode);
        }
        if let Some(seconds) = seconds {
            request = request.u32(seconds).u32(seconds);
        }
        request
    }

    fn finish(mut self, id: u32) -> Vec<u8> {
        let length = self.0.len() as u32 - 4;
        self.0[..4].copy_from_slice(&length.to_be_bytes());
        self.0[5..9].copy_from_slice(&id.to_be_bytes());
        self.0
    }
}

/// Reads fields from the untrusted body of a packet.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn u32(&mut self) -> Result<u32> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(Error::Protocol)?;
        self.0 = rest;
        Ok(u32::from_be_bytes(*bytes))
    }

    fn u64(&mut self) -> Result<u64> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(Error::Protocol)?;
        self.0 = rest;
        Ok(u64::from_be_bytes(*bytes))
    }

    fn string(&mut self) -> Result<&'a [u8]> {
        let length = self.u32()? as usize;
        self.0.split_off(..length).ok_or(Error::Protocol)
    }

    fn attributes(&mut self) -> Result<Metadata> {
        let flags = self.u32()?;
        let mut metadata = Metadata::unknown();
        if flags & ATTR_SIZE != 0 {
            metadata.size = Some(self.u64()?);
        }
        if flags & ATTR_OWNER != 0 {
            self.u64()?;
        }
        if flags & ATTR_PERMISSIONS != 0 {
            let mode = self.u32()?;
            metadata.permissions = Some(mode & 0o7777);
            metadata.kind = match mode & 0o170000 {
                0o100000 => Kind::File,
                0o040000 => Kind::Directory,
                0o120000 => Kind::Symlink,
                _ => Kind::Other,
            };
        }
        if flags & ATTR_TIMES != 0 {
            let _accessed = self.u32()?;
            let modified = Duration::from_secs(self.u32()?.into());
            metadata.modified = Some(UNIX_EPOCH + modified);
        }
        if flags & ATTR_EXTENDED != 0 {
            for _ in 0..self.u32()? {
                self.string()?;
                self.string()?;
            }
        }
        Ok(metadata)
    }
}

/// Type, request ID and body of a received packet.
struct Reply(Vec<u8>);

impl Reply {
    fn body(&self, expected: u8) -> Result<Fields<'_>> {
        let (header, body) = self.0.split_at_checked(5).ok_or(Error::Protocol)?;
        let mut fields = Fields(body);
        if header[0] == STATUS {
            // The server's message could name the host, so it is dropped.
            return match fields.u32()? {
                0 if expected == STATUS => Ok(fields),
                0 => Err(Error::Protocol),
                1 => Err(Error::Eof),
                2 => Err(Error::Missing),
                3 => Err(Error::Denied),
                8 => Err(Error::Unsupported),
                code => Err(Error::Status(code)),
            };
        }
        if header[0] != expected {
            return Err(Error::Protocol);
        }
        Ok(fields)
    }
}

async fn receive(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let length = stream.read_u32().await.map_err(|_| Error::Disconnected)? as usize;
    if !(5..=MAX_PACKET).contains(&length) {
        return Err(Error::Protocol);
    }
    let mut packet = vec![0; length];
    let read = stream.read_exact(&mut packet).await;
    read.map_err(|_| Error::Disconnected)?;
    Ok(packet)
}

struct Call {
    request: Request,
    reply: oneshot::Sender<Reply>,
}

/// Requests that wait for a reply, by ID, with the time they were sent.
#[derive(Default)]
struct Pending(Mutex<HashMap<u32, (Instant, oneshot::Sender<Reply>)>>);

impl Pending {
    fn insert(&self, id: u32, reply: oneshot::Sender<Reply>) {
        let mut pending = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        pending.insert(id, (Instant::now(), reply));
    }

    fn take(&self, id: u32) -> Option<oneshot::Sender<Reply>> {
        let mut pending = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        pending.remove(&id).map(|(_, reply)| reply)
    }

    fn overdue(&self) -> bool {
        let pending = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        pending.values().any(|(sent, _)| sent.elapsed() >= SILENCE)
    }
}

/// Runs until the last client is dropped or the connection fails. Callers that
/// still wait then see their reply channel close.
async fn session(
    stream: impl AsyncRead + AsyncWrite,
    mut calls: mpsc::UnboundedReceiver<Call>,
    closer: mpsc::WeakUnboundedSender<Call>,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let pending = Pending::default();
    let requests = async {
        let mut id = 0u32;
        while let Some(call) = calls.recv().await {
            id = id.wrapping_add(1);
            pending.insert(id, call.reply);
            writer.write_all(&call.request.finish(id)).await?;
            writer.flush().await?;
        }
        Ok::<_, Error>(())
    };
    let replies = async {
        loop {
            let mut packet = std::pin::pin!(receive(&mut reader));
            let packet = loop {
                tokio::select! {
                    packet = &mut packet => break packet?,
                    _ = sleep(SILENCE) => if pending.overdue() {
                        return Err(Error::Disconnected);
                    },
                }
            };
            let id = Fields(&packet[1..]).u32()?;
            let Some(reply) = pending.take(id) else {
                return Err::<(), _>(Error::Protocol);
            };
            // A cancelled caller cannot close the handle that it asked for.
            if let Err(unread) = reply.send(Reply(packet))
                && let Ok(handle) = unread.body(HANDLE).and_then(|mut body| body.string())
                && let Some(calls) = closer.upgrade()
            {
                close(&calls, handle);
            }
        }
    };
    tokio::select! {
        _ = requests => {}
        _ = replies => {}
    }
}

/// Closes a handle without waiting for the result.
fn close(calls: &mpsc::UnboundedSender<Call>, handle: &[u8]) {
    let _ = calls.send(Call {
        request: Request::new(CLOSE).string(handle),
        reply: oneshot::channel().0,
    });
}

#[derive(Clone)]
pub(crate) struct Client {
    calls: mpsc::UnboundedSender<Call>,
    pub(crate) chunk: usize,
    pub(crate) posix_rename: bool,
}

impl Client {
    pub(crate) async fn connect(
        mut stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    ) -> Result<Self> {
        let version = timeout(SILENCE, async {
            stream.write_all(&[0, 0, 0, 5, INIT, 0, 0, 0, 3]).await?;
            stream.flush().await?;
            receive(&mut stream).await
        })
        .await
        .map_err(|_| Error::Disconnected)??;
        let mut fields = Fields(&version[1..]);
        if version[0] != VERSION || fields.u32()? != 3 {
            return Err(Error::Protocol);
        }
        let mut posix_rename = false;
        let mut limits = false;
        while !fields.0.is_empty() {
            match (fields.string()?, fields.string()?) {
                (b"posix-rename@openssh.com", b"1") => posix_rename = true,
                (b"limits@openssh.com", b"1") => limits = true,
                _ => {}
            }
        }
        let (calls, receiver) = mpsc::unbounded_channel();
        tokio::spawn(session(stream, receiver, calls.downgrade()));
        let mut client = Self {
            calls,
            chunk: DEFAULT_CHUNK,
            posix_rename,
        };
        if limits {
            client.chunk = client.limits().await?;
        }
        Ok(client)
    }

    /// The number of bytes that the server accepts in one read or write.
    async fn limits(&self) -> Result<usize> {
        let request = Request::new(EXTENDED).string("limits@openssh.com");
        let reply = self.call(request).await?;
        let mut fields = reply.body(EXTENDED_REPLY)?;
        let _packet = fields.u64()?;
        // Zero means that the server does not say.
        Ok(match fields.u64()?.min(fields.u64()?) {
            0 => DEFAULT_CHUNK,
            limit => limit.clamp(1024, MAX_CHUNK as u64) as usize,
        })
    }

    async fn call(&self, request: Request) -> Result<Reply> {
        let (reply, receiver) = oneshot::channel();
        self.calls
            .send(Call { request, reply })
            .map_err(|_| Error::Disconnected)?;
        receiver.await.map_err(|_| Error::Disconnected)
    }

    async fn command(&self, request: Request) -> Result<()> {
        self.call(request).await?.body(STATUS).map(drop)
    }

    pub(crate) async fn stat(&self, path: &str, follow: bool) -> Result<Metadata> {
        let request = Request::new(if follow { STAT } else { LSTAT }).string(path);
        self.call(request).await?.body(ATTRS)?.attributes()
    }

    pub(crate) async fn real_path(&self, path: &str) -> Result<String> {
        let reply = self.call(Request::new(REALPATH).string(path)).await?;
        let mut fields = reply.body(NAME)?;
        if fields.u32()? != 1 {
            return Err(Error::Protocol);
        }
        let path = std::str::from_utf8(fields.string()?).map_err(|_| Error::InvalidName)?;
        check_path(path)?;
        Ok(path.to_owned())
    }

    pub(crate) async fn mkdir(&self, path: &str, mode: Option<u32>) -> Result<()> {
        let request = Request::new(MKDIR).string(path).attributes(mode, None);
        self.command(request).await
    }

    pub(crate) async fn remove(&self, path: &str, directory: bool) -> Result<()> {
        let kind = if directory { RMDIR } else { REMOVE };
        self.command(Request::new(kind).string(path)).await
    }

    /// Replacing needs `posix_rename`.
    pub(crate) async fn rename(&self, from: &str, to: &str, replace: bool) -> Result<()> {
        let request = if replace {
            Request::new(EXTENDED).string("posix-rename@openssh.com")
        } else {
            Request::new(RENAME)
        };
        self.command(request.string(from).string(to)).await
    }

    pub(crate) async fn set_attributes(
        &self,
        path: &str,
        mode: Option<u32>,
        modified: Option<SystemTime>,
    ) -> Result<()> {
        let seconds = modified
            .map(|time| {
                let time = time.duration_since(UNIX_EPOCH).ok()?;
                u32::try_from(time.as_secs()).ok()
            })
            .map(|seconds| seconds.ok_or(Error::Unsupported))
            .transpose()?;
        let request = Request::new(SETSTAT).string(path).attributes(mode, seconds);
        self.command(request).await
    }

    async fn handle(&self, request: Request) -> Result<Handle> {
        let reply = self.call(request).await?;
        let id = reply.body(HANDLE)?.string()?;
        // The specification allows at most 256 bytes.
        if id.len() > 256 {
            return Err(Error::Protocol);
        }
        Ok(Handle {
            client: self.clone(),
            id: id.to_vec(),
            closed: false,
        })
    }

    pub(crate) async fn open(&self, path: &str, access: Access) -> Result<Handle> {
        const FOR_READING: u32 = 1;
        const FOR_WRITING: u32 = 2;
        const CREATE: u32 = 8;
        const EXCLUSIVE: u32 = 32;
        let (flags, mode) = match access {
            Access::Read => (FOR_READING, None),
            Access::New { private } => {
                let mode = private.then_some(0o600);
                (FOR_WRITING | CREATE | EXCLUSIVE, mode)
            }
            Access::Resume => (FOR_WRITING, None),
        };
        let request = Request::new(OPEN).string(path).u32(flags);
        self.handle(request.attributes(mode, None)).await
    }

    pub(crate) async fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let handle = self.handle(Request::new(OPENDIR).string(path)).await?;
        let mut listing = Listing::default();
        loop {
            let reply = self.call(Request::new(READDIR).string(&handle.id)).await?;
            let mut fields = match reply.body(NAME) {
                Err(Error::Eof) => break,
                result => result?,
            };
            let count = fields.u32()?;
            if count == 0 {
                return Err(Error::Protocol);
            }
            for _ in 0..count {
                let name = String::from_utf8_lossy(fields.string()?).into_owned();
                let _long_name = fields.string()?;
                listing.push(name, fields.attributes()?)?;
            }
        }
        handle.close().await?;
        Ok(listing.entries)
    }
}

/// An open file or directory on the server.
pub(crate) struct Handle {
    client: Client,
    id: Vec<u8>,
    closed: bool,
}

impl Handle {
    /// Reads exactly `length` bytes. Servers may send less at a time.
    pub(crate) async fn read(&self, offset: u64, length: usize) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        while data.len() < length {
            let missing = length - data.len();
            let request = Request::new(READ)
                .string(&self.id)
                .u64(offset + data.len() as u64)
                .u32(missing as u32);
            let reply = self.client.call(request).await?;
            let bytes = reply.body(DATA)?.string()?;
            if bytes.is_empty() || bytes.len() > missing {
                return Err(Error::Protocol);
            }
            data.extend(bytes);
        }
        Ok(data)
    }

    pub(crate) async fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        let request = Request::new(WRITE).string(&self.id).u64(offset);
        self.client.command(request.string(data)).await
    }

    pub(crate) async fn close(mut self) -> Result<()> {
        self.closed = true;
        let request = Request::new(CLOSE).string(&self.id);
        self.client.command(request).await
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.closed {
            close(&self.client.calls, &self.id);
        }
    }
}
