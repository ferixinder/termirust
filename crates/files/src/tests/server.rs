//! An SFTP server in memory. It answers in order, each reply `delay` after its
//! request, like a server at the end of a long line. It can also misbehave.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep_until};

use crate::sftp::Client;
use crate::{Backend, Place};

pub const FILE: u32 = 0o100000;
pub const DIRECTORY: u32 = 0o040000;
pub const LINK: u32 = 0o120000;
pub const TIME: u32 = 1_700_000_000;

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub mode: u32,
    pub time: u32,
    /// The path of the target for links.
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Fault {
    #[default]
    None,
    /// Reports file sizes that are wrong by this much.
    Size(i64),
    WrongId,
    CutPacket,
    HugePacket,
    /// Sends more data than asked for.
    LongData,
    /// Sends at most this many bytes per read.
    ShortData(usize),
    EndlessDirectory,
    /// Closes the connection at this write request.
    DropAtWrite(usize),
}

#[derive(Default)]
pub struct State {
    pub nodes: BTreeMap<String, Node>,
    pub fault: Fault,
    pub bad_name: Option<Vec<u8>>,
    pub plain_v3: bool,
    pub chunk_limit: Option<u64>,
    pub open_handles: HashMap<u32, (String, bool)>,
    pub read_offsets: Vec<u64>,
    pub writes: usize,
}

#[derive(Clone, Default)]
pub struct Server(Arc<Mutex<State>>);

impl Server {
    pub fn new() -> Self {
        let server = Self::default();
        server.add_directory("/");
        server
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("server state")
    }

    pub fn add(&self, path: &str, mode: u32, data: &[u8]) {
        let node = Node {
            mode,
            time: TIME,
            data: data.to_vec(),
        };
        self.state().nodes.insert(path.into(), node);
    }

    pub fn add_file(&self, path: &str, data: &[u8]) {
        self.add(path, FILE | 0o640, data);
    }

    pub fn add_directory(&self, path: &str) {
        self.add(path, DIRECTORY | 0o755, b"");
    }

    pub fn node(&self, path: &str) -> Option<Node> {
        self.state().nodes.get(path).cloned()
    }

    pub async fn connect(&self, delay: Duration) -> Place {
        let client = Client::connect(self.stream(delay)).await;
        Place(Backend::Remote(client.expect("handshake")))
    }

    pub fn stream(&self, delay: Duration) -> tokio::io::DuplexStream {
        let (stream, peer) = tokio::io::duplex(64 * 1024);
        let (mut reader, mut writer) = tokio::io::split(peer);
        let (replies, mut queue) = tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let server = self.clone();
        tokio::spawn(async move {
            while let Ok(length) = reader.read_u32().await {
                let mut packet = vec![0; length as usize];
                if reader.read_exact(&mut packet).await.is_err() {
                    break;
                }
                let Some(reply) = server.state().answer(&packet) else {
                    break;
                };
                if replies.send((Instant::now() + delay, reply)).is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some((when, reply)) = queue.recv().await {
                if when > Instant::now() {
                    sleep_until(when).await;
                }
                if writer.write_all(&reply).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });
        stream
    }
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn u32(&mut self) -> u32 {
        let (bytes, rest) = self.0.split_first_chunk().expect("u32");
        self.0 = rest;
        u32::from_be_bytes(*bytes)
    }
    fn u64(&mut self) -> u64 {
        u64::from(self.u32()) << 32 | u64::from(self.u32())
    }
    fn bytes(&mut self) -> &'a [u8] {
        let length = self.u32() as usize;
        self.0.split_off(..length).expect("string")
    }
    fn path(&mut self) -> String {
        String::from_utf8(self.bytes().to_vec()).expect("path")
    }
}

fn put(out: &mut Vec<u8>, data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    out.extend(data);
}

fn put_attributes(out: &mut Vec<u8>, node: &Node, lie: i64) {
    let size = (node.data.len() as u64).saturating_add_signed(lie);
    out.extend(13u32.to_be_bytes());
    out.extend(size.to_be_bytes());
    out.extend(node.mode.to_be_bytes());
    out.extend(node.time.to_be_bytes());
    out.extend(node.time.to_be_bytes());
}

fn parent(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((parent, _)) => parent,
    }
}

impl State {
    /// The reply with its length, or None to hang up.
    fn answer(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let mut body = Vec::new();
        let id = u32::from_be_bytes(packet[1..5].try_into().expect("id"));
        let kind = match self.handle(packet[0], id, Input(&packet[5..]), &mut body) {
            Ok(kind) => kind,
            Err(code) => {
                if code == HANG_UP {
                    return None;
                }
                body.clear();
                body.extend(code.to_be_bytes());
                put(&mut body, b"secret.example says no");
                put(&mut body, b"");
                101
            }
        };
        let greeting = packet[0] == 1;
        let mut out = Vec::new();
        let length = match self.fault {
            Fault::HugePacket if !greeting => u32::MAX,
            _ => body.len() as u32 + 5,
        };
        out.extend(length.to_be_bytes());
        out.push(kind);
        let sent_id = match self.fault {
            Fault::WrongId if !greeting => id ^ 0x5555,
            _ => id,
        };
        out.extend(sent_id.to_be_bytes());
        out.extend(body);
        if self.fault == Fault::CutPacket && !greeting {
            // The length is right, but a field inside reaches past the end.
            out.truncate(11);
            out[..4].copy_from_slice(&7u32.to_be_bytes());
        }
        Some(out)
    }

    fn follow(&self, path: &str) -> Result<&Node, u32> {
        let node = self.nodes.get(path).ok_or(2u32)?;
        if node.mode & 0o170000 != LINK {
            return Ok(node);
        }
        let target = String::from_utf8(node.data.clone()).expect("target");
        self.nodes.get(&target).ok_or(2)
    }

    fn handle(
        &mut self,
        kind: u8,
        id: u32,
        mut input: Input<'_>,
        out: &mut Vec<u8>,
    ) -> Result<u8, u32> {
        let lie = match self.fault {
            Fault::Size(lie) => lie,
            _ => 0,
        };
        match kind {
            1 => {
                if !self.plain_v3 {
                    put(out, b"posix-rename@openssh.com");
                    put(out, b"1");
                }
                if self.chunk_limit.is_some() {
                    put(out, b"limits@openssh.com");
                    put(out, b"1");
                }
                return Ok(2);
            }
            // open
            3 => {
                let path = input.path();
                let flags = input.u32();
                if flags & 8 != 0 {
                    if flags & 32 == 0 || self.nodes.contains_key(&path) {
                        return Err(4);
                    }
                    if !self.nodes.contains_key(parent(&path)) {
                        return Err(2);
                    }
                    let node = Node {
                        mode: FILE | 0o644,
                        time: 1,
                        data: Vec::new(),
                    };
                    self.nodes.insert(path.clone(), node);
                }
                self.follow(&path)?;
                self.open_handles.insert(id, (path, false));
                put(out, &id.to_be_bytes());
                return Ok(102);
            }
            // close
            4 => {
                let handle = Input(input.bytes()).u32();
                self.open_handles.remove(&handle).ok_or(4u32)?;
            }
            // read
            5 => {
                let handle = Input(input.bytes()).u32();
                let (path, _) = self.open_handles.get(&handle).ok_or(4u32)?.clone();
                let offset = input.u64();
                let length = u64::from(input.u32());
                assert!(length <= self.chunk_limit.unwrap_or(32 * 1024));
                self.read_offsets.push(offset);
                let mut data = self.follow(&path)?.data.clone();
                let start = (offset as usize).min(data.len());
                let end = (start + length as usize).min(data.len());
                if start == end {
                    return Err(1);
                }
                data = data[start..end].to_vec();
                match self.fault {
                    Fault::LongData => data.resize(length as usize + 1, 0),
                    Fault::ShortData(most) => data.truncate(most),
                    _ => {}
                }
                put(out, &data);
                return Ok(103);
            }
            // write
            6 => {
                self.writes += 1;
                if matches!(self.fault, Fault::DropAtWrite(limit) if self.writes >= limit) {
                    return Err(HANG_UP);
                }
                let handle = Input(input.bytes()).u32();
                let (path, _) = self.open_handles.get(&handle).ok_or(4u32)?.clone();
                let offset = input.u64() as usize;
                let bytes = input.bytes();
                assert!(bytes.len() as u64 <= self.chunk_limit.unwrap_or(32 * 1024));
                let data = &mut self.nodes.get_mut(&path).ok_or(4u32)?.data;
                data.resize(data.len().max(offset + bytes.len()), 0);
                data[offset..offset + bytes.len()].copy_from_slice(bytes);
            }
            // lstat, stat
            7 | 17 => {
                let path = input.path();
                let node = match kind {
                    7 => self.nodes.get(&path).ok_or(2u32)?,
                    _ => self.follow(&path)?,
                };
                put_attributes(out, node, lie);
                return Ok(105);
            }
            // setstat
            9 => {
                let path = input.path();
                let flags = input.u32();
                let node = self.nodes.get_mut(&path).ok_or(2u32)?;
                if flags & 4 != 0 {
                    node.mode = node.mode & 0o170000 | input.u32();
                }
                if flags & 8 != 0 {
                    input.u32();
                    node.time = input.u32();
                }
            }
            // opendir
            11 => {
                let path = input.path();
                if self.nodes.get(&path).ok_or(2u32)?.mode & 0o170000 != DIRECTORY {
                    return Err(4);
                }
                self.open_handles.insert(id, (path, false));
                put(out, &id.to_be_bytes());
                return Ok(102);
            }
            // readdir
            12 => {
                let handle = Input(input.bytes()).u32();
                let (path, done) = self.open_handles.get_mut(&handle).ok_or(4u32)?;
                if *done {
                    return Err(1);
                }
                *done = self.fault != Fault::EndlessDirectory;
                let directory = Node {
                    mode: DIRECTORY | 0o755,
                    time: TIME,
                    data: Vec::new(),
                };
                let bad = Node {
                    mode: FILE | 0o644,
                    ..directory.clone()
                };
                let mut names = vec![(b".".to_vec(), &directory), (b"..".to_vec(), &directory)];
                for (key, node) in &self.nodes {
                    if parent(key) == path && key != "/" {
                        let name = key.rsplit('/').next().unwrap_or_default();
                        names.push((name.into(), node));
                    }
                }
                if let Some(name) = &self.bad_name {
                    names.push((name.clone(), &bad));
                }
                if self.fault == Fault::EndlessDirectory {
                    names = vec![(b"again".to_vec(), &directory); 5000];
                }
                out.extend((names.len() as u32).to_be_bytes());
                for (name, node) in names {
                    put(out, &name);
                    put(out, b"");
                    put_attributes(out, node, lie);
                }
                return Ok(104);
            }
            // remove
            13 => {
                let path = input.path();
                if self.nodes.get(&path).ok_or(2u32)?.mode & 0o170000 == DIRECTORY {
                    return Err(4);
                }
                self.nodes.remove(&path);
            }
            // mkdir
            14 => {
                let path = input.path();
                if self.nodes.contains_key(&path) {
                    return Err(4);
                }
                let node = Node {
                    mode: DIRECTORY | 0o755,
                    time: 1,
                    data: Vec::new(),
                };
                self.nodes.insert(path, node);
            }
            // rmdir
            15 => {
                let path = input.path();
                if self.nodes.keys().any(|key| parent(key) == path) {
                    return Err(4);
                }
                self.nodes.remove(&path).ok_or(2u32)?;
            }
            // realpath
            16 => {
                let path = input.path();
                let path = match self.nodes.get(&path) {
                    Some(node) if node.mode & 0o170000 == LINK => node.data.clone(),
                    Some(_) => path.into(),
                    None => b"/".to_vec(),
                };
                out.extend(1u32.to_be_bytes());
                put(out, &path);
                put(out, b"");
                out.extend(0u32.to_be_bytes());
                return Ok(104);
            }
            // rename
            18 => {
                let (from, to) = (input.path(), input.path());
                if self.nodes.contains_key(&to) {
                    return Err(4);
                }
                let node = self.nodes.remove(&from).ok_or(2u32)?;
                self.nodes.insert(to, node);
            }
            // extended
            200 => match input.bytes() {
                b"posix-rename@openssh.com" if !self.plain_v3 => {
                    let (from, to) = (input.path(), input.path());
                    let node = self.nodes.remove(&from).ok_or(2u32)?;
                    self.nodes.insert(to, node);
                }
                b"limits@openssh.com" => {
                    let limit = self.chunk_limit.unwrap_or_default();
                    for value in [limit + 1024, limit, limit, 0] {
                        out.extend(value.to_be_bytes());
                    }
                    return Ok(201);
                }
                _ => return Err(8),
            },
            _ => return Err(8),
        }
        Err(0)
    }
}

const HANG_UP: u32 = u32::MAX;
