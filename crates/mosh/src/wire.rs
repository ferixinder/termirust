//! Encoding of datagrams, from the encrypted envelope down to screen changes.

use std::io::{Read, Write};

use aes::Aes128;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use ocb3::aead::{Aead, KeyInit};
use ocb3::{Nonce, Ocb3};

use crate::Key;

/// Fits into the smallest packet that every IPv6 network carries.
const MAX_DATAGRAM: usize = 1200;
const HEADER: usize = 8;
const TAG: usize = 16;
const TIMESTAMPS: usize = 4;
const FRAGMENT_HEADER: usize = 10;
pub const FRAGMENT_BODY: usize = MAX_DATAGRAM - HEADER - TAG - TIMESTAMPS - FRAGMENT_HEADER;
const LAST_FRAGMENT: u16 = 0x8000;

const FROM_SERVER: u64 = 1 << 63;
/// RFC 7253 allows 2^48 blocks for one key.
const MAX_BLOCKS: u64 = 1 << 47;
const REPLAY_WINDOW: u64 = 128;

pub const MAX_COMPRESSED: usize = 1024 * 1024;
/// A screen of 500 by 200 cells needs about 4 MiB when each cell has its own colors.
pub const MAX_INSTRUCTION: usize = 8 * 1024 * 1024;
const VERSION: u64 = 2;
pub const NO_TIMESTAMP: u16 = 0xffff;

#[derive(Debug, PartialEq, Eq)]
pub struct Malformed;

#[derive(Debug, PartialEq, Eq)]
pub struct KeyExhausted;

#[derive(Clone, Copy)]
pub enum Side {
    Client,
    #[cfg(test)]
    Server,
}

/// Encrypts one direction and decrypts the other.
pub struct Crypt {
    cipher: Ocb3<Aes128>,
    outgoing: u64,
    pub next: u64,
    /// The highest sequence number received, and which of those before it arrived.
    highest: Option<u64>,
    seen: u128,
    pub blocks: u64,
}

pub struct Opened {
    pub plain: Vec<u8>,
    /// Nothing sent later has arrived before.
    pub newest: bool,
}

impl Crypt {
    pub fn new(key: &Key, side: Side) -> Self {
        Self {
            cipher: Ocb3::new((&*key.0).into()),
            outgoing: match side {
                Side::Client => 0,
                #[cfg(test)]
                Side::Server => FROM_SERVER,
            },
            next: 0,
            highest: None,
            seen: 0,
            blocks: 0,
        }
    }

    fn count(&mut self, length: usize) -> Result<(), KeyExhausted> {
        // Each packet costs a few blocks more than its length.
        self.blocks += length as u64 / 16 + 3;
        if self.blocks > MAX_BLOCKS {
            return Err(KeyExhausted);
        }
        Ok(())
    }

    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, KeyExhausted> {
        if self.next >= FROM_SERVER {
            return Err(KeyExhausted);
        }
        self.count(plain.len())?;
        let header = (self.next | self.outgoing).to_be_bytes();
        self.next += 1;
        let sealed = self
            .cipher
            .encrypt(&nonce(header), plain)
            .map_err(|_| KeyExhausted)?;
        Ok([&header[..], &sealed].concat())
    }

    /// Returns `None` for forged, repeated and very old packets.
    pub fn open(&mut self, datagram: &[u8]) -> Result<Option<Opened>, KeyExhausted> {
        let Some((header, sealed)) = datagram.split_first_chunk::<HEADER>() else {
            return Ok(None);
        };
        let number = u64::from_be_bytes(*header);
        if number & FROM_SERVER == self.outgoing || sealed.len() < TAG {
            return Ok(None);
        }
        let sequence = number & !FROM_SERVER;
        let age = self
            .highest
            .and_then(|highest| highest.checked_sub(sequence));
        if age.is_some_and(|age| age >= REPLAY_WINDOW || (self.seen >> age) & 1 == 1) {
            return Ok(None);
        }
        let Ok(plain) = self.cipher.decrypt(&nonce(*header), sealed) else {
            return Ok(None);
        };
        // Only real packets count, so that nobody else can end the session.
        self.count(sealed.len())?;
        match age {
            Some(age) => self.seen |= 1 << age,
            None => {
                let step = sequence - self.highest.unwrap_or(sequence);
                let shift = u32::try_from(step).ok();
                let seen = shift.and_then(|shift| self.seen.checked_shl(shift));
                self.seen = seen.unwrap_or(0) | 1;
                self.highest = Some(sequence);
            }
        }
        Ok(Some(Opened {
            plain,
            newest: age.is_none(),
        }))
    }
}

fn nonce(header: [u8; HEADER]) -> Nonce<ocb3::consts::U12> {
    let mut nonce = Nonce::default();
    nonce[4..].copy_from_slice(&header);
    nonce
}

/// The content of one datagram.
#[derive(Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    pub timestamp: u16,
    pub reply: u16,
    pub id: u64,
    pub index: u16,
    pub last: bool,
    pub body: &'a [u8],
}

impl<'a> Packet<'a> {
    pub fn encode(&self) -> Vec<u8> {
        let last = if self.last { LAST_FRAGMENT } else { 0 };
        let mut bytes = Vec::with_capacity(TIMESTAMPS + FRAGMENT_HEADER + self.body.len());
        bytes.extend(self.timestamp.to_be_bytes());
        bytes.extend(self.reply.to_be_bytes());
        bytes.extend(self.id.to_be_bytes());
        bytes.extend((self.index | last).to_be_bytes());
        bytes.extend(self.body);
        bytes
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let (&timestamp, rest) = bytes.split_first_chunk()?;
        let (&reply, rest) = rest.split_first_chunk()?;
        let (&id, rest) = rest.split_first_chunk()?;
        let (&index, body) = rest.split_first_chunk()?;
        let index = u16::from_be_bytes(index);
        Some(Self {
            timestamp: u16::from_be_bytes(timestamp),
            reply: u16::from_be_bytes(reply),
            id: u64::from_be_bytes(id),
            index: index & !LAST_FRAGMENT,
            last: index & LAST_FRAGMENT != 0,
            body,
        })
    }
}

/// Splits an encoded instruction into the bodies of its packets.
pub fn split(instruction: &[u8]) -> impl Iterator<Item = (u16, bool, &[u8])> {
    let count = instruction.len().div_ceil(FRAGMENT_BODY);
    instruction
        .chunks(FRAGMENT_BODY)
        .enumerate()
        .map(move |(i, body)| (i as u16, i + 1 == count, body))
}

/// Puts one instruction together. A newer one replaces an incomplete one, which the
/// server sends again anyway.
#[derive(Default)]
pub struct Assembler {
    id: Option<u64>,
    /// Ignores the rest of this instruction, because it is complete or too large.
    done: bool,
    parts: Vec<Option<Vec<u8>>>,
    missing: usize,
    count: Option<usize>,
    size: usize,
}

impl Assembler {
    pub fn add(&mut self, packet: &Packet) -> Option<Vec<u8>> {
        if self.id != Some(packet.id) {
            if self.id.is_some_and(|id| packet.id < id) {
                return None;
            }
            *self = Self {
                id: Some(packet.id),
                ..Self::default()
            };
        }
        let index = usize::from(packet.index);
        let too_late = self.count.is_some_and(|count| index >= count);
        let too_early = packet.last && index + 1 < self.parts.len();
        if self.done || too_late || too_early {
            return None;
        }
        if packet.last {
            self.count = Some(index + 1);
        }
        if self.parts.len() <= index {
            self.missing += index + 1 - self.parts.len();
            self.parts.resize(index + 1, None);
        }
        let part = &mut self.parts[index];
        if part.is_none() {
            self.missing -= 1;
            self.size += packet.body.len();
            *part = Some(packet.body.to_vec());
        }
        if self.size > MAX_COMPRESSED {
            self.done = true;
            self.parts = Vec::new();
            return None;
        }
        if self.count != Some(self.parts.len()) || self.missing > 0 {
            return None;
        }
        self.done = true;
        let parts = std::mem::take(&mut self.parts);
        Some(parts.into_iter().flatten().flatten().collect())
    }
}

/// Tells the other side how to get from one numbered state to another.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Instruction {
    pub old: u64,
    pub new: u64,
    pub ack: u64,
    /// The receiver can forget all states before this one.
    pub throwaway: u64,
    pub diff: Vec<u8>,
}

impl Instruction {
    /// `chaff` hides how long the content is.
    pub fn encode(&self, chaff: &[u8]) -> Vec<u8> {
        let mut plain = Vec::with_capacity(self.diff.len() + 64);
        for (field, value) in [
            (1, VERSION),
            (2, self.old),
            (3, self.new),
            (4, self.ack),
            (5, self.throwaway),
        ] {
            put_number(&mut plain, field, value);
        }
        put_bytes(&mut plain, 6, &self.diff);
        put_bytes(&mut plain, 7, chaff);
        compress(&plain)
    }

    pub fn decode(compressed: &[u8]) -> Result<Self, Malformed> {
        let mut plain = Vec::new();
        ZlibDecoder::new(compressed)
            .take(MAX_INSTRUCTION as u64 + 1)
            .read_to_end(&mut plain)
            .map_err(|_| Malformed)?;
        if plain.len() > MAX_INSTRUCTION {
            return Err(Malformed);
        }
        let mut instruction = Self::default();
        let mut version = 0;
        let mut fields = Fields(&plain);
        while let Some(field) = fields.next()? {
            match field {
                (1, Value::Number(n)) => version = n,
                (2, Value::Number(n)) => instruction.old = n,
                (3, Value::Number(n)) => instruction.new = n,
                (4, Value::Number(n)) => instruction.ack = n,
                (5, Value::Number(n)) => instruction.throwaway = n,
                (6, Value::Bytes(bytes)) => instruction.diff = bytes.to_vec(),
                _ => {}
            }
        }
        if version != VERSION {
            return Err(Malformed);
        }
        Ok(instruction)
    }
}

pub fn compress(plain: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    // Writing to a vector cannot fail.
    let _ = encoder.write_all(plain);
    encoder.finish().unwrap_or_default()
}

/// Something that the user did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Keys(Vec<u8>),
    Resize { columns: u16, lines: u16 },
}

pub fn encode_events<'a>(events: impl Iterator<Item = &'a Event>) -> Vec<u8> {
    let mut diff = Vec::new();
    for event in events {
        let mut content = Vec::new();
        let field = match event {
            Event::Keys(keys) => {
                put_bytes(&mut content, 4, keys);
                2
            }
            Event::Resize { columns, lines } => {
                put_number(&mut content, 5, u64::from(*columns));
                put_number(&mut content, 6, u64::from(*lines));
                3
            }
        };
        let mut message = Vec::new();
        put_bytes(&mut message, field, &content);
        put_bytes(&mut diff, 1, &message);
    }
    diff
}

/// How the screen differs from an older one.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ScreenDiff {
    /// Text and escape sequences for the terminal.
    pub output: Vec<u8>,
    pub resized: bool,
}

pub fn decode_screen(diff: &[u8]) -> Result<ScreenDiff, Malformed> {
    let mut screen = ScreenDiff::default();
    let mut messages = Fields(diff);
    while let Some(message) = messages.next()? {
        let (1, Value::Bytes(message)) = message else {
            continue;
        };
        let mut fields = Fields(message);
        while let Some(field) = fields.next()? {
            match field {
                (2, Value::Bytes(output)) => {
                    let mut fields = Fields(output);
                    while let Some(field) = fields.next()? {
                        if let (4, Value::Bytes(text)) = field {
                            screen.output.extend(text);
                        }
                    }
                }
                (3, Value::Bytes(_)) => screen.resized = true,
                // Echo acknowledgements (7) are only needed for local echo.
                _ => {}
            }
        }
    }
    Ok(screen)
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn put_number(out: &mut Vec<u8>, field: u64, value: u64) {
    put_varint(out, field << 3);
    put_varint(out, value);
}

pub fn put_bytes(out: &mut Vec<u8>, field: u64, bytes: &[u8]) {
    put_varint(out, (field << 3) | 2);
    put_varint(out, bytes.len() as u64);
    out.extend(bytes);
}

/// Reads the fields of a Protocol Buffers message.
pub struct Fields<'a>(pub &'a [u8]);

#[derive(Debug, PartialEq, Eq)]
pub enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    /// A fixed size number. The protocol does not use them.
    Fixed,
}

impl<'a> Fields<'a> {
    pub fn next(&mut self) -> Result<Option<(u64, Value<'a>)>, Malformed> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let tag = self.varint()?;
        let value = match tag & 7 {
            0 => Value::Number(self.varint()?),
            1 => self.take(8).map(|_| Value::Fixed)?,
            2 => {
                let length = self.varint()?;
                Value::Bytes(self.take(length)?)
            }
            5 => self.take(4).map(|_| Value::Fixed)?,
            _ => return Err(Malformed),
        };
        Ok(Some((tag >> 3, value)))
    }

    fn take(&mut self, length: u64) -> Result<&'a [u8], Malformed> {
        let length = usize::try_from(length).map_err(|_| Malformed)?;
        let (bytes, rest) = self.0.split_at_checked(length).ok_or(Malformed)?;
        self.0 = rest;
        Ok(bytes)
    }

    fn varint(&mut self) -> Result<u64, Malformed> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = self.0.split_first().ok_or(Malformed)?;
            self.0 = rest;
            let bits = u64::from(byte & 0x7f);
            if (bits << shift) >> shift != bits {
                return Err(Malformed);
            }
            value |= bits << shift;
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err(Malformed)
    }
}
