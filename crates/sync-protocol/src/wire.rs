use std::net::{Ipv4Addr, Ipv6Addr};

use zeroize::Zeroizing;

use crate::{Error, Hash, Result};

pub const MAX_COUNTER: u64 = i64::MAX as u64;
const MAGIC: &[u8] = b"termirust-sync";

/// A bounded v1 message under construction.
pub struct Encoder {
    /// Also wiped when an error ends the message early.
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl AsRef<[u8]> for Encoder {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Encoder {
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Zeroizing::default(),
            limit,
        }
    }

    /// For secrets: growing would leave copies behind.
    pub(crate) fn with_capacity(limit: usize, size: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(size.min(limit))),
            limit,
        }
    }

    pub fn put(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(Error::Framing);
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    pub fn counter(&mut self, n: u64) -> Result<()> {
        if n > MAX_COUNTER {
            return Err(Error::Framing);
        }
        self.put(&n.to_be_bytes())
    }

    pub fn count(&mut self, n: usize, max: usize) -> Result<()> {
        if n > max {
            return Err(Error::Framing);
        }
        self.put(&u32::try_from(n).map_err(|_| Error::Framing)?.to_be_bytes())
    }

    pub fn bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.count(bytes.len(), self.limit)?;
        self.put(bytes)
    }

    pub fn finish(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.bytes)
    }
}

#[derive(Clone)]
pub struct Decoder<'a>(&'a [u8]);

impl<'a> Decoder<'a> {
    pub fn remaining(&self) -> usize {
        self.0.len()
    }

    pub fn new(input: &'a [u8], limit: usize) -> Result<Self> {
        if input.len() > limit {
            return Err(Error::Framing);
        }
        Ok(Self(input))
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(n).ok_or(Error::Framing)?;
        self.0 = rest;
        Ok(value)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Framing)
    }

    pub fn counter(&mut self) -> Result<u64> {
        let n = u64::from_be_bytes(self.array()?);
        if n > MAX_COUNTER {
            return Err(Error::Framing);
        }
        Ok(n)
    }

    pub fn count(&mut self, max: usize) -> Result<usize> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n > max {
            return Err(Error::Framing);
        }
        Ok(n)
    }

    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.count(max)?;
        self.take(n)
    }

    pub fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Framing)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Id([u8; 16]);

impl Id {
    /// For where any id will do.
    pub const MAX: Self = Self([0xff; 16]);

    pub fn new(bytes: [u8; 16]) -> Result<Self> {
        if bytes == [0; 16] {
            return Err(Error::Framing);
        }
        Ok(Self(bytes))
    }

    pub fn generate() -> Result<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
        Self::new(bytes)
    }

    pub fn bytes(self) -> [u8; 16] {
        self.0
    }
}

/// P, independent of the relay address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub instance: Id,
    pub account: Id,
    pub vault: Id,
}

impl Context {
    pub fn encode(self) -> [u8; 64] {
        let mut p = [0; 64];
        p[..14].copy_from_slice(MAGIC);
        p[14..16].copy_from_slice(&1u16.to_be_bytes());
        p[16..32].copy_from_slice(&self.instance.0);
        p[32..48].copy_from_slice(&self.account.0);
        p[48..].copy_from_slice(&self.vault.0);
        p
    }

    pub fn read(input: &mut Decoder<'_>) -> Result<Self> {
        if input.take(MAGIC.len())? != MAGIC {
            return Err(Error::Framing);
        }
        if u16::from_be_bytes(input.array()?) != 1 {
            return Err(Error::UnsupportedVersion);
        }
        Ok(Self {
            instance: Id::new(input.array()?)?,
            account: Id::new(input.array()?)?,
            vault: Id::new(input.array()?)?,
        })
    }

    /// C(t) followed by the caller's locally constructed payload.
    pub fn message(self, tag: &str, payload: &[u8]) -> Result<Vec<u8>> {
        if !tag.is_ascii() {
            return Err(Error::Framing);
        }
        let mut out = Encoder::new(crate::MAX_HEADER + 2 * 1024);
        out.put(&self.encode())?;
        out.bytes(tag.as_bytes())?;
        out.put(payload)?;
        Ok(out.finish())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    pub epoch: u64,
    pub manifest: Hash,
    pub sequence: u64,
    pub head: Hash,
}

impl Pin {
    pub(crate) const ZERO: Self = Self {
        epoch: 0,
        manifest: [0; 32],
        sequence: 0,
        head: [0; 32],
    };

    pub fn encode(self) -> Result<[u8; 80]> {
        let mut out = Encoder::new(80);
        out.counter(self.epoch)?;
        out.put(&self.manifest)?;
        out.counter(self.sequence)?;
        out.put(&self.head)?;
        out.finish().try_into().map_err(|_| Error::Framing)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut input = Decoder::new(bytes, 80)?;
        let pin = Self {
            epoch: input.counter()?,
            manifest: input.array()?,
            sequence: input.counter()?,
            head: input.array()?,
        };
        input.finish()?;
        Ok(pin)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    origin: String,
    pub fingerprint: Hash,
}

impl Endpoint {
    pub fn new(origin: &str, fingerprint: Hash) -> Result<Self> {
        if origin.len() > 300 || !origin.is_ascii() || !valid_origin(origin) {
            return Err(Error::Framing);
        }
        Ok(Self {
            origin: origin.to_owned(),
            fingerprint,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Encoder::new(336);
        out.bytes(self.origin.as_bytes())?;
        out.put(&self.fingerprint)?;
        Ok(out.finish())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut input = Decoder::new(bytes, 336)?;
        let endpoint = Self::read(&mut input)?;
        input.finish()?;
        Ok(endpoint)
    }

    pub(crate) fn read(input: &mut Decoder<'_>) -> Result<Self> {
        let origin = std::str::from_utf8(input.bytes(300)?).map_err(|_| Error::Framing)?;
        let fingerprint = input.array()?;
        Self::new(origin, fingerprint)
    }
}

pub(crate) fn valid_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    let host = if authority.ends_with(']') {
        authority
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        let Ok(n) = port.parse::<u16>() else {
            return false;
        };
        if n == 0 || n == 443 || n.to_string() != port {
            return false;
        }
        host
    } else {
        authority
    };
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip.parse::<Ipv6Addr>().is_ok_and(|v| v.to_string() == ip);
    }
    if let Ok(v) = host.parse::<Ipv4Addr>() {
        return v.to_string() == host;
    }
    // Avoid names that URL parsers can reinterpret as legacy IPv4 literals.
    let last = host.rsplit('.').next().unwrap_or_default();
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    idna::domain_to_ascii_strict(host).is_ok_and(|name| name == host)
}
