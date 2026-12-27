use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::{Context, Decoder, Encoder, Endpoint, Error, Hash, Id, Result, Secret};

pub type Slot = [u8; 16];
const MAX_CODE: usize = 64 + 336 + 32 + 32;

/// May contain a bearer token or recovery seed. Do not log or persist as plaintext.
pub struct Code(Zeroizing<String>);

impl Code {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn encode(prefix: Encoder, tail: &[u8]) -> Result<Self> {
        let mut bytes = Zeroizing::new(prefix.finish());
        bytes.extend_from_slice(tail);
        reject_ambiguous(&bytes)?;
        Ok(Self(Zeroizing::new(URL_SAFE_NO_PAD.encode(&*bytes))))
    }

    fn parse<T>(text: &str, read: impl FnOnce(&mut Decoder<'_>) -> Result<T>) -> Result<T> {
        if text.len() > (MAX_CODE * 4).div_ceil(3) {
            return Err(Error::Framing);
        }
        let mut bytes = Zeroizing::new([0; MAX_CODE]);
        let n = URL_SAFE_NO_PAD
            .decode_slice(text, bytes.as_mut())
            .map_err(|_| Error::Framing)?;
        reject_ambiguous(&bytes[..n])?;
        let mut input = Decoder::new(&bytes[..n], MAX_CODE)?;
        let value = read(&mut input)?;
        input.finish()?;
        Ok(value)
    }
}

// A short setup origin can leave a second valid B(O) inside the fingerprint.
// Check both layouts without copying a possible token into a public fingerprint.
fn reject_ambiguous(bytes: &[u8]) -> Result<()> {
    fn fits(bytes: &[u8], change: bool) -> Result<()> {
        let mut input = Decoder::new(bytes, MAX_CODE)?;
        version(&mut input)?;
        if change {
            Id::new(input.array()?)?;
        }
        let origin = std::str::from_utf8(input.bytes(300)?).map_err(|_| Error::Framing)?;
        if !origin.is_ascii() || !crate::wire::valid_origin(origin) {
            return Err(Error::Framing);
        }
        input.take(32)?;
        if !change {
            Id::new(input.array()?)?;
            input.take(32)?;
        }
        input.finish()
    }
    if fits(bytes, false).is_ok() && fits(bytes, true).is_ok() {
        return Err(Error::Framing);
    }
    Ok(())
}

fn version(input: &mut Decoder<'_>) -> Result<()> {
    if u16::from_be_bytes(input.array()?) != 1 {
        return Err(Error::UnsupportedVersion);
    }
    Ok(())
}

fn prefix(start: &[u8], endpoint: &Endpoint) -> Result<Encoder> {
    let mut out = Encoder::new(MAX_CODE);
    out.put(start)?;
    out.put(&endpoint.encode()?)?;
    Ok(out)
}

pub struct SetupCode {
    pub endpoint: Endpoint,
    pub instance: Id,
    pub token: Secret,
}

impl SetupCode {
    pub fn encode(&self) -> Result<Code> {
        let mut out = prefix(&1u16.to_be_bytes(), &self.endpoint)?;
        out.put(&self.instance.bytes())?;
        Code::encode(out, self.token.0.as_ref())
    }

    pub fn decode(text: &str) -> Result<Self> {
        Code::parse(text, |input| {
            version(input)?;
            Ok(Self {
                endpoint: Endpoint::read(input)?,
                instance: Id::new(input.array()?)?,
                token: Secret::read(input)?,
            })
        })
    }
}

pub struct RecoveryCode {
    pub context: Context,
    pub endpoint: Endpoint,
    pub genesis: Hash,
    pub seed: Secret,
}

impl RecoveryCode {
    pub fn encode(&self) -> Result<Code> {
        let mut out = prefix(&self.context.encode(), &self.endpoint)?;
        out.put(&self.genesis)?;
        Code::encode(out, self.seed.0.as_ref())
    }

    pub fn decode(text: &str) -> Result<Self> {
        Code::parse(text, |input| {
            Ok(Self {
                context: Context::read(input)?,
                endpoint: Endpoint::read(input)?,
                genesis: input.array()?,
                seed: Secret::read(input)?,
            })
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    pub context: Context,
    pub endpoint: Endpoint,
    pub slot: Slot,
}

impl Invitation {
    pub fn encode(&self) -> Result<Code> {
        Code::encode(prefix(&self.context.encode(), &self.endpoint)?, &self.slot)
    }

    pub fn decode(text: &str) -> Result<Self> {
        Code::parse(text, |input| {
            Ok(Self {
                context: Context::read(input)?,
                endpoint: Endpoint::read(input)?,
                slot: input.array()?,
            })
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointChange {
    pub instance: Id,
    pub endpoint: Endpoint,
}

impl EndpointChange {
    pub fn encode(&self) -> Result<Code> {
        let mut out = Encoder::new(MAX_CODE);
        out.put(&1u16.to_be_bytes())?;
        out.put(&self.instance.bytes())?;
        Code::encode(out, &self.endpoint.encode()?)
    }

    pub fn decode(text: &str) -> Result<Self> {
        Code::parse(text, |input| {
            version(input)?;
            Ok(Self {
                instance: Id::new(input.array()?)?,
                endpoint: Endpoint::read(input)?,
            })
        })
    }
}
