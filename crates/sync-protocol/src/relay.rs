//! Relay bodies. Framing does not authenticate a header or check its blob.
//! Pin responses use Pin::encode/decode. Session requests use Login. Session
//! tokens use Secret::decode and the raw 32 bytes of the secret.
use zeroize::Zeroizing;

use crate::{
    Decoder, Encoder, Error, Hash, Id, MAX_BATCH, MAX_HEADER, MAX_SNAPSHOT, Result, Secret,
};

pub const MAX_CONTROL: usize = 2048;
pub const MAX_AFTER: usize = 4 + 64 * (5 + MAX_HEADER);
pub const MAX_EPOCH_BODY: usize = MAX_HEADER + MAX_SNAPSHOT + 8;
pub const MAX_BATCH_BODY: usize = MAX_HEADER + MAX_BATCH + 8;
pub const MAX_ACCOUNT_BODY: usize = 32 + MAX_EPOCH_BODY;

pub fn challenge_request(device: Option<Id>) -> [u8; 16] {
    device.map_or([0; 16], Id::bytes)
}

pub fn read_challenge_request(bytes: &[u8]) -> Result<Option<Id>> {
    let raw = Decoder::new(bytes, 16)?.array()?;
    if raw == [0; 16] {
        Ok(None)
    } else {
        Id::new(raw).map(Some)
    }
}

/// Raw challenge and mailbox commitment responses.
pub fn read_hash(bytes: &[u8]) -> Result<Hash> {
    bytes.try_into().map_err(|_| Error::Framing)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object<'a> {
    Manifest(&'a [u8]),
    Batch(&'a [u8]),
}

pub fn encode_after(objects: &[Object<'_>]) -> Result<Vec<u8>> {
    let mut out = Encoder::new(MAX_AFTER);
    out.count(objects.len(), 64)?;
    for object in objects {
        let (kind, bytes) = match object {
            Object::Manifest(m) => (1, m),
            Object::Batch(t) => (2, t),
        };
        out.put(&[kind])?;
        out.count(bytes.len(), MAX_HEADER)?;
        out.put(bytes)?;
    }
    Ok(out.finish())
}

pub fn decode_after(bytes: &[u8]) -> Result<Vec<Object<'_>>> {
    let mut input = Decoder::new(bytes, MAX_AFTER)?;
    let count = input.count(64)?;
    let mut objects = Vec::with_capacity(count);
    for _ in 0..count {
        objects.push(match input.array()? {
            [1] => Object::Manifest(input.bytes(MAX_HEADER)?),
            [2] => Object::Batch(input.bytes(MAX_HEADER)?),
            _ => return Err(Error::Framing),
        });
    }
    input.finish()?;
    Ok(objects)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upload<'a> {
    pub header: &'a [u8],
    pub blob: &'a [u8],
}

impl<'a> Upload<'a> {
    fn write(&self, mut out: Encoder, limit: usize) -> Result<Vec<u8>> {
        out.count(self.header.len(), MAX_HEADER)?;
        out.put(self.header)?;
        out.count(self.blob.len(), limit)?;
        out.put(self.blob)?;
        Ok(out.finish())
    }

    fn read(mut input: Decoder<'a>, limit: usize) -> Result<Self> {
        let upload = Self {
            header: input.bytes(MAX_HEADER)?,
            blob: input.bytes(limit)?,
        };
        input.finish()?;
        if !crate::content::valid_blob_len(upload.blob.len()) {
            return Err(Error::Framing);
        }
        Ok(upload)
    }

    pub fn encode_batch(&self) -> Result<Vec<u8>> {
        self.write(Encoder::new(MAX_BATCH_BODY), MAX_BATCH)
    }

    pub fn decode_batch(bytes: &'a [u8]) -> Result<Self> {
        Self::read(Decoder::new(bytes, MAX_BATCH_BODY)?, MAX_BATCH)
    }

    pub fn encode_epoch(&self) -> Result<Vec<u8>> {
        self.write(Encoder::new(MAX_EPOCH_BODY), MAX_SNAPSHOT)
    }

    pub fn decode_epoch(bytes: &'a [u8]) -> Result<Self> {
        Self::read(Decoder::new(bytes, MAX_EPOCH_BODY)?, MAX_SNAPSHOT)
    }

    pub fn encode_account(&self, token: &Secret) -> Result<AccountBody> {
        // Insert the token only after the last fallible allocation.
        let mut out = Encoder::new(MAX_ACCOUNT_BODY);
        out.put(&[0; 32])?;
        let mut body = Zeroizing::new(self.write(out, MAX_SNAPSHOT)?);
        body[..32].copy_from_slice(token.0.as_ref());
        Ok(AccountBody(body))
    }

    pub fn decode_account(bytes: &'a [u8]) -> Result<(Secret, Self)> {
        let mut input = Decoder::new(bytes, MAX_ACCOUNT_BODY)?;
        let token = Secret::read(&mut input)?;
        Ok((token, Self::read(input, MAX_SNAPSHOT)?))
    }
}

pub struct AccountBody(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for AccountBody {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
