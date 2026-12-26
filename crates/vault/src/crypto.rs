use std::io::{self, Write};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{Aead, AeadInOut, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result, Secret};

const NONCE: usize = 24;
const TAG: usize = 16;

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

/// A 256-bit key that is wiped when dropped.
#[derive(Clone)]
pub(crate) struct Key(Zeroizing<[u8; 32]>);

impl Key {
    /// How much longer [`Self::seal`] makes data.
    pub const OVERHEAD: usize = NONCE + TAG;
    /// The size of a key after [`Self::seal`].
    pub const SEALED_LEN: usize = 32 + Self::OVERHEAD;

    pub fn generate() -> Result<Self> {
        Ok(Self(Zeroizing::new(random()?)))
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        Some(Self(Zeroizing::new(bytes.try_into().ok()?)))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.0).into())
    }

    /// Returns `nonce | ciphertext`. `context` is authenticated but not stored.
    pub fn seal(&self, plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let nonce: [u8; NONCE] = random()?;
        // Encrypted in place, with room for the tag, so no plaintext copy is left behind.
        let mut sealed = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG));
        sealed.extend_from_slice(plaintext);
        self.cipher()
            .encrypt_in_place(&XNonce::from(nonce), context, &mut *sealed)
            .map_err(|_| Error::Damaged)?;
        Ok([nonce.as_slice(), &sealed].concat())
    }

    /// Returns `None` when the key or context is wrong or the data was changed.
    pub fn open(&self, sealed: &[u8], context: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (nonce, msg) = sealed.split_first_chunk::<NONCE>()?;
        let payload = Payload { msg, aad: context };
        self.cipher()
            .decrypt(&XNonce::from(*nonce), payload)
            .ok()
            .map(Zeroizing::new)
    }
}

/// Settings of the password derivation, stored next to the wrapped key so they can be
/// raised later without breaking old vaults.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Kdf {
    salt: [u8; 16],
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

impl Kdf {
    /// The size of [`Self::to_bytes`].
    pub const LEN: usize = 28;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut bytes = [0; Self::LEN];
        bytes[..16].copy_from_slice(&self.salt);
        bytes[16..20].copy_from_slice(&self.memory_kib.to_be_bytes());
        bytes[20..24].copy_from_slice(&self.passes.to_be_bytes());
        bytes[24..].copy_from_slice(&self.lanes.to_be_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (salt, numbers) = bytes.split_first_chunk()?;
        let (numbers, []) = numbers.as_chunks::<4>() else {
            return None;
        };
        let &[memory_kib, passes, lanes] = numbers else {
            return None;
        };
        Some(Self {
            salt: *salt,
            memory_kib: u32::from_be_bytes(memory_kib),
            passes: u32::from_be_bytes(passes),
            lanes: u32::from_be_bytes(lanes),
        })
    }

    /// Fast and weak.
    #[cfg(test)]
    pub fn testing() -> Self {
        Self {
            salt: [7; 16],
            memory_kib: 8,
            passes: 1,
            lanes: 1,
        }
    }

    pub fn new() -> Result<Self> {
        Ok(Self {
            salt: random()?,
            // RFC 9106's second recommended option: 64 MiB, 3 passes, 4 lanes.
            memory_kib: 64 * 1024,
            passes: 3,
            lanes: 4,
        })
    }

    pub fn derive(&self, password: &Secret) -> Result<Key> {
        // The settings come from the file, so refuse absurd values before allocating.
        if self.memory_kib > 256 * 1024 || self.passes > 16 || self.lanes > 16 {
            return Err(Error::Damaged);
        }
        let params = Params::new(self.memory_kib, self.passes, self.lanes, Some(32))
            .map_err(|_| Error::Damaged)?;
        let mut key = Zeroizing::new([0; 32]);
        let mut memory = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(params.block_count())
            .map_err(|_| Error::Io(io::ErrorKind::OutOfMemory.into()))?;
        memory.resize(params.block_count(), Block::default());
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                password.expose().as_bytes(),
                &self.salt,
                key.as_mut(),
                memory.as_mut_slice(),
            )
            .map_err(|_| Error::Damaged)?;
        Ok(Key(key))
    }
}

/// Reads what [`encode`] wrote. Texts are taken directly from `bytes`; a JSON reader would
/// leave copies of escaped ones, such as private keys, in memory.
pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    rmp_serde::from_slice(bytes).map_err(|_| Error::Damaged)
}

/// Collects plaintext without leaving copies of it behind when it grows.
pub(crate) struct SecretBuffer(Zeroizing<Vec<u8>>);

impl SecretBuffer {
    pub fn new() -> Self {
        Self(Zeroizing::new(Vec::with_capacity(1024)))
    }

    pub fn push(&mut self, bytes: &[u8]) {
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            let mut bigger = Vec::with_capacity(needed.next_power_of_two());
            bigger.extend_from_slice(&self.0);
            self.0.zeroize();
            *self.0 = bigger;
        }
        self.0.extend_from_slice(bytes);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl Write for SecretBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.push(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serializes as MessagePack with field names.
pub(crate) fn encode(value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>> {
    let mut buffer = SecretBuffer::new();
    rmp_serde::encode::write_named(&mut buffer, value).map_err(|_| Error::Damaged)?;
    Ok(buffer.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_data_is_bound_to_key_and_context() {
        let key = Key::generate().expect("key");
        let sealed = key.seal(b"data", b"context").expect("sealed");
        assert_eq!(
            key.open(&sealed, b"context").expect("opens").as_slice(),
            b"data"
        );
        assert!(key.open(&sealed, b"other").is_none());
        assert!(
            Key::generate()
                .expect("key")
                .open(&sealed, b"context")
                .is_none()
        );
        let mut changed = sealed.clone();
        *changed.last_mut().expect("not empty") ^= 1;
        assert!(key.open(&changed, b"context").is_none());
        assert!(key.open(b"short", b"context").is_none());
        assert_ne!(sealed, key.seal(b"data", b"context").expect("sealed"));
    }

    #[test]
    fn long_values_survive_buffer_growth() {
        let text = "ş".repeat(5000);
        let encoded = encode(&text).expect("encoded");
        assert_eq!(decode::<String>(&encoded).expect("text"), text);
    }
}
