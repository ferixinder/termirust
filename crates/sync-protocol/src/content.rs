use std::convert::Infallible;

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
};
use rand_core::{CryptoRng, TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use crate::{
    Bundle, Context, Decoder, Encoder, Error, Keys, MAX_BATCH, MAX_SNAPSHOT, Result, Secret, hash,
    keys::{BoxKem, valid_x25519},
};

// HPKE requires an infallible CryptoRng. Discard the entire proposal on any OS error.
pub(crate) struct OsRandom(bool);

impl OsRandom {
    pub(crate) fn run<T>(f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let mut rng = Self(false);
        let result = f(&mut rng);
        if rng.0 { Err(Error::Random) } else { result }
    }
}

impl TryCryptoRng for OsRandom {}

impl TryRng for OsRandom {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> std::result::Result<(), Infallible> {
        if getrandom::fill(bytes).is_err() {
            self.0 = true;
        }
        Ok(())
    }
}

fn info(context: Context, prefix: &[u8], recipient: Bundle) -> Result<Vec<u8>> {
    let mut info = context.message("wrap", &hash(prefix))?;
    info.extend_from_slice(&recipient.encode());
    Ok(info)
}

pub(crate) fn wrap(
    context: Context,
    prefix: &[u8],
    recipient: Bundle,
    secret: &Secret,
    rng: &mut impl CryptoRng,
    out: &mut Encoder,
) -> Result<()> {
    let public =
        <BoxKem as Kem>::PublicKey::from_bytes(&recipient.wrapping).map_err(|_| Error::Framing)?;
    let (enc, ciphertext) =
        hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, BoxKem>(
            &OpModeS::Base,
            &public,
            &info(context, prefix, recipient)?,
            secret.0.as_ref(),
            prefix,
            rng,
        )
        .map_err(|_| Error::Framing)?;
    out.put(&recipient.recipient())?;
    out.put(&enc.to_bytes())?;
    out.put(&ciphertext)
}

pub(crate) fn unwrap_secret(
    context: Context,
    prefix: &[u8],
    envelope: &[u8],
    keys: &Keys,
) -> Result<Secret> {
    let mut input = Decoder::new(envelope, 80)?;
    let enc = input.array()?;
    if !valid_x25519(enc) {
        return Err(Error::Unusable);
    }
    let encapsulated =
        <BoxKem as Kem>::EncappedKey::from_bytes(&enc).map_err(|_| Error::Unusable)?;
    let secret = Zeroizing::new(
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, BoxKem>(
            &OpModeR::Base,
            &keys.wrapping,
            &encapsulated,
            &info(context, prefix, keys.bundle())?,
            input.take(48)?,
            prefix,
        )
        .map_err(|_| Error::Unusable)?,
    );
    if secret.len() != 32 {
        return Err(Error::Unusable);
    }
    // Copied in place, so no unprotected copy stays on the stack.
    let mut out = Secret(Zeroizing::new([0; 32]));
    out.0.copy_from_slice(&secret);
    Ok(out)
}

pub struct Plaintext(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Plaintext {
    fn as_ref(&self) -> &[u8] {
        &self.0[4..]
    }
}

const BLOCK: usize = 4096;
const OVERHEAD: usize = 24 + 16;

/// The most bytes that fit into a sealed blob of this size.
pub(crate) const fn max_plaintext(limit: usize) -> usize {
    (limit - OVERHEAD) / BLOCK * BLOCK - 4
}

pub(crate) fn valid_blob_len(len: usize) -> bool {
    len >= BLOCK + OVERHEAD && (len - OVERHEAD).is_multiple_of(BLOCK)
}

#[derive(Clone, Copy)]
pub(crate) enum Content {
    Snapshot,
    Batch,
}

impl Content {
    fn parameters(self) -> (&'static str, usize) {
        match self {
            Self::Snapshot => ("snapshot", MAX_SNAPSHOT),
            Self::Batch => ("batch", MAX_BATCH),
        }
    }

    fn cipher(self, context: Context, epoch: u64, secret: &Secret) -> Result<XChaCha20Poly1305> {
        let key = secret.derive(context, self.parameters().0, &epoch.to_be_bytes())?;
        Ok(XChaCha20Poly1305::new((&*key.0).into()))
    }

    pub(crate) fn seal(
        self,
        context: Context,
        epoch: u64,
        secret: &Secret,
        header: &[u8],
        bytes: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<u8>> {
        let (tag, limit) = self.parameters();
        let size = bytes
            .len()
            .checked_add(4)
            .and_then(|n| n.checked_next_multiple_of(BLOCK))
            .ok_or(Error::Framing)?;
        if size > limit - OVERHEAD {
            return Err(Error::Framing);
        }
        let mut padded = Zeroizing::new(vec![0; size]);
        padded[..4].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
        padded[4..4 + bytes.len()].copy_from_slice(bytes);
        let mut nonce = XNonce::default();
        rng.fill_bytes(&mut nonce);
        let payload = Payload {
            msg: &padded,
            aad: &context.message(tag, header)?,
        };
        let ciphertext = self
            .cipher(context, epoch, secret)?
            .encrypt(&nonce, payload)
            .map_err(|_| Error::Unusable)?;
        Ok([nonce.as_slice(), &ciphertext].concat())
    }

    pub(crate) fn open(
        self,
        context: Context,
        epoch: u64,
        secret: &Secret,
        header: &[u8],
        blob: &[u8],
    ) -> Result<Plaintext> {
        let (tag, limit) = self.parameters();
        if blob.len() > limit || !valid_blob_len(blob.len()) {
            return Err(Error::Unusable);
        }
        let (nonce, body) = blob.split_at(24);
        let payload = Payload {
            msg: body,
            aad: &context.message(tag, header)?,
        };
        let nonce = XNonce::try_from(nonce).map_err(|_| Error::Unusable)?;
        let mut padded = Zeroizing::new(
            self.cipher(context, epoch, secret)?
                .decrypt(&nonce, payload)
                .map_err(|_| Error::Unusable)?,
        );
        let mut reader = Decoder::new(&padded, limit)?;
        let bytes = reader.bytes(limit).map_err(|_| Error::Unusable)?;
        let end = 4 + bytes.len();
        if end.next_multiple_of(BLOCK) != padded.len() || padded[end..].iter().any(|&b| b != 0) {
            return Err(Error::Unusable);
        }
        padded.truncate(end);
        Ok(Plaintext(padded))
    }
}
