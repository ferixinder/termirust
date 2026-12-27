use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hpke::{Deserializable, Kem, Serializable, kem::X25519HkdfSha256};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Context, Decoder, Error, Hash, Id, Result};

pub(crate) type BoxKem = X25519HkdfSha256;

pub fn hash(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

pub struct Secret(pub Zeroizing<[u8; 32]>);

impl Secret {
    pub(crate) fn read(input: &mut Decoder<'_>) -> Result<Self> {
        let mut value = Self(Zeroizing::new([0; 32]));
        value.0.copy_from_slice(input.take(32)?);
        Ok(value)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::read(&mut Decoder::new(bytes, 32)?)
    }

    pub fn generate() -> Result<Self> {
        let mut secret = Self(Zeroizing::new([0; 32]));
        getrandom::fill(secret.0.as_mut()).map_err(|_| Error::Random)?;
        Ok(secret)
    }

    pub(crate) fn derive(&self, context: Context, tag: &str, x: &[u8]) -> Result<Self> {
        let mut out = Self(Zeroizing::new([0; 32]));
        Hkdf::<Sha256>::new(Some(&hash(&context.encode())), self.0.as_ref())
            .expand(&context.message(tag, x)?, out.0.as_mut())
            .map_err(|_| Error::Framing)?;
        Ok(out)
    }
}

/// A validated public bundle. Only recovery has no device ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub(crate) id: Option<Id>,
    pub(crate) signing: [u8; 32],
    pub(crate) wrapping: [u8; 32],
}

impl Bundle {
    pub fn id(&self) -> Option<Id> {
        self.id
    }

    /// Whether this is a sign-in device and no computer. Its id follows from its key, so nobody
    /// has to be asked, and a computer cannot become one by accident.
    pub fn is_signin(&self) -> bool {
        self.id.is_some_and(|id| id == signin_id(&self.signing))
    }

    pub(crate) fn recipient(&self) -> [u8; 16] {
        self.id.map_or([0; 16], Id::bytes)
    }

    pub fn encode(&self) -> [u8; 80] {
        let mut bytes = [0; 80];
        bytes[..16].copy_from_slice(&self.recipient());
        bytes[16..48].copy_from_slice(&self.signing);
        bytes[48..].copy_from_slice(&self.wrapping);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut input = Decoder::new(bytes, 80)?;
        let raw = input.array()?;
        let id = if raw == [0; 16] {
            None
        } else {
            Some(Id::new(raw)?)
        };
        let signing = input.array()?;
        let wrapping = input.array()?;
        input.finish()?;
        let key = VerifyingKey::from_bytes(&signing).map_err(|_| Error::Framing)?;
        let point = key.to_edwards();
        if signing == wrapping
            || key.is_weak()
            || !point.is_torsion_free()
            || point.compress().to_bytes() != signing
            || !valid_x25519(wrapping)
        {
            return Err(Error::Framing);
        }
        Ok(Self {
            id,
            signing,
            wrapping,
        })
    }

    pub fn verify(
        &self,
        context: Context,
        tag: &str,
        x: &[u8],
        signature: &[u8; 64],
    ) -> Result<()> {
        let key = VerifyingKey::from_bytes(&self.signing).map_err(|_| Error::Framing)?;
        key.verify_strict(&context.message(tag, x)?, &Signature::from_bytes(signature))
            .map_err(|_| Error::InvalidChain)
    }
}

/// The id of the sign-in device with this public signing key.
pub fn signin_id(signing: &[u8; 32]) -> Id {
    let digest = hash(&[b"termirust-sync sign-in id\0\x01".as_slice(), signing].concat());
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    // Zero would be the recovery key. Nobody will ever see this happen.
    Id::new(id).unwrap_or(Id::MAX)
}

pub(crate) fn valid_x25519(bytes: [u8; 32]) -> bool {
    // RFC 7748 decoding would silently mask the high bit and reduce modulo p.
    let mut p = [0xff; 32];
    p[31] = 0x7f;
    p[0] = 0xed;
    bytes.iter().rev().lt(p.iter().rev())
        && MontgomeryPoint(bytes).mul_clamped([0; 32]).to_bytes() != [0; 32]
}

pub struct Keys {
    bundle: Bundle,
    signing: SigningKey,
    pub(crate) wrapping: <BoxKem as Kem>::PrivateKey,
}

impl Keys {
    /// Generate and store two independent secrets under local encryption.
    pub fn device(id: Id, signing: &Secret, wrapping: &Secret) -> Result<Self> {
        if signing.0 == wrapping.0 {
            return Err(Error::Framing);
        }
        let private = <BoxKem as Kem>::PrivateKey::from_bytes(wrapping.0.as_ref())
            .map_err(|_| Error::Framing)?;
        Ok(Self::new(Some(id), signing, private))
    }

    /// Like [`Self::device`], with the id that marks a sign-in device.
    pub fn signin(signing: &Secret, wrapping: &Secret) -> Result<Self> {
        let key = SigningKey::from_bytes(&signing.0).verifying_key();
        Self::device(signin_id(&key.to_bytes()), signing, wrapping)
    }

    pub fn recovery(context: Context, seed: &Secret) -> Result<Self> {
        let signing = seed.derive(context, "recover-sign", b"")?;
        let wrapping = seed.derive(context, "recover-box", b"")?;
        let (private, _) = BoxKem::derive_keypair(wrapping.0.as_ref());
        Ok(Self::new(None, &signing, private))
    }

    fn new(id: Option<Id>, seed: &Secret, wrapping: <BoxKem as Kem>::PrivateKey) -> Self {
        let signing = SigningKey::from_bytes(&seed.0);
        let bundle = Bundle {
            id,
            signing: signing.verifying_key().to_bytes(),
            wrapping: BoxKem::sk_to_pk(&wrapping).to_bytes().into(),
        };
        Self {
            bundle,
            signing,
            wrapping,
        }
    }

    pub fn bundle(&self) -> Bundle {
        self.bundle
    }

    pub fn sign(&self, context: Context, tag: &str, x: &[u8]) -> Result<[u8; 64]> {
        Ok(self.signing.sign(&context.message(tag, x)?).to_bytes())
    }
}
