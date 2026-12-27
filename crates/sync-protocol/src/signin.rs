//! Sign-in with a user name and a password. See docs/SYNC.md.
//!
//! OPAQUE proves the password without showing it, and gives the client a key that the relay
//! does not know. That key opens the [`Locker`] with the secrets of the sign-in device.
//! Nothing outside of this module sees the library behind it.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use opaque_ke::errors::InternalError;
use opaque_ke::generic_array::{ArrayLength, GenericArray};
use opaque_ke::rand::{CryptoRng, Error as RandError, RngCore};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup, TripleDh,
};
use sha2::Sha256;
use zeroize::{Zeroize as _, Zeroizing};

use crate::{Context, Decoder, Encoder, Endpoint, Error, Hash, Id, Pin, Result, Secret};

const CONTEXT: &[u8] = b"termirust-sync sign-in\0\x01";
const LOCKER: &[u8] = b"termirust-sync locker\0\x01";
const ANSWER: &[u8] = b"termirust-sync answer";

pub const MAX_NAME: usize = 32;
/// What the messages of the library have as their size.
pub const REGISTRATION_REQUEST: usize = 32;
pub const REGISTRATION_RESPONSE: usize = 64;
pub const RECORD: usize = 192;
pub const LOGIN_REQUEST: usize = 96;
pub const LOGIN_RESPONSE: usize = 320;
pub const LOGIN_PROOF: usize = 64;
pub const SETUP: usize = 128;
/// Version, P, genesis hash, pin, device and its two secrets.
const PLAIN_LOCKER: usize = 2 + 64 + 32 + 80 + 16 + 32 + 32;
pub const SEALED_LOCKER: usize = 24 + PLAIN_LOCKER + 16;
pub const MAX_ANSWER: usize = 4 + 336 + 4 + SEALED_LOCKER + 32;

struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2_old::Sha512>;
    type Ksf = Stretch;
}

/// Argon2id with the only settings there are. The library has weaker ones of its own, so this
/// has no other way to be made.
#[derive(Default)]
struct Stretch;

impl Stretch {
    const MEMORY_KIB: u32 = 256 * 1024;
    const PASSES: u32 = 3;
    const LANES: u32 = 4;

    fn derive(input: &[u8], output: &mut [u8]) -> Option<()> {
        let params = Params::new(Self::MEMORY_KIB, Self::PASSES, Self::LANES, None).ok()?;
        let mut memory = Zeroizing::new(Vec::new());
        memory.try_reserve_exact(params.block_count()).ok()?;
        memory.resize(params.block_count(), Block::default());
        // The input is already different for each user, so there is nothing to salt.
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(input, &[0; 16], output, memory.as_mut_slice())
            .ok()
    }
}

impl opaque_ke::ksf::Ksf for Stretch {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        let mut output = GenericArray::default();
        Self::derive(&input, &mut output).ok_or(InternalError::KsfError)?;
        Ok(output)
    }
}

/// The library cannot be told that there is no randomness, so this remembers it.
#[derive(Default)]
struct Random {
    failed: bool,
}

impl RngCore for Random {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        if getrandom::fill(bytes).is_err() {
            // Not zeros, which could make it draw again forever. The result is thrown away.
            bytes.fill(1);
            self.failed = true;
        }
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), RandError> {
        self.fill_bytes(bytes);
        Ok(())
    }
}

impl CryptoRng for Random {}

impl Random {
    /// Gives `value` out only when every draw for it was random.
    fn check<T>(&self, value: T) -> Result<T> {
        if self.failed {
            return Err(Error::Random);
        }
        Ok(value)
    }
}

fn expand(key: &[u8], info: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, key)
        .expand_multi_info(info, out.as_mut())
        .map_err(|_| Error::Framing)?;
    Ok(out)
}

/// The library does not wipe the keys that it hands out.
fn take(key: &mut [u8]) -> Zeroizing<Vec<u8>> {
    let copy = Zeroizing::new(key.to_vec());
    key.zeroize();
    copy
}

/// In the one spelling that everything uses.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UserName(String);

impl UserName {
    pub fn new(text: &str) -> Result<Self> {
        let is_known = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
        if !(3..=MAX_NAME).contains(&text.len()) || !text.bytes().all(is_known) {
            return Err(Error::Framing);
        }
        Ok(Self(text.to_ascii_lowercase()))
    }

    /// From a message, where only the one spelling is right.
    pub fn read(input: &mut Decoder<'_>) -> Result<Self> {
        let text = std::str::from_utf8(input.bytes(MAX_NAME)?).map_err(|_| Error::Framing)?;
        let name = Self::new(text)?;
        if name.0 != text {
            return Err(Error::Framing);
        }
        Ok(name)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn identifiers(&self) -> Identifiers<'_> {
        Identifiers {
            client: Some(self.0.as_bytes()),
            server: None,
        }
    }
}

/// The key of the relay. Together with the records it allows offline guesses, so it is not
/// kept next to them.
pub struct Setup(ServerSetup<Suite>);

/// A login that waits for the proof of the client.
pub struct Pending(ServerLogin<Suite>);

impl Setup {
    pub fn generate() -> Result<Self> {
        let mut random = Random::default();
        let setup = ServerSetup::new(&mut random);
        random.check(Self(setup))
    }

    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        take(&mut self.0.serialize())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SETUP {
            return Err(Error::Framing);
        }
        let setup = ServerSetup::deserialize(bytes).map_err(|_| Error::Framing)?;
        Ok(Self(setup))
    }

    /// Answers [`Registration::start`].
    pub fn register(&self, name: &UserName, request: &[u8]) -> Result<Vec<u8>> {
        exact(request, REGISTRATION_REQUEST)?;
        let request = RegistrationRequest::deserialize(request).map_err(|_| Error::Framing)?;
        let started = ServerRegistration::<Suite>::start(&self.0, request, name.0.as_bytes())
            .map_err(|_| Error::Framing)?;
        Ok(started.message.serialize().to_vec())
    }

    /// Answers [`Attempt::start`]. Without a record the answer looks like any other, and no
    /// proof will be right.
    pub fn login(
        &self,
        name: &UserName,
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Pending, Vec<u8>)> {
        exact(request, LOGIN_REQUEST)?;
        let request = CredentialRequest::deserialize(request).map_err(|_| Error::Framing)?;
        let record = record.map(read_record).transpose()?;
        let mut random = Random::default();
        let parameters = ServerLoginParameters {
            context: Some(CONTEXT),
            identifiers: name.identifiers(),
        };
        let id = name.0.as_bytes();
        let started = ServerLogin::start(&mut random, &self.0, record, request, id, parameters)
            .map_err(|_| Error::Framing)?;
        let answer = started.message.serialize().to_vec();
        random.check((Pending(started.state), answer))
    }
}

fn exact(bytes: &[u8], len: usize) -> Result<()> {
    match bytes.len() == len {
        true => Ok(()),
        false => Err(Error::Framing),
    }
}

fn read_record(bytes: &[u8]) -> Result<ServerRegistration<Suite>> {
    exact(bytes, RECORD)?;
    ServerRegistration::deserialize(bytes).map_err(|_| Error::Framing)
}

/// Whether a relay could use this record.
pub fn check_record(bytes: &[u8]) -> Result<()> {
    read_record(bytes).map(|_| ())
}

impl Pending {
    /// Checks the proof. The answer tells where the server is now and brings the locker, and
    /// only the client of this login can believe it.
    pub fn finish(self, proof: &[u8], endpoint: &Endpoint, locker: &[u8]) -> Result<Vec<u8>> {
        exact(proof, LOGIN_PROOF)?;
        let proof = CredentialFinalization::deserialize(proof).map_err(|_| Error::Framing)?;
        let parameters = ServerLoginParameters {
            context: Some(CONTEXT),
            // The state has them already.
            identifiers: Identifiers::default(),
        };
        let done = self.0.finish(proof, parameters);
        let mut done = done.map_err(|_| Error::Forbidden)?;
        let session = take(&mut done.session_key);
        exact(locker, SEALED_LOCKER)?;
        let mut answer = Encoder::new(MAX_ANSWER);
        answer.bytes(&endpoint.encode()?)?;
        answer.bytes(locker)?;
        let tag = mac(&session, answer.as_ref())?.finalize().into_bytes();
        answer.put(&tag)?;
        Ok(answer.finish())
    }
}

fn mac(session: &[u8], answer: &[u8]) -> Result<Hmac<Sha256>> {
    let key = expand(session, &[ANSWER])?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_ref()).map_err(|_| Error::Framing)?;
    mac.update(answer);
    Ok(mac)
}

/// Sets a password.
pub struct Registration<'a> {
    state: ClientRegistration<Suite>,
    name: &'a UserName,
    password: &'a str,
}

impl<'a> Registration<'a> {
    /// `password` has to be in its one spelling, see [`Password`].
    pub fn start(name: &'a UserName, password: &'a Password) -> Result<(Self, Vec<u8>)> {
        let password = password.as_str();
        let mut random = Random::default();
        let started = ClientRegistration::start(&mut random, password.as_bytes())
            .map_err(|_| Error::Framing)?;
        let request = started.message.serialize().to_vec();
        let state = started.state;
        random.check((
            Self {
                state,
                name,
                password,
            },
            request,
        ))
    }

    /// Returns what the relay stores. Takes about a second.
    pub fn finish(self, response: &[u8], locker: &Locker) -> Result<(Vec<u8>, Vec<u8>)> {
        exact(response, REGISTRATION_RESPONSE)?;
        let response = RegistrationResponse::deserialize(response).map_err(|_| Error::Framing)?;
        let mut random = Random::default();
        let parameters = ClientRegistrationFinishParameters::new(self.name.identifiers(), None);
        let mut done = self
            .state
            .finish(&mut random, self.password.as_bytes(), response, parameters)
            .map_err(|_| Error::Unusable)?;
        let export = take(&mut done.export_key);
        let record: RegistrationUpload<Suite> = done.message;
        let record = ServerRegistration::finish(record).serialize().to_vec();
        random.check((record, locker.seal(self.name, &export)?))
    }
}

/// Signs in.
pub struct Attempt<'a> {
    state: ClientLogin<Suite>,
    name: &'a UserName,
    password: &'a str,
}

/// The password was right. The answer to the proof is still missing.
pub struct Proven {
    name: UserName,
    session: Zeroizing<Vec<u8>>,
    export: Zeroizing<Vec<u8>>,
}

impl<'a> Attempt<'a> {
    pub fn start(name: &'a UserName, password: &'a Password) -> Result<(Self, Vec<u8>)> {
        let password = password.as_str();
        let mut random = Random::default();
        let started =
            ClientLogin::start(&mut random, password.as_bytes()).map_err(|_| Error::Framing)?;
        let request = started.message.serialize().to_vec();
        let state = started.state;
        random.check((
            Self {
                state,
                name,
                password,
            },
            request,
        ))
    }

    /// Returns the proof for the relay. [`Error::Forbidden`] when the name or the password is
    /// wrong, or when somebody pretends to be the relay. Takes about a second.
    pub fn finish(self, response: &[u8]) -> Result<(Proven, Vec<u8>)> {
        exact(response, LOGIN_RESPONSE)?;
        let response = CredentialResponse::deserialize(response).map_err(|_| Error::Framing)?;
        let parameters =
            ClientLoginFinishParameters::new(Some(CONTEXT), self.name.identifiers(), None);
        let mut random = Random::default();
        let done = self
            .state
            .finish(&mut random, self.password.as_bytes(), response, parameters);
        let mut done = done.map_err(|err| match err {
            opaque_ke::errors::ProtocolError::InvalidLoginError => Error::Forbidden,
            _ => Error::Unusable,
        })?;
        let proven = Proven {
            name: self.name.clone(),
            session: take(&mut done.session_key),
            export: take(&mut done.export_key),
        };
        random.check((proven, done.message.serialize().to_vec()))
    }
}

impl Proven {
    /// Where the server is, and what the locker holds.
    pub fn open(self, answer: &[u8]) -> Result<(Endpoint, Locker)> {
        if answer.len() > MAX_ANSWER {
            return Err(Error::Framing);
        }
        let start = answer.len().checked_sub(32).ok_or(Error::Framing)?;
        let (body, tag) = answer.split_at(start);
        let mac = mac(&self.session, body)?;
        mac.verify_slice(tag).map_err(|_| Error::Forbidden)?;
        let mut input = Decoder::new(body, MAX_ANSWER)?;
        let endpoint = Endpoint::decode(input.bytes(336)?)?;
        let locker = input.bytes(SEALED_LOCKER)?;
        input.finish()?;
        Ok((endpoint, Locker::open(&self.name, &self.export, locker)?))
    }
}

/// The secrets of the sign-in device, and where its account begins.
pub struct Locker {
    pub context: Context,
    pub genesis: Hash,
    /// Lists the sign-in device.
    pub pin: Pin,
    pub device: Id,
    pub signing: Secret,
    pub wrapping: Secret,
}

impl Locker {
    fn key(name: &UserName, export: &[u8]) -> Result<XChaCha20Poly1305> {
        let mut info = Encoder::new(4 + MAX_NAME);
        info.bytes(name.0.as_bytes())?;
        let key = expand(export, &[LOCKER, info.as_ref()])?;
        XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Framing)
    }

    fn seal(&self, name: &UserName, export: &[u8]) -> Result<Vec<u8>> {
        let mut plain = Encoder::with_capacity(PLAIN_LOCKER, PLAIN_LOCKER);
        plain.put(&1u16.to_be_bytes())?;
        plain.put(&self.context.encode())?;
        plain.put(&self.genesis)?;
        plain.put(&self.pin.encode()?)?;
        plain.put(&self.device.bytes())?;
        plain.put(self.signing.0.as_ref())?;
        plain.put(self.wrapping.0.as_ref())?;
        let mut nonce = [0; 24];
        getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
        let payload = Payload {
            msg: plain.as_ref(),
            aad: name.0.as_bytes(),
        };
        let sealed = Self::key(name, export)?
            .encrypt(&XNonce::from(nonce), payload)
            .map_err(|_| Error::Unusable)?;
        Ok([nonce.as_slice(), &sealed].concat())
    }

    fn open(name: &UserName, export: &[u8], sealed: &[u8]) -> Result<Self> {
        exact(sealed, SEALED_LOCKER)?;
        let (nonce, body) = sealed.split_at(24);
        let payload = Payload {
            msg: body,
            aad: name.0.as_bytes(),
        };
        let nonce = XNonce::try_from(nonce).map_err(|_| Error::Unusable)?;
        let plain = Self::key(name, export)?.decrypt(&nonce, payload);
        let plain = Zeroizing::new(plain.map_err(|_| Error::Unusable)?);
        let mut input = Decoder::new(&plain, PLAIN_LOCKER)?;
        if u16::from_be_bytes(input.array()?) != 1 {
            return Err(Error::Newer);
        }
        let locker = Self {
            context: Context::read(&mut input)?,
            genesis: input.array()?,
            pin: Pin::decode(input.take(80)?)?,
            device: Id::new(input.array()?)?,
            signing: Secret::read(&mut input)?,
            wrapping: Secret::read(&mut input)?,
        };
        input.finish()?;
        Ok(locker)
    }
}

/// In the one spelling that every computer makes of the same keys.
pub struct Password(Zeroizing<String>);

impl Password {
    pub const MIN: usize = 12;
    pub const MAX: usize = 256;

    /// Says nothing about how easy it is to guess.
    pub fn new(typed: &str) -> Result<Self> {
        // More than any allowed one can have, so that nobody waits for the rest.
        if typed.len() > 16 * Self::MAX {
            return Err(Error::Framing);
        }
        let normal = icu_normalizer::ComposingNormalizerBorrowed::new_nfc().normalize(typed);
        let mut text = Zeroizing::new(String::with_capacity(normal.len()));
        text.push_str(&normal);
        if let std::borrow::Cow::Owned(normal) = normal {
            drop(Zeroizing::new(normal));
        }
        if !(Self::MIN..=Self::MAX).contains(&text.chars().count()) {
            return Err(Error::Framing);
        }
        Ok(Self(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests;
