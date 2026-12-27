//! One attempt per state. Drop it on timeout, lock, restart or head change.
//! Callers own expiry, durable start limits and the human comparison on each screen.
use sha2::{Digest, Sha256};

use crate::{
    Action, Bundle, Chain, Context, Decoder, Encoder, Endpoint, Error, Hash, Invitation, Keys, Pin,
    Result, Secret, Slot, VerifiedManifest,
    relay::{MAX_CONTROL, Object},
};

pub type Reply = [u8; 224];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
    pub slot: Slot,
    pub digest: Hash,
}

impl Commitment {
    pub fn encode(self) -> [u8; 48] {
        let mut out = [0; 48];
        out[..16].copy_from_slice(&self.slot);
        out[16..].copy_from_slice(&self.digest);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut input = Decoder::new(bytes, 48)?;
        Ok(Self {
            slot: input.array()?,
            digest: input.array()?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub genesis: Hash,
    pub pin: Pin,
    pub trusted: Bundle,
}

fn check_roles(trusted: Bundle, new: Bundle) -> Result<()> {
    if trusted.id().is_none()
        || new.id().is_none()
        || trusted.id() == new.id()
        || [trusted.signing, trusted.wrapping]
            .iter()
            .any(|k| *k == new.signing || *k == new.wrapping)
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn digest(context: Context, tag: &str, first: &[u8], second: &[u8]) -> Result<Hash> {
    Ok(Sha256::new()
        .chain_update(context.message(tag, b"")?)
        .chain_update(first)
        .chain_update(second)
        .finalize()
        .into())
}

fn digits(context: Context, x: &[u8], reply: &[u8]) -> Result<String> {
    let [a, b, c, ..] = digest(context, "compare", x, reply)?;
    Ok(format!("{a:02x}{b:02x}{c:02x}"))
}

/// Validate a posted B2 against the mailbox, including the join signature.
pub fn verify_reply(context: Context, commitment: Commitment, reply: &[u8]) -> Result<Bundle> {
    let mut input = Decoder::new(reply, 224)?;
    if input.take(48)? != commitment.encode() {
        return Err(Error::InvalidChain);
    }
    let new = Bundle::decode(input.take(80)?)?;
    if new.id().is_none() {
        return Err(Error::Forbidden);
    }
    input.take(32)?;
    let signature = input.array()?;
    new.verify(context, "join", &reply[..160], &signature)?;
    Ok(new)
}

/// Relay check. Use the stored B2 and compare the returned anchor with the
/// mailbox owner and frozen account history before publishing the opening.
pub fn verify_opening(
    invite: &Invitation,
    commitment: Hash,
    reply: &[u8],
    opening: &[u8],
) -> Result<Anchor> {
    let new = verify_reply(
        invite.context,
        Commitment {
            slot: invite.slot,
            digest: commitment,
        },
        reply,
    )?;
    let (anchor, _) = check_open(invite, commitment, new, reply, opening)?;
    Ok(anchor)
}

fn check_open<'a>(
    invite: &Invitation,
    commitment: Hash,
    new: Bundle,
    reply: &[u8],
    opening: &'a [u8],
) -> Result<(Anchor, &'a [u8])> {
    let mut input = Decoder::new(opening, MAX_CONTROL)?;
    if input.take(16)? != invite.slot || Endpoint::read(&mut input)? != invite.endpoint {
        return Err(Error::InvalidChain);
    }
    let genesis = input.array()?;
    let pin = Pin::decode(input.take(80)?)?;
    if pin.epoch == 0
        || (pin.sequence == 0 && pin.manifest != pin.head)
        || (pin.epoch == 1 && pin.manifest != genesis)
    {
        return Err(Error::InvalidChain);
    }
    let trusted = Bundle::decode(input.take(80)?)?;
    check_roles(trusted, new)?;
    input.take(32)?;
    let signature = input.array()?;
    input.finish()?;
    let x = &opening[..opening.len() - 64];
    if digest(invite.context, "commit", x, b"")? != commitment {
        return Err(Error::InvalidChain);
    }
    trusted.verify(invite.context, "open", &[x, reply].concat(), &signature)?;
    Ok((
        Anchor {
            genesis,
            pin,
            trusted,
        },
        x,
    ))
}

pub struct Trusted<'a> {
    context: Context,
    keys: &'a Keys,
    pin: Pin,
    prefix: Encoder,
    nonce: Secret,
    commitment: Commitment,
}

impl<'a> Trusted<'a> {
    pub fn commit(
        chain: &Chain,
        endpoint: &Endpoint,
        genesis: Hash,
        keys: &'a Keys,
    ) -> Result<(Self, Invitation, Commitment)> {
        let mut slot = [0; 16];
        getrandom::fill(&mut slot).map_err(|_| Error::Random)?;
        Self::start(chain, endpoint, genesis, keys, slot, Secret::generate()?)
    }

    pub(crate) fn start(
        chain: &Chain,
        endpoint: &Endpoint,
        genesis: Hash,
        keys: &'a Keys,
        slot: Slot,
        nonce: Secret,
    ) -> Result<(Self, Invitation, Commitment)> {
        let context = chain.context();
        let pin = chain.pin();
        if !chain
            .roster()
            .is_some_and(|r| r.devices.contains(&keys.bundle()))
            || (pin.epoch == 1 && pin.manifest != genesis)
        {
            return Err(Error::Forbidden);
        }
        let mut prefix = Encoder::new(MAX_CONTROL);
        prefix.put(&slot)?;
        prefix.put(&endpoint.encode()?)?;
        prefix.put(&genesis)?;
        prefix.put(&pin.encode()?)?;
        prefix.put(&keys.bundle().encode())?;
        let commitment = Commitment {
            slot,
            digest: digest(context, "commit", prefix.as_ref(), nonce.0.as_ref())?,
        };
        let invite = Invitation {
            context,
            endpoint: endpoint.clone(),
            slot,
        };
        Ok((
            Self {
                context,
                keys,
                pin,
                prefix,
                nonce,
                commitment,
            },
            invite,
            commitment,
        ))
    }

    pub fn accept(self, reply: &[u8]) -> Result<Accepted<'a>> {
        let new = verify_reply(self.context, self.commitment, reply)?;
        check_roles(self.keys.bundle(), new)?;
        Ok(Accepted {
            trusted: self,
            new,
            reply: reply.try_into().map_err(|_| Error::Framing)?,
        })
    }
}

pub struct Accepted<'a> {
    trusted: Trusted<'a>,
    new: Bundle,
    reply: Reply,
}

impl Accepted<'_> {
    pub fn open(self) -> Result<(Vec<u8>, Comparison<PendingAdd>)> {
        let Trusted {
            context,
            keys,
            pin,
            mut prefix,
            nonce,
            ..
        } = self.trusted;
        prefix.put(nonce.0.as_ref())?;
        let x = prefix.as_ref();
        let signature = keys.sign(context, "open", &[x, &self.reply].concat())?;
        let digits = digits(context, x, &self.reply)?;
        prefix.put(&signature)?;
        Ok((
            prefix.finish(),
            Comparison {
                digits,
                next: PendingAdd { pin, new: self.new },
            },
        ))
    }
}

pub struct NewDevice {
    invite: Invitation,
    commitment: Hash,
}

impl NewDevice {
    pub fn fix(invite: Invitation, commitment: Hash) -> Self {
        Self { invite, commitment }
    }

    pub fn join(self, keys: &Keys) -> Result<(Joined, Reply)> {
        self.join_with(keys, Secret::generate()?)
    }

    pub(crate) fn join_with(self, keys: &Keys, random: Secret) -> Result<(Joined, Reply)> {
        let new = keys.bundle();
        if new.id().is_none() {
            return Err(Error::Forbidden);
        }
        let mut reply = [0; 224];
        reply[..16].copy_from_slice(&self.invite.slot);
        reply[16..48].copy_from_slice(&self.commitment);
        reply[48..128].copy_from_slice(&new.encode());
        reply[128..160].copy_from_slice(random.0.as_ref());
        let signature = keys.sign(self.invite.context, "join", &reply[..160])?;
        reply[160..].copy_from_slice(&signature);
        Ok((
            Joined {
                fixed: self,
                new,
                reply,
            },
            reply,
        ))
    }
}

pub struct Joined {
    fixed: NewDevice,
    new: Bundle,
    reply: Reply,
}

impl Joined {
    pub fn verify(self, opening: &[u8]) -> Result<Comparison<History>> {
        let NewDevice { invite, commitment } = self.fixed;
        let (anchor, x) = check_open(&invite, commitment, self.new, &self.reply, opening)?;
        Ok(Comparison {
            digits: digits(invite.context, x, &self.reply)?,
            next: History {
                chain: Chain::new(invite.context),
                anchor,
                new: self.new,
            },
        })
    }
}

pub struct Comparison<T> {
    digits: String,
    next: T,
}

impl<T> Comparison<T> {
    pub fn digits(self) -> (String, Confirmation<T>) {
        (self.digits, Confirmation(self.next))
    }
}

pub struct Confirmation<T>(T);

pub struct PendingAdd {
    pin: Pin,
    new: Bundle,
}

impl Confirmation<PendingAdd> {
    /// Return the exact bundle to add only if the local cut is still frozen.
    pub fn confirm(self, matched: bool, current: Pin) -> Result<Bundle> {
        if !matched || current != self.0.pin {
            return Err(Error::Forbidden);
        }
        Ok(self.0.new)
    }
}

impl Confirmation<History> {
    pub fn confirm(self, matched: bool) -> Result<History> {
        if !matched {
            return Err(Error::Forbidden);
        }
        Ok(self.0)
    }
}

pub struct History {
    chain: Chain,
    anchor: Anchor,
    new: Bundle,
}

impl History {
    /// Consume one signed header at a time, starting at genesis. Stop at the compared cut.
    pub fn advance(mut self, object: Object<'_>) -> Result<Self> {
        if self.at_cut() {
            return Err(Error::InvalidChain);
        }
        match object {
            Object::Manifest(m) => {
                let pin = self.chain.verify_manifest(m)?.pin();
                if pin.epoch == 1 && pin.manifest != self.anchor.genesis {
                    return Err(Error::InvalidChain);
                }
            }
            Object::Batch(t) => {
                self.chain.verify_batch(t)?;
            }
        }
        let pin = self.chain.pin();
        let target = self.anchor.pin;
        if pin.epoch > target.epoch
            || (pin.epoch == target.epoch
                && (pin.manifest != target.manifest
                    || pin.sequence > target.sequence
                    || (pin.sequence == target.sequence && pin.head != target.head)))
        {
            return Err(Error::InvalidChain);
        }
        Ok(self)
    }

    pub fn at_cut(&self) -> bool {
        self.chain.pin() == self.anchor.pin
    }

    /// Verify the first object after the cut. Open the returned manifest's
    /// envelope and snapshot before persisting the chain.
    pub fn verify_add(mut self, header: &[u8]) -> Result<(Chain, VerifiedManifest<'_>)> {
        let roster = self.chain.roster().ok_or(Error::InvalidChain)?;
        if !self.at_cut()
            || !roster.devices.contains(&self.anchor.trusted)
            || roster.devices.contains(&self.new)
        {
            return Err(Error::InvalidChain);
        }
        let manifest = self.chain.verify_manifest(header)?;
        if manifest.action() != Action::Add
            || manifest.author() != self.anchor.trusted
            || !self
                .chain
                .roster()
                .is_some_and(|r| r.devices.contains(&self.new))
        {
            return Err(Error::InvalidChain);
        }
        Ok((self.chain, manifest))
    }
}
