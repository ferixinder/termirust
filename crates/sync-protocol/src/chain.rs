use std::collections::BTreeSet;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::{
    Bundle, Context, Decoder, Encoder, Error, Hash, Id, Keys, MAX_BATCH, MAX_COUNTER, MAX_HEADER,
    MAX_SNAPSHOT, Pin, Plaintext, Result, Secret,
    content::{self, Content, OsRandom},
    hash,
};

/// How many an account can have at the same time.
pub const MAX_DEVICES: usize = 16;
const ENVELOPE: usize = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Action {
    Create = 0,
    Add = 1,
    Remove = 2,
    Compact = 3,
    Recover = 4,
    ChangePreference = 5,
}

impl Action {
    fn read(input: &mut Decoder<'_>) -> Result<Self> {
        match input.array()? {
            [0] => Ok(Self::Create),
            [1] => Ok(Self::Add),
            [2] => Ok(Self::Remove),
            [3] => Ok(Self::Compact),
            [4] => Ok(Self::Recover),
            [5] => Ok(Self::ChangePreference),
            _ => Err(Error::Forbidden),
        }
    }
}

/// Persist all four fields with the pin. A current device list alone cannot
/// prevent a later signer from reinstating retired credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    pub recovery: Bundle,
    pub devices: Vec<Bundle>,
    pub retired_ids: BTreeSet<Id>,
    pub retired_keys: BTreeSet<[u8; 32]>,
}

fn check_set(recovery: Bundle, devices: &[Bundle], previous: Option<&Roster>) -> Result<()> {
    if recovery.id.is_some() || !(1..=MAX_DEVICES).contains(&devices.len()) {
        return Err(Error::Forbidden);
    }
    if previous.is_some_and(|roster| {
        [recovery.signing, recovery.wrapping]
            .iter()
            .any(|key| roster.retired_keys.contains(key))
    }) {
        return Err(Error::Forbidden);
    }
    let mut keys = BTreeSet::new();
    let mut last = None;
    for bundle in std::iter::once(&recovery).chain(devices) {
        if !keys.insert(bundle.signing) || !keys.insert(bundle.wrapping) {
            return Err(Error::Forbidden);
        }
    }
    for bundle in devices {
        let id = bundle.id.ok_or(Error::Forbidden)?;
        if last >= Some(id) {
            return Err(Error::Framing);
        }
        last = Some(id);
        if let Some(roster) = previous {
            if roster.retired_ids.contains(&id)
                || roster.retired_keys.contains(&bundle.signing)
                || roster.retired_keys.contains(&bundle.wrapping)
            {
                return Err(Error::Forbidden);
            }
            for old in &roster.devices {
                if old != bundle
                    && (old.id == bundle.id
                        || [old.signing, old.wrapping]
                            .iter()
                            .any(|k| *k == bundle.signing || *k == bundle.wrapping))
                {
                    return Err(Error::Forbidden);
                }
            }
        }
    }
    Ok(())
}

/// The devices that a manifest lists. Only for one that was verified before.
pub fn listed_devices(manifest: &[u8]) -> Result<Vec<Bundle>> {
    let mut input = Decoder::new(manifest, MAX_HEADER)?;
    Context::read(&mut input)?;
    input.counter()?;
    input.take(80)?;
    Action::read(&mut input)?;
    input.take(16 + 80)?;
    let count = input.count(MAX_DEVICES)?;
    (0..count)
        .map(|_| Bundle::decode(input.take(80)?))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    context: Context,
    pin: Pin,
    roster: Option<Roster>,
}

/// Locally signed bytes still have to pass through the chain before opening.
pub struct Proposal {
    pub header: Vec<u8>,
    pub blob: Vec<u8>,
}

impl Chain {
    pub fn context(&self) -> Context {
        self.context
    }

    pub fn new(context: Context) -> Self {
        Self {
            context,
            pin: Pin::ZERO,
            roster: None,
        }
    }

    /// Only for a trusted local checkpoint, never a relay-supplied head.
    pub fn resume(context: Context, pin: Pin, roster: Roster) -> Result<Self> {
        if pin.epoch == 0
            || pin.epoch > MAX_COUNTER
            || pin.sequence > MAX_COUNTER
            || (pin.sequence == 0 && pin.head != pin.manifest)
        {
            return Err(Error::InvalidChain);
        }
        // Every retired device leaves one ID and two keys. Anything else was not stored whole.
        let first = pin.epoch == 1;
        if roster.retired_keys.len() != 2 * roster.retired_ids.len()
            || (first && (roster.devices.len() != 1 || !roster.retired_ids.is_empty()))
        {
            return Err(Error::InvalidChain);
        }
        check_set(roster.recovery, &roster.devices, Some(&roster))?;
        Ok(Self {
            context,
            pin,
            roster: Some(roster),
        })
    }

    pub fn pin(&self) -> Pin {
        self.pin
    }
    pub fn roster(&self) -> Option<&Roster> {
        self.roster.as_ref()
    }

    fn authorize(
        &self,
        action: Action,
        signer: [u8; 16],
        recovery: Bundle,
        devices: &[Bundle],
    ) -> Result<Bundle> {
        check_set(recovery, devices, self.roster())?;
        let Some(roster) = self.roster() else {
            return match (action, devices) {
                (Action::Create, [only]) if only.recipient() == signer => Ok(*only),
                _ => Err(Error::Forbidden),
            };
        };
        if recovery != roster.recovery {
            return Err(Error::Forbidden);
        }
        let old = &roster.devices;
        let survivors = devices.iter().filter(|b| old.contains(b)).count();
        let added = devices.len() - survivors;
        let removed = old.len() - survivors;
        match action {
            Action::Recover if signer == [0; 16] && survivors == 0 && added == 1 => {
                return Ok(recovery);
            }
            Action::Add if added == 1 && removed == 0 => (),
            Action::Remove if added == 0 && removed > 0 => (),
            Action::Compact | Action::ChangePreference if added == 0 && removed == 0 => (),
            _ => return Err(Error::Forbidden),
        }
        old.iter()
            .find(|b| b.recipient() == signer && devices.contains(b))
            .copied()
            .ok_or(Error::Forbidden)
    }

    fn install(&mut self, pin: Pin, recovery: Bundle, devices: Vec<Bundle>) {
        let roster = self.roster.get_or_insert_with(|| Roster {
            recovery,
            devices: Vec::new(),
            retired_ids: BTreeSet::new(),
            retired_keys: BTreeSet::new(),
        });
        for old in &roster.devices {
            if !devices.contains(old) {
                roster.retired_ids.extend(old.id);
                roster.retired_keys.extend([old.signing, old.wrapping]);
            }
        }
        roster.devices = devices;
        self.pin = pin;
    }

    /// Devices must be in ascending ID order. The records layer validates the
    /// encrypted secrets flag and row transitions, including action 5.
    pub fn propose_manifest(
        &self,
        action: Action,
        signer: &Keys,
        recovery: Bundle,
        devices: &[Bundle],
        state: &[u8],
    ) -> Result<Proposal> {
        OsRandom::run(|rng| self.manifest_with_rng(action, signer, recovery, devices, state, rng))
    }

    pub(crate) fn manifest_with_rng(
        &self,
        action: Action,
        signer: &Keys,
        recovery: Bundle,
        devices: &[Bundle],
        state: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Proposal> {
        let author = signer.bundle().recipient();
        if self.authorize(action, author, recovery, devices)? != signer.bundle() {
            return Err(Error::Forbidden);
        }
        let epoch = self.pin.epoch + 1;
        let mut prefix = Encoder::new(MAX_HEADER);
        prefix.put(&self.context.encode())?;
        prefix.counter(epoch)?;
        prefix.put(&self.pin.encode()?)?;
        prefix.put(&[action as u8])?;
        prefix.put(&author)?;
        prefix.put(&recovery.encode())?;
        prefix.count(devices.len(), MAX_DEVICES)?;
        for device in devices {
            prefix.put(&device.encode())?;
        }
        let prefix = prefix.finish();
        let mut secret = Secret(Zeroizing::new([0; 32]));
        rng.fill_bytes(secret.0.as_mut());
        let mut out = Encoder::new(MAX_HEADER);
        out.put(&prefix)?;
        out.count(devices.len() + 1, MAX_DEVICES + 1)?;
        for recipient in std::iter::once(&recovery).chain(devices) {
            content::wrap(self.context, &prefix, *recipient, &secret, rng, &mut out)?;
        }
        let header = out.finish();
        let blob = Content::Snapshot.seal(self.context, epoch, &secret, &header, state, rng)?;
        self.sign("manifest", signer, header, blob)
    }

    fn sign(
        &self,
        tag: &str,
        signer: &Keys,
        mut header: Vec<u8>,
        blob: Vec<u8>,
    ) -> Result<Proposal> {
        if header.len() > MAX_HEADER - 96 {
            return Err(Error::Framing);
        }
        header.extend_from_slice(&hash(&blob));
        let signature = signer.sign(self.context, tag, &header)?;
        header.extend_from_slice(&signature);
        Ok(Proposal { header, blob })
    }

    pub fn verify_manifest<'a>(&mut self, bytes: &'a [u8]) -> Result<VerifiedManifest<'a>> {
        self.verify_manifest_at_head(bytes, |_| Ok::<_, Error>(false))?
            .ok_or(Error::InvalidChain)
    }

    /// A different cut in this context returns None, without verifying the signature.
    /// Relays with an external retirement index supply a lookup for each proposed ID and key.
    pub fn verify_manifest_at_head<'a, E: From<Error>>(
        &mut self,
        bytes: &'a [u8],
        mut retired: impl FnMut(&[u8]) -> std::result::Result<bool, E>,
    ) -> std::result::Result<Option<VerifiedManifest<'a>>, E> {
        let mut input = Decoder::new(bytes, MAX_HEADER)?;
        let context = Context::read(&mut input)?;
        let epoch = input.counter()?;
        let prior = Pin::decode(input.take(80)?)?;
        if context != self.context {
            return Err(Error::InvalidChain.into());
        }
        if epoch != self.pin.epoch + 1 || prior != self.pin {
            return Ok(None);
        }
        let action = Action::read(&mut input)?;
        let signer = input.array()?;
        let recovery = Bundle::decode(input.take(80)?)?;
        let count = input.count(MAX_DEVICES)?;
        let mut devices = Vec::new();
        for _ in 0..count {
            devices.push(Bundle::decode(input.take(80)?)?);
        }
        let author = self.authorize(action, signer, recovery, &devices)?;
        let prefix = &bytes[..bytes.len() - input.remaining()];
        if input.count(MAX_DEVICES + 1)? != count + 1 {
            return Err(Error::Framing.into());
        }
        let envelopes = input.take((count + 1) * ENVELOPE)?;
        for (recipient, envelope) in std::iter::once(&recovery)
            .chain(&devices)
            .zip(envelopes.as_chunks::<ENVELOPE>().0)
        {
            if envelope[..16] != recipient.recipient() {
                return Err(Error::Framing.into());
            }
        }
        let header = &bytes[..bytes.len() - input.remaining()];
        let digest = verify_tail(context, "manifest", author, bytes, input)?;
        for bundle in std::iter::once(&recovery).chain(&devices) {
            if let Some(id) = bundle.id
                && retired(&id.bytes())?
            {
                return Err(Error::Forbidden.into());
            }
            if retired(&bundle.signing)? || retired(&bundle.wrapping)? {
                return Err(Error::Forbidden.into());
            }
        }
        let manifest = hash(bytes);
        let pin = Pin {
            epoch,
            manifest,
            sequence: 0,
            head: manifest,
        };
        let recipients = std::iter::once(recovery)
            .chain(devices.iter().copied())
            .collect();
        self.install(pin, recovery, devices);
        Ok(Some(VerifiedManifest {
            context,
            pin,
            action,
            author,
            prefix,
            recipients,
            envelopes,
            header,
            digest,
        }))
    }

    fn author(&self, id: Id) -> Result<Bundle> {
        self.roster()
            .and_then(|r| r.devices.iter().find(|b| b.id == Some(id)))
            .copied()
            .ok_or(Error::Forbidden)
    }

    pub fn propose_batch(&self, signer: &Keys, key: &EpochKey, changes: &[u8]) -> Result<Proposal> {
        OsRandom::run(|rng| self.batch_with_rng(signer, key, changes, rng))
    }

    pub(crate) fn batch_with_rng(
        &self,
        signer: &Keys,
        key: &EpochKey,
        changes: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Proposal> {
        let id = signer.bundle().id.ok_or(Error::Forbidden)?;
        if self.author(id)? != signer.bundle() {
            return Err(Error::Forbidden);
        }
        let pin = self.pin;
        if key.manifest != pin.manifest {
            return Err(Error::InvalidChain);
        }
        let mut out = Encoder::new(MAX_HEADER);
        out.put(&self.context.encode())?;
        out.counter(pin.epoch)?;
        out.put(&pin.manifest)?;
        out.counter(pin.sequence + 1)?;
        out.put(&pin.head)?;
        out.put(&id.bytes())?;
        let header = out.finish();
        let blob =
            Content::Batch.seal(self.context, pin.epoch, &key.secret, &header, changes, rng)?;
        self.sign("batch", signer, header, blob)
    }

    pub fn verify_batch<'a>(&mut self, bytes: &'a [u8]) -> Result<VerifiedBatch<'a>> {
        self.verify_batch_at_head(bytes)?.ok_or(Error::InvalidChain)
    }

    /// A different cut in this context returns None, without verifying the signature.
    pub fn verify_batch_at_head<'a>(
        &mut self,
        bytes: &'a [u8],
    ) -> Result<Option<VerifiedBatch<'a>>> {
        let mut input = Decoder::new(bytes, MAX_HEADER)?;
        let context = Context::read(&mut input)?;
        let epoch = input.counter()?;
        let manifest = input.array()?;
        let sequence = input.counter()?;
        let previous = input.array::<32>()?;
        if self.pin.epoch == 0 || context != self.context {
            return Err(Error::InvalidChain);
        }
        if epoch != self.pin.epoch
            || manifest != self.pin.manifest
            || sequence != self.pin.sequence + 1
            || previous != self.pin.head
        {
            return Ok(None);
        }
        let author = self.author(Id::new(input.array()?)?)?;
        let header = &bytes[..bytes.len() - input.remaining()];
        let digest = verify_tail(context, "batch", author, bytes, input)?;
        self.pin = Pin {
            epoch,
            manifest,
            sequence,
            head: hash(bytes),
        };
        Ok(Some(VerifiedBatch {
            context,
            pin: self.pin,
            author,
            header,
            digest,
        }))
    }
}

fn verify_tail(
    context: Context,
    tag: &str,
    author: Bundle,
    bytes: &[u8],
    mut input: Decoder<'_>,
) -> Result<Hash> {
    let digest = input.array()?;
    let signature = input.array()?;
    input.finish()?;
    author.verify(context, tag, &bytes[..bytes.len() - 64], &signature)?;
    Ok(digest)
}

fn check_blob(blob: &[u8], digest: Hash, limit: usize) -> Result<()> {
    if blob.len() > limit {
        return Err(Error::Framing);
    }
    if hash(blob) != digest {
        return Err(Error::InvalidChain);
    }
    Ok(())
}

pub struct EpochKey {
    manifest: Hash,
    secret: Secret,
}

impl EpochKey {
    /// For local encrypted storage, so that a restart does not need the snapshot again.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut bytes = Zeroizing::new([0; 64]);
        bytes[..32].copy_from_slice(&self.manifest);
        bytes[32..].copy_from_slice(self.secret.0.as_ref());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut input = Decoder::new(bytes, 64)?;
        Ok(Self {
            manifest: input.array()?,
            secret: Secret::decode(input.take(32)?)?,
        })
    }
}

pub struct VerifiedManifest<'a> {
    context: Context,
    pin: Pin,
    action: Action,
    author: Bundle,
    prefix: &'a [u8],
    /// In the order of the envelopes.
    recipients: Vec<Bundle>,
    envelopes: &'a [u8],
    header: &'a [u8],
    digest: Hash,
}

impl VerifiedManifest<'_> {
    pub fn pin(&self) -> Pin {
        self.pin
    }
    pub fn action(&self) -> Action {
        self.action
    }
    pub fn author(&self) -> Bundle {
        self.author
    }
    pub fn digest(&self) -> Hash {
        self.digest
    }
    pub fn check_blob(&self, blob: &[u8]) -> Result<()> {
        check_blob(blob, self.digest, MAX_SNAPSHOT)
    }

    /// Keys that are not among the recipients are `Forbidden`. `Unusable` means that the
    /// author sealed something this recipient cannot read.
    pub fn open(&self, keys: &Keys, blob: &[u8]) -> Result<(EpochKey, Plaintext)> {
        self.check_blob(blob)?;
        let envelope = self
            .envelopes
            .as_chunks::<ENVELOPE>()
            .0
            .iter()
            .zip(&self.recipients)
            .find(|(_, recipient)| **recipient == keys.bundle())
            .ok_or(Error::Forbidden)?
            .0;
        let secret = content::unwrap_secret(self.context, self.prefix, &envelope[16..], keys)?;
        let state =
            Content::Snapshot.open(self.context, self.pin.epoch, &secret, self.header, blob)?;
        Ok((
            EpochKey {
                manifest: self.pin.manifest,
                secret,
            },
            state,
        ))
    }
}

pub struct VerifiedBatch<'a> {
    context: Context,
    pin: Pin,
    author: Bundle,
    header: &'a [u8],
    digest: Hash,
}

impl VerifiedBatch<'_> {
    pub fn pin(&self) -> Pin {
        self.pin
    }
    pub fn author(&self) -> Bundle {
        self.author
    }
    pub fn digest(&self) -> Hash {
        self.digest
    }
    pub fn check_blob(&self, blob: &[u8]) -> Result<()> {
        check_blob(blob, self.digest, MAX_BATCH)
    }

    pub fn open(&self, key: &EpochKey, blob: &[u8]) -> Result<Plaintext> {
        self.check_blob(blob)?;
        if key.manifest != self.pin.manifest {
            return Err(Error::InvalidChain);
        }
        Content::Batch.open(self.context, self.pin.epoch, &key.secret, self.header, blob)
    }
}
