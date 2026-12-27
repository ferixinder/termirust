//! Follows the signed history of an account and opens what it needs of the content.
use termirust_sync_protocol::records::{State, decode_changes};
use termirust_sync_protocol::relay::{self, Object};
use termirust_sync_protocol::{
    Action, Bundle, Chain, EpochKey, Error as Content, Hash, Keys, MAX_BATCH, MAX_SNAPSHOT, Pin,
};

use crate::remote::Remote;
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Signed by a device, but not readable or not valid.
    Unusable,
    /// Only a newer version of this app may be able to read it.
    Newer,
    /// A snapshot with other content than this device had at the same point.
    Differs,
}

impl From<Content> for Fault {
    fn from(err: Content) -> Self {
        match err {
            Content::Newer | Content::UnsupportedVersion => Self::Newer,
            _ => Self::Unusable,
        }
    }
}

enum Item {
    Manifest(Vec<u8>),
    Batch(Vec<u8>),
}

/// A verified way from a known point to the head of the server. The blobs before the last
/// manifest are gone there, so only what follows is kept.
pub(crate) struct Walk {
    start: Chain,
    items: Vec<Item>,
    pub end: Chain,
    /// The signed id of the very first object.
    pub first: Option<Hash>,
    /// Whether somebody turned syncing of secrets on or off on the way.
    pub is_flipped: bool,
    /// Whether the choice at the end has to differ from the one at the start.
    is_odd: bool,
    /// Whether nothing is known about the choice: at the beginning and after a recovery.
    is_open: bool,
}

/// All that a server may keep of the signed history of an account, with some framing.
const MAX_HISTORY: usize = 136 * 1024 * 1024;

/// Where a device was before.
pub(crate) struct Known<'a> {
    pub pin: Pin,
    pub state: &'a State,
    pub key: Option<&'a EpochKey>,
    pub journal: u64,
    pub accepts: Hash,
}

pub(crate) struct Taken {
    /// `None` when nothing could be taken.
    pub chain: Option<Chain>,
    pub key: Option<EpochKey>,
    pub state: State,
    pub journal: u64,
    pub broken: Option<Found>,
    /// What ended it early. The rest can follow later.
    pub stopped: Option<Error>,
}

/// The first object that this device cannot use.
pub(crate) struct Found {
    pub fault: Fault,
    pub author: Bundle,
    pub skipped: usize,
    pub id: Hash,
}

/// Whether another device removed this one. The server alone cannot make that up: every
/// step up to the removal is signed by a device that was listed before it. A recovery does
/// not count, because it can go on from less than what is here. The way has to lead through
/// `seen`, as in [`Walk::new`]: a removal on another branch is none.
pub(crate) fn was_removed(
    remote: &mut Remote<'_>,
    keys: &Keys,
    from: &Chain,
    seen: Pin,
) -> Result<bool> {
    let mut chain = from.clone();
    let mut is_past = chain.pin() == seen;
    let mut size = 0;
    loop {
        let page = match remote.removal(keys, chain.pin().head) {
            // A server that does not know the question, or has nothing to say.
            Err(Error::Refused(_)) => return Ok(false),
            page => page?,
        };
        size += page.len();
        if size > MAX_HISTORY {
            return Err(Content::Framing.into());
        }
        let objects = relay::decode_after(&page)?;
        if objects.is_empty() {
            return Ok(false);
        }
        for object in objects {
            match object {
                Object::Batch(bytes) => {
                    chain.verify_batch(bytes)?;
                }
                Object::Manifest(bytes) => {
                    let action = chain.verify_manifest(bytes)?.action();
                    let roster = chain.roster().ok_or(Error::Rollback)?;
                    if !roster.devices.contains(&keys.bundle()) {
                        return match action {
                            Action::Remove if is_past => Ok(true),
                            Action::Remove => Err(Error::Rollback),
                            _ => Ok(false),
                        };
                    }
                }
            }
            is_past |= chain.pin() == seen;
        }
    }
}

impl Walk {
    /// The way has to lead through all of `seen`. When it starts at the very beginning, `genesis`
    /// is the first object.
    pub fn new(
        remote: &mut Remote<'_>,
        keys: &Keys,
        from: &Chain,
        target: Pin,
        seen: &[Pin],
        genesis: Option<Hash>,
    ) -> Result<Self> {
        let mut walk = Self {
            start: from.clone(),
            items: Vec::new(),
            end: from.clone(),
            first: None,
            is_flipped: false,
            is_odd: false,
            is_open: genesis.is_some(),
        };
        let mut size = 0;
        let mut missing = seen.to_vec();
        missing.retain(|seen| *seen != from.pin());
        while walk.end.pin() != target {
            let pin = walk.end.pin();
            // There is no way back from beyond the target.
            if (pin.epoch, pin.sequence) >= (target.epoch, target.sequence) {
                return Err(Error::Rollback);
            }
            let page = remote.after(keys, pin.head, target.head)?;
            size += page.len();
            if size > MAX_HISTORY {
                return Err(Content::Framing.into());
            }
            let objects = relay::decode_after(&page)?;
            if objects.is_empty() {
                return Err(Error::Rollback);
            }
            for object in objects {
                match object {
                    Object::Manifest(bytes) => {
                        let before = walk.end.clone();
                        let manifest = walk.end.verify_manifest(bytes)?;
                        let is_flip = manifest.action() == Action::ChangePreference;
                        walk.is_flipped |= is_flip;
                        walk.is_odd ^= is_flip;
                        walk.is_open |= manifest.action() == Action::Recover;
                        walk.start = before;
                        walk.items.clear();
                        walk.items.push(Item::Manifest(bytes.to_vec()));
                    }
                    Object::Batch(bytes) => {
                        walk.end.verify_batch(bytes)?;
                        walk.items.push(Item::Batch(bytes.to_vec()));
                    }
                }
                let pin = walk.end.pin();
                let first = *walk.first.get_or_insert(pin.head);
                // Before anything more is taken from a server that made up an account.
                if genesis.is_some_and(|genesis| genesis != first) {
                    return Err(Error::Rollback);
                }
                missing.retain(|seen| *seen != pin);
            }
        }
        missing.is_empty().then_some(walk).ok_or(Error::Rollback)
    }

    /// Fetches and applies the content. Stops at the first that is not valid.
    pub fn take(self, remote: &mut Remote<'_>, keys: &Keys, known: Known<'_>) -> Result<Taken> {
        let mut chain = self.start;
        let mut taken = Taken {
            chain: None,
            key: None,
            state: known.state.clone(),
            journal: known.journal,
            broken: None,
            stopped: None,
        };
        let secrets = (!self.is_open).then(|| known.state.secrets() != self.is_odd);
        let count = self.items.len();
        for (index, item) in self.items.iter().enumerate() {
            let (author, result) = match item {
                Item::Manifest(bytes) => {
                    let is_known = chain.pin() == known.pin;
                    let manifest = chain.verify_manifest(bytes)?;
                    let blob = remote.blob(keys, manifest.digest(), MAX_SNAPSHOT)?;
                    manifest.check_blob(&blob)?;
                    let action = manifest.action();
                    let check = |next: State| {
                        let follows = known.state.follows(&next).ok_or(Fault::Unusable)?;
                        let is_expected = match action {
                            Action::Create => next.rows().next().is_none(),
                            _ if known.accepts == manifest.pin().manifest => true,
                            _ if is_known => known.state.becomes(&next, action),
                            // The signed history shows every change of this choice.
                            _ => follows && secrets.is_none_or(|on| on == next.secrets()),
                        };
                        is_expected.then_some(next).ok_or(Fault::Differs)
                    };
                    let opened = match manifest.open(keys, &blob) {
                        Err(Content::Forbidden) => return Err(Error::Removed),
                        Err(err) => Err(err.into()),
                        Ok((key, content)) => {
                            taken.journal = 0;
                            let state = State::decode(content.as_ref()).map_err(Fault::from);
                            state.and_then(check).map(|state| (state, Some(key)))
                        }
                    };
                    (manifest.author(), opened)
                }
                Item::Batch(bytes) => {
                    let batch = chain.verify_batch(bytes)?;
                    let blob = match remote.blob(keys, batch.digest(), MAX_BATCH) {
                        Ok(blob) => blob,
                        // What was done so far need not be done again.
                        Err(err) => {
                            taken.stopped = Some(err);
                            break;
                        }
                    };
                    batch.check_blob(&blob)?;
                    let key = taken.key.as_ref().or(known.key);
                    let state = key
                        .ok_or(Content::Unusable)
                        .and_then(|key| batch.open(key, &blob))
                        .and_then(|changes| decode_changes(changes.as_ref()))
                        .and_then(|edits| taken.state.apply(edits));
                    taken.journal += blob.len() as u64;
                    let state = state.map_err(Fault::from);
                    (batch.author(), state.map(|state| (state, None)))
                }
            };
            match result {
                Ok((state, key)) => {
                    taken.state = state;
                    taken.key = key.or(taken.key);
                    taken.chain = Some(chain.clone());
                }
                Err(fault) => {
                    taken.broken = Some(Found {
                        fault,
                        author,
                        skipped: count - index - 1,
                        id: chain.pin().head,
                    });
                    break;
                }
            }
        }
        Ok(taken)
    }
}
