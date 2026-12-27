//! The decrypted content of snapshots and batches: rows and edits of rows.
//!
//! A [`State`] is only ever valid as a whole. Applying a batch gives a new one or an error,
//! never a part of the batch.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use zeroize::Zeroizing;

mod json;
mod value;

pub use value::{
    Device, Forward, ForwardKind, Group, Hidden, Host, Identity, Kind, KnownHost, Protocol, Proxy,
    ProxyKind, Reference, Settings, Snippet, SshKey, Value,
};

use crate::{
    Action, Decoder, Encoder, Error, Hash, Id, MAX_BATCH, MAX_COUNTER, MAX_SNAPSHOT, Result,
    content::max_plaintext, hash,
};

pub const MAX_ROWS: usize = 32_768;
pub const MAX_EDITS: usize = 128;
/// For the edits of a batch together.
pub const MAX_CHANGES: usize = max_plaintext(MAX_BATCH) - 4;
pub const MAX_VALUE: usize = 1024 * 1024;
const PUT: u8 = 1;
const DELETE: u8 = 2;

/// One record at one revision. A deleted one stays as a tombstone without a value.
#[derive(Clone, PartialEq, Eq)]
pub struct Row {
    kind: Kind,
    revision: u64,
    value: Option<Value>,
    /// As received, because the hash of the next edit covers exactly these.
    bytes: Zeroizing<Vec<u8>>,
}

impl Row {
    fn new(id: Id, kind: Kind, revision: u64, value: Option<Value>) -> Result<Self> {
        let encoded = value.as_ref().map(Value::encode).transpose()?;
        let size = 30 + encoded.as_ref().map_or(0, |bytes| bytes.len());
        let mut out = Encoder::with_capacity(30 + MAX_VALUE, size);
        out.put(&id.bytes())?;
        out.put(&[kind as u8])?;
        out.counter(revision)?;
        out.put(&[if encoded.is_some() { PUT } else { DELETE }])?;
        out.bytes(encoded.as_ref().map_or(&[], |bytes| bytes))?;
        Ok(Self {
            kind,
            revision,
            value,
            bytes: Zeroizing::new(out.finish()),
        })
    }

    fn read(input: &mut Decoder<'_>) -> Result<(Id, Self)> {
        let mut rest = input.clone();
        let id = Id::new(input.array()?)?;
        let kind = Kind::from_byte(input.array::<1>()?[0])?;
        let revision = input.counter()?;
        if revision == 0 {
            return Err(Error::Unusable);
        }
        let op = input.array::<1>()?[0];
        let data = input.bytes(MAX_VALUE)?;
        let value = match op {
            PUT => Some(Value::decode(kind, data)?),
            // Something must have been there to delete.
            DELETE if data.is_empty() && revision > 1 => None,
            DELETE => return Err(Error::Unusable),
            _ => return Err(Error::Newer),
        };
        if value.as_ref().is_some_and(|value| value.id() != id) {
            return Err(Error::Unusable);
        }
        let bytes = rest.take(rest.remaining() - input.remaining())?;
        let row = Self {
            kind,
            revision,
            value,
            bytes: Zeroizing::new(bytes.to_vec()),
        };
        Ok((id, row))
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// `None` for a tombstone.
    pub fn value(&self) -> Option<&Value> {
        self.value.as_ref()
    }

    pub fn hash(&self) -> Hash {
        hash(&self.bytes)
    }
}

/// What an edit was made on top of. `None` for a new record.
pub type Base = Option<(u64, Hash)>;

pub struct Edit {
    base: Base,
    id: Id,
    row: Row,
}

impl Edit {
    pub fn id(&self) -> Id {
        self.id
    }

    pub fn base(&self) -> Base {
        self.base
    }

    pub fn row(&self) -> &Row {
        &self.row
    }

    /// How much of a batch this takes.
    pub fn size(&self) -> usize {
        40 + self.row.bytes.len()
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self> {
        let revision = input.counter()?;
        let hash = input.array()?;
        let base = match (revision, hash) {
            (0, _) if hash == [0; 32] => None,
            (0, _) => return Err(Error::Unusable),
            _ => Some((revision, hash)),
        };
        let (id, row) = Row::read(input)?;
        Ok(Self { base, id, row })
    }
}

/// Reads the edits of a batch without judging whether they fit a state. After a batch was
/// rejected, this shows what was skipped.
pub fn decode_changes(bytes: &[u8]) -> Result<Vec<Edit>> {
    content(|| {
        let mut input = Decoder::new(bytes, max_plaintext(MAX_BATCH))?;
        let count = input.count(MAX_EDITS)?;
        let mut edits: Vec<Edit> = Vec::with_capacity(count);
        for _ in 0..count {
            edits.push(Edit::read(&mut input)?);
        }
        input.finish()?;
        if !is_batch(&edits) {
            return Err(Error::Unusable);
        }
        Ok(edits)
    })
}

fn changes_size(edits: &[Edit]) -> usize {
    4 + edits.iter().map(Edit::size).sum::<usize>()
}

/// Whether these can be one batch.
fn is_batch(edits: &[Edit]) -> bool {
    (1..=MAX_EDITS).contains(&edits.len())
        && edits.is_sorted_by(|a, b| a.id < b.id)
        && changes_size(edits) <= max_plaintext(MAX_BATCH)
}

pub fn encode_changes(edits: &[Edit]) -> Result<Zeroizing<Vec<u8>>> {
    if !is_batch(edits) {
        return Err(Error::Framing);
    }
    let mut out = Encoder::with_capacity(max_plaintext(MAX_BATCH), changes_size(edits));
    out.count(edits.len(), MAX_EDITS)?;
    for edit in edits {
        let (revision, hash) = edit.base.unwrap_or_default();
        out.counter(revision)?;
        out.put(&hash)?;
        out.put(&edit.row.bytes)?;
    }
    Ok(Zeroizing::new(out.finish()))
}

/// The author signed this, so bad framing inside is bad content, not a bad message.
fn content<T>(read: impl FnOnce() -> Result<T>) -> Result<T> {
    read().map_err(|err| match err {
        Error::Framing => Error::Unusable,
        err => err,
    })
}

/// All rows of a vault at one position of its history.
#[derive(Clone, PartialEq, Eq)]
pub struct State {
    secrets: bool,
    /// Shared with the states before and after, which differ in few rows.
    rows: BTreeMap<Id, Arc<Row>>,
}

impl State {
    pub fn empty(secrets: bool) -> Self {
        Self {
            secrets,
            rows: BTreeMap::new(),
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        content(|| {
            let mut input = Decoder::new(bytes, max_plaintext(MAX_SNAPSHOT))?;
            let secrets = match input.array()? {
                [0] => false,
                [1] => true,
                _ => return Err(Error::Newer),
            };
            let count = input.count(MAX_ROWS)?;
            let mut rows = BTreeMap::new();
            for _ in 0..count {
                let (id, row) = Row::read(&mut input)?;
                if rows.last_key_value().is_some_and(|(last, _)| *last >= id) {
                    return Err(Error::Unusable);
                }
                rows.insert(id, Arc::new(row));
            }
            input.finish()?;
            Self { secrets, rows }.checked()
        })
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Encoder::with_capacity(max_plaintext(MAX_SNAPSHOT), self.size());
        out.put(&[u8::from(self.secrets)])?;
        out.count(self.rows.len(), MAX_ROWS)?;
        for row in self.rows.values() {
            out.put(&row.bytes)?;
        }
        Ok(Zeroizing::new(out.finish()))
    }

    fn size(&self) -> usize {
        5 + self.rows.values().map(|row| row.bytes.len()).sum::<usize>()
    }

    pub fn secrets(&self) -> bool {
        self.secrets
    }

    pub fn row(&self, id: Id) -> Option<&Row> {
        self.rows.get(&id).map(AsRef::as_ref)
    }

    pub fn rows(&self) -> impl Iterator<Item = (Id, &Row)> {
        self.rows.iter().map(|(id, row)| (*id, row.as_ref()))
    }

    /// The next revision of a record, `None` to delete it. Tombstones cannot be edited.
    pub fn edit(&self, id: Id, value: Option<Value>) -> Result<Edit> {
        let old = self.row(id);
        let kind = match (old, &value) {
            (Some(Row { value: None, .. }), _) | (None, None) => return Err(Error::Forbidden),
            (Some(old), Some(value)) if old.kind != value.kind() => return Err(Error::Forbidden),
            (_, Some(value)) if value.id() != id || value.check(self.secrets).is_err() => {
                return Err(Error::Forbidden);
            }
            (Some(old), _) => old.kind,
            (None, Some(value)) => value.kind(),
        };
        let revision = old.map_or(0, |old| old.revision) + 1;
        Ok(Edit {
            base: old.map(|old| (old.revision, old.hash())),
            id,
            row: Row::new(id, kind, revision, value)?,
        })
    }

    /// The state after a batch, or an error if any part of it does not fit.
    pub fn apply(&self, edits: Vec<Edit>) -> Result<Self> {
        if !is_batch(&edits) {
            return Err(Error::Unusable);
        }
        let mut next = self.clone();
        for edit in edits {
            let old = next.rows.get(&edit.id);
            let fits = match old {
                Some(old) => old.value.is_some() && old.kind == edit.row.kind,
                None => edit.row.value.is_some(),
            };
            if !fits
                || edit.base != old.map(|old| (old.revision, old.hash()))
                || edit.row.revision != old.map_or(0, |old| old.revision) + 1
            {
                return Err(Error::Unusable);
            }
            next.rows.insert(edit.id, Arc::new(edit.row));
        }
        next.checked()
    }

    fn checked(self) -> Result<Self> {
        if self.rows.len() > MAX_ROWS || self.size() > max_plaintext(MAX_SNAPSHOT) {
            return Err(Error::Unusable);
        }
        for value in self.rows.values().filter_map(|row| row.value()) {
            let resolves = |(kind, id)| {
                let row = self.rows.get(&id);
                row.is_some_and(|row| row.kind == kind && row.value.is_some())
            };
            value.check(self.secrets)?;
            if !value.references().into_iter().all(resolves) {
                return Err(Error::Unusable);
            }
        }
        self.check_groups()?;
        Ok(self)
    }

    /// Every group must end at one without a parent.
    fn check_groups(&self) -> Result<()> {
        let mut good = BTreeSet::new();
        for start in self.rows.keys() {
            let mut path = BTreeSet::new();
            let mut next = Some(*start);
            while let Some(id) = next {
                if good.contains(&id) {
                    break;
                }
                if !path.insert(id) {
                    return Err(Error::Unusable);
                }
                next = match self.row(id).and_then(Row::value) {
                    Some(Value::Group(group)) => group.parent.map(|parent| parent.0),
                    _ => None,
                };
            }
            good.extend(path);
        }
        Ok(())
    }

    /// The snapshot for action 5. Turning secrets off removes them from every row.
    pub fn with_secrets(&self, secrets: bool) -> Result<Self> {
        if secrets == self.secrets {
            return Err(Error::Forbidden);
        }
        let mut next = self.clone();
        next.secrets = secrets;
        if !secrets {
            for (id, row) in &mut next.rows {
                let Some(mut value) = row.value.clone() else {
                    continue;
                };
                if value.hide() {
                    if row.revision == MAX_COUNTER {
                        return Err(Error::Framing);
                    }
                    *row = Arc::new(Row::new(*id, row.kind, row.revision + 1, Some(value))?);
                }
            }
        }
        next.checked()
    }

    /// Whether `next` can come from this state through edits that are not known here.
    /// `None` when no device that follows the rules can have made it from the same records.
    pub fn follows(&self, next: &Self) -> Option<bool> {
        let mut follows = true;
        for (id, old) in &self.rows {
            let Some(new) = next.rows.get(id) else {
                follows = false;
                continue;
            };
            if new.kind != old.kind {
                return None;
            }
            follows &= new == old || (new.revision > old.revision && old.value.is_some());
        }
        Some(follows)
    }

    /// Whether `next` is what this action may make of this state, when it is fully known.
    /// A difference is not always an attack: see "Sync loop and compaction".
    pub fn becomes(&self, next: &Self, action: Action) -> bool {
        match action {
            // The first snapshot is empty and has no state before it.
            Action::Create => false,
            Action::ChangePreference => self.with_secrets(next.secrets).is_ok_and(|expected| {
                // Only a row that lost a secret was written again, maybe with other spacing.
                let same = |((id, a), b): ((&Id, &Arc<Row>), &Arc<Row>)| {
                    a.bytes == b.bytes
                        || (self.rows.get(id).is_some_and(|old| old != a)
                            && a.kind == b.kind
                            && a.revision == b.revision
                            && a.value == b.value)
                };
                expected.rows.keys().eq(next.rows.keys())
                    && expected.rows.iter().zip(next.rows.values()).all(same)
            }),
            // An empty recovery asks for the secrets choice again.
            Action::Recover if self.rows.is_empty() => next.rows.is_empty(),
            _ => self == next,
        }
    }
}
