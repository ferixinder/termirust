//! What this device remembers about its account, inside the encrypted vault.
use serde::{Deserialize, Serialize};
use termirust_sync_protocol::records::{Row, State, Value};
use termirust_sync_protocol::{
    Bundle, Chain, Context, Decoder, Encoder, Endpoint, EpochKey, Hash, Id, Keys, MAX_SNAPSHOT,
    Pin, Roster, Secret, hash,
};
use termirust_vault::Writer;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::merge::outer;
use crate::remote::short_id;
use crate::{Links, Result};

const LIMIT: usize = 64 * 1024 * 1024;

/// One of the computers that sync this vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: Id,
    /// What it calls itself, or a part of its id until that is known.
    pub name: String,
    pub fingerprint: String,
    pub is_this: bool,
}

impl Device {
    pub(crate) fn new(bundle: &Bundle, this: Id, state: &State) -> Option<Self> {
        let id = bundle.id()?;
        let print = crate::remote::hex(&hash(&bundle.encode())[..16]);
        let groups = print.as_bytes().chunks(4).map(String::from_utf8_lossy);
        Some(Self {
            id,
            name: name(state, id),
            fingerprint: groups.collect::<Vec<_>>().join(" "),
            is_this: id == this,
        })
    }
}

/// Letters in the name of a device.
pub(crate) const MAX_NAME: usize = 64;

pub(crate) fn name(state: &State, id: Id) -> String {
    match state.row(id).and_then(Row::value) {
        // Any device can send any name.
        Some(Value::Device(device)) => {
            let letters = device.name.chars().filter(|c| !c.is_control());
            letters.take(MAX_NAME).collect()
        }
        _ => short_id(id),
    }
}

/// Something about the devices that the user has not seen yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum News<T = String> {
    Added(T),
    Removed(T),
}

pub(crate) struct Account {
    pub endpoint: Endpoint,
    pub genesis: Hash,
    pub device: Id,
    pub signing: Secret,
    pub wrapping: Secret,
    /// Verified and applied up to here.
    pub chain: Chain,
    pub key: EpochKey,
    pub state: State,
    /// Bytes of batches since the last snapshot.
    pub journal: u64,
    /// Seen and verified, but maybe not usable. The server must never show less.
    pub newest: Pin,
    /// A snapshot that the user takes although it is not what was expected.
    pub accepts: Hash,
    /// The setup token until the server has the account.
    pub token: Option<Secret>,
}

/// Bytes instead of a list of numbers, wiped after use.
#[derive(Serialize, Deserialize)]
struct Bytes(#[serde(with = "serde_bytes")] Vec<u8>);

impl Drop for Bytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Bytes {
    fn put(writer: &Writer<'_>, name: &str, bytes: &mut Vec<u8>) -> Result<()> {
        Ok(writer.put_sync_part(name, &Self(std::mem::take(bytes)))?)
    }
}

fn damaged() -> crate::Error {
    termirust_vault::Error::Damaged.into()
}

impl Account {
    pub fn keys(&self) -> Result<Keys> {
        Ok(Keys::device(self.device, &self.signing, &self.wrapping)?)
    }

    pub fn context(&self) -> Context {
        self.chain.context()
    }

    pub fn devices(&self) -> Vec<Device> {
        let devices = self.chain.roster().map_or(&[][..], |r| &r.devices);
        let devices = devices.iter();
        devices
            .filter_map(|bundle| Device::new(bundle, self.device, &self.state))
            .collect()
    }

    pub fn load(writer: &Writer<'_>) -> Result<Option<Self>> {
        let Some(account) = writer.sync_part::<Bytes>("account")? else {
            return Ok(None);
        };
        let state = writer.sync_part::<Bytes>("state")?.ok_or_else(damaged)?;
        let mut input = Decoder::new(&account.0, LIMIT)?;
        let context = Context::read(&mut input)?;
        let endpoint = Endpoint::decode(input.bytes(336)?)?;
        let genesis = input.array()?;
        let device = Id::new(input.array()?)?;
        let signing = Secret::decode(input.take(32)?)?;
        let wrapping = Secret::decode(input.take(32)?)?;
        let pin = Pin::decode(input.take(80)?)?;
        let recovery = Bundle::decode(input.take(80)?)?;
        let mut roster = Roster {
            recovery,
            devices: Vec::new(),
            retired_ids: Default::default(),
            retired_keys: Default::default(),
        };
        for _ in 0..input.count(16)? {
            roster.devices.push(Bundle::decode(input.take(80)?)?);
        }
        for _ in 0..input.count(LIMIT)? {
            roster.retired_ids.insert(Id::new(input.array()?)?);
        }
        for _ in 0..input.count(LIMIT)? {
            roster.retired_keys.insert(input.array()?);
        }
        let key = EpochKey::from_bytes(input.take(64)?)?;
        let journal = input.counter()?;
        let newest = Pin::decode(input.take(80)?)?;
        let accepts = input.array()?;
        let token = match input.bytes(32)? {
            [] => None,
            token => Some(Secret::decode(token)?),
        };
        input.finish()?;
        Ok(Some(Self {
            endpoint,
            genesis,
            device,
            signing,
            wrapping,
            chain: Chain::resume(context, pin, roster)?,
            key,
            state: State::decode(&state.0)?,
            journal,
            newest,
            accepts,
            token,
        }))
    }

    pub fn save(&self, writer: &Writer<'_>) -> Result<()> {
        let roster = self.chain.roster().ok_or_else(damaged)?;
        let size = 2048
            + 80 * roster.devices.len()
            + 16 * roster.retired_ids.len()
            + 32 * roster.retired_keys.len();
        let mut out = Encoder::with_capacity(LIMIT, size);
        out.put(&self.context().encode())?;
        out.bytes(&self.endpoint.encode()?)?;
        out.put(&self.genesis)?;
        out.put(&self.device.bytes())?;
        out.put(self.signing.0.as_ref())?;
        out.put(self.wrapping.0.as_ref())?;
        out.put(&self.chain.pin().encode()?)?;
        out.put(&roster.recovery.encode())?;
        out.count(roster.devices.len(), 16)?;
        for device in &roster.devices {
            out.put(&device.encode())?;
        }
        out.count(roster.retired_ids.len(), LIMIT)?;
        for id in &roster.retired_ids {
            out.put(&id.bytes())?;
        }
        out.count(roster.retired_keys.len(), LIMIT)?;
        for key in &roster.retired_keys {
            out.put(key)?;
        }
        out.put(self.key.to_bytes().as_ref())?;
        out.counter(self.journal)?;
        out.put(&self.newest.encode()?)?;
        out.put(&self.accepts)?;
        out.bytes(self.token.as_ref().map_or(&[], |token| token.0.as_ref()))?;
        Bytes::put(writer, "account", &mut out.finish())?;
        let mut state = self.state.encode()?;
        Bytes::put(writer, "state", &mut state)
    }
}

/// A signed request, kept until its fate is known. The same bytes can always be sent again.
pub(crate) struct Outbox {
    pub is_epoch: bool,
    pub header: Vec<u8>,
    pub blob: Vec<u8>,
    /// The changes of a batch or the whole new state.
    pub content: Zeroizing<Vec<u8>>,
}

impl Outbox {
    pub fn load(writer: &Writer<'_>) -> Result<Option<Self>> {
        let Some(bytes) = writer.sync_part::<Bytes>("outbox")? else {
            return Ok(None);
        };
        if bytes.0.is_empty() {
            return Ok(None);
        }
        let mut input = Decoder::new(&bytes.0, LIMIT)?;
        let outbox = Self {
            is_epoch: input.array()? == [1],
            header: input.bytes(LIMIT)?.to_vec(),
            blob: input.bytes(LIMIT)?.to_vec(),
            content: Zeroizing::new(input.bytes(MAX_SNAPSHOT)?.to_vec()),
        };
        input.finish()?;
        Ok(Some(outbox))
    }

    pub fn save(&self, writer: &Writer<'_>) -> Result<()> {
        let size = 16 + self.header.len() + self.blob.len() + self.content.len();
        let mut out = Encoder::with_capacity(LIMIT, size);
        out.put(&[u8::from(self.is_epoch)])?;
        out.bytes(&self.header)?;
        out.bytes(&self.blob)?;
        out.bytes(&self.content)?;
        Bytes::put(writer, "outbox", &mut out.finish())
    }

    pub fn clear(writer: &Writer<'_>) -> Result<()> {
        Bytes::put(writer, "outbox", &mut Vec::new())
    }
}

pub(crate) fn load_links(writer: &Writer<'_>) -> Result<Links> {
    Ok(writer.sync_part("links")?.unwrap_or_default())
}

pub(crate) fn save_links(writer: &Writer<'_>, links: &Links) -> Result<()> {
    Ok(writer.put_sync_part("links", links)?)
}

pub(crate) fn news(writer: &Writer<'_>) -> Result<Vec<News<Uuid>>> {
    Ok(writer.sync_part("news")?.unwrap_or_default())
}

pub(crate) fn save_news(writer: &Writer<'_>, news: &Vec<News<Uuid>>) -> Result<()> {
    Ok(writer.put_sync_part("news", news)?)
}

/// Remembers which devices came and went, also those that did both while this one was away.
pub(crate) fn note_devices(
    writer: &Writer<'_>,
    old: Option<&Roster>,
    new: Option<&Roster>,
) -> Result<()> {
    let (Some(old), Some(new)) = (old, new) else {
        return Ok(());
    };
    if old == new {
        return Ok(());
    }
    let mut news = news(writer)?;
    let ids = |roster: &Roster| -> Vec<Id> {
        let current = roster.devices.iter().filter_map(Bundle::id);
        current.chain(roster.retired_ids.iter().copied()).collect()
    };
    let known = ids(old);
    let added = ids(new).into_iter().filter(|id| !known.contains(id));
    news.extend(added.map(|id| News::Added(outer(id))));
    let removed = new.retired_ids.difference(&old.retired_ids);
    news.extend(removed.map(|id| News::Removed(outer(*id))));
    save_news(writer, &news)
}
