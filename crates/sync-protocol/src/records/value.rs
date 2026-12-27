//! The records as they travel. They follow the vault's model but are separate from it, so
//! that a change there cannot silently change the wire format.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{MAX_VALUE, content, json};
use crate::{Decoder, Error, Hash, Id, Result, hash, wire::valid_origin};

/// Written like in the vault: lowercase with hyphens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reference(pub Id);

impl Serialize for Reference {
    fn serialize<S: Serializer>(&self, out: S) -> std::result::Result<S::Ok, S::Error> {
        out.collect_str(&Uuid::from_bytes(self.0.bytes()).hyphenated())
    }
}

impl<'de> Deserialize<'de> for Reference {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(input)?;
        Uuid::parse_str(&text)
            .ok()
            .filter(|id| id.hyphenated().to_string() == text)
            .and_then(|id| Id::new(id.into_bytes()).ok())
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("not an id"))
    }
}

/// Serde takes a missing `Option` for `None`. Here every field must be present.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> std::result::Result<T, D::Error> {
    T::deserialize(input)
}

pub type Hidden = Option<Zeroizing<String>>;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(deserialize_with = "present")]
    pub port: Option<u16>,
    #[serde(deserialize_with = "present")]
    pub identity: Option<Reference>,
    #[serde(deserialize_with = "present")]
    pub proxy: Option<Reference>,
    #[serde(deserialize_with = "present")]
    pub jump_hosts: Option<Vec<Reference>>,
    #[serde(deserialize_with = "present")]
    pub agent_forwarding: Option<bool>,
    #[serde(deserialize_with = "present")]
    pub legacy_algorithms: Option<bool>,
    #[serde(deserialize_with = "present")]
    pub keepalive_seconds: Option<u32>,
    #[serde(deserialize_with = "present")]
    pub startup_snippet: Option<Reference>,
    /// Always empty on the wire: each device decides what it records.
    #[serde(deserialize_with = "present")]
    pub log_sessions: Option<bool>,
    pub environment: Vec<(String, String)>,
}

/// Serial lines belong to one computer and are not synced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Ssh,
    Telnet,
    Mosh,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub id: Reference,
    pub label: String,
    pub address: String,
    pub protocol: Protocol,
    #[serde(deserialize_with = "present")]
    pub group: Option<Reference>,
    pub tags: Vec<String>,
    pub notes: String,
    pub settings: Settings,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: Reference,
    pub label: String,
    #[serde(deserialize_with = "present")]
    pub parent: Option<Reference>,
    pub settings: Settings,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub id: Reference,
    pub label: String,
    pub username: String,
    #[serde(deserialize_with = "present")]
    pub password: Hidden,
    #[serde(deserialize_with = "present")]
    pub key: Option<Reference>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshKey {
    pub id: Reference,
    pub label: String,
    #[serde(deserialize_with = "present")]
    pub private: Hidden,
    #[serde(deserialize_with = "present")]
    pub passphrase: Hidden,
    pub public: String,
    #[serde(deserialize_with = "present")]
    pub certificate: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownHost {
    pub id: Reference,
    pub address: String,
    pub port: u16,
    pub key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    Socks5,
    Http,
    Command,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    pub id: Reference,
    pub label: String,
    pub kind: ProxyKind,
    pub address: String,
    pub port: u16,
    pub command: String,
    pub username: String,
    #[serde(deserialize_with = "present")]
    pub password: Hidden,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub id: Reference,
    pub label: String,
    pub host: Reference,
    pub kind: ForwardKind,
    pub bind_address: String,
    pub bind_port: u16,
    pub target_address: String,
    pub target_port: u16,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snippet {
    pub id: Reference,
    pub label: String,
    pub package: String,
    pub script: String,
}

/// What a device calls itself. Its id is that of the device.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub id: Reference,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Host = 1,
    Group = 2,
    Identity = 3,
    SshKey = 4,
    KnownHost = 5,
    Proxy = 6,
    Forward = 7,
    Snippet = 8,
    Device = 9,
}

/// No `Debug`: most fields can hold passwords or tokens.
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    Host(Host),
    Group(Group),
    Identity(Identity),
    SshKey(SshKey),
    KnownHost(KnownHost),
    Proxy(Proxy),
    Forward(Forward),
    Snippet(Snippet),
    Device(Device),
}

/// Applies the same expression to whatever record a value holds.
macro_rules! each {
    ($value:expr, $record:ident => $body:expr) => {
        match $value {
            Value::Host($record) => $body,
            Value::Group($record) => $body,
            Value::Identity($record) => $body,
            Value::SshKey($record) => $body,
            Value::KnownHost($record) => $body,
            Value::Proxy($record) => $body,
            Value::Forward($record) => $body,
            Value::Snippet($record) => $body,
            Value::Device($record) => $body,
        }
    };
}

/// Only counts, up to the limit of a value.
struct Size {
    now: usize,
    most: usize,
}

impl std::io::Write for Size {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.now += bytes.len();
        if self.now > self.most {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Growing would leave copies of secrets behind, so the size is taken first.
fn write(record: &impl Serialize, most: usize) -> serde_json::Result<Zeroizing<Vec<u8>>> {
    let mut size = Size { now: 0, most };
    serde_json::to_writer(&mut size, record)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(size.now));
    serde_json::to_writer(&mut *bytes, record)?;
    Ok(bytes)
}

impl Kind {
    pub(super) fn from_byte(byte: u8) -> Result<Self> {
        Ok(match byte {
            1 => Self::Host,
            2 => Self::Group,
            3 => Self::Identity,
            4 => Self::SshKey,
            5 => Self::KnownHost,
            6 => Self::Proxy,
            7 => Self::Forward,
            8 => Self::Snippet,
            9 => Self::Device,
            _ => return Err(Error::Newer),
        })
    }
}

impl Value {
    pub fn kind(&self) -> Kind {
        match self {
            Self::Host(_) => Kind::Host,
            Self::Group(_) => Kind::Group,
            Self::Identity(_) => Kind::Identity,
            Self::SshKey(_) => Kind::SshKey,
            Self::KnownHost(_) => Kind::KnownHost,
            Self::Proxy(_) => Kind::Proxy,
            Self::Forward(_) => Kind::Forward,
            Self::Snippet(_) => Kind::Snippet,
            Self::Device(_) => Kind::Device,
        }
    }

    pub fn id(&self) -> Id {
        each!(self, record => record.id.0)
    }

    /// Equal for equal values, however they were written.
    pub fn fingerprint(&self) -> Result<Hash> {
        Ok(hash(&self.encode()?))
    }

    /// Like [`Self::fingerprint`], but also for values that are too large to be synced. Only
    /// to compare values on this device.
    pub fn print(&self) -> Hash {
        let bytes = each!(self, record => write(record, usize::MAX));
        // Without a limit there is nothing that can fail.
        bytes.map_or_else(|_| Hash::default(), |bytes| hash(&bytes))
    }

    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = each!(self, record => write(record, MAX_VALUE)).map_err(|_| Error::Framing)?;
        // Lists can have more parts than others would read.
        json::parse(&bytes).map_err(|_| Error::Framing)?;
        Ok(bytes)
    }

    pub(super) fn decode(kind: Kind, bytes: &[u8]) -> Result<Self> {
        let json = &json::parse(bytes)?;
        Ok(match kind {
            Kind::Host => Self::Host(json::read(json)?),
            Kind::Group => Self::Group(json::read(json)?),
            Kind::Identity => Self::Identity(json::read(json)?),
            Kind::SshKey => Self::SshKey(json::read(json)?),
            Kind::KnownHost => Self::KnownHost(json::read(json)?),
            Kind::Proxy => Self::Proxy(json::read(json)?),
            Kind::Forward => Self::Forward(json::read(json)?),
            Kind::Snippet => Self::Snippet(json::read(json)?),
            Kind::Device => Self::Device(json::read(json)?),
        })
    }

    /// Rules for a single record, whatever else the vault holds.
    pub(super) fn check(&self, secrets: bool) -> Result<()> {
        let settings = match self {
            Self::Host(host) => Some(&host.settings),
            Self::Group(group) => Some(&group.settings),
            _ => None,
        };
        // An empty secret would mean the same as none, but take up other space.
        let is_empty = |field: &&Hidden| field.as_ref().is_some_and(|text| text.is_empty());
        if settings.is_some_and(|settings| settings.log_sessions.is_some())
            || self.hidden().iter().any(is_empty)
            || (!secrets && self.hidden().iter().any(|field| field.is_some()))
        {
            return Err(Error::Unusable);
        }
        match self {
            Self::KnownHost(known) => known.check(),
            _ => Ok(()),
        }
    }

    fn hidden(&self) -> Vec<&Hidden> {
        match self {
            Self::Identity(identity) => vec![&identity.password],
            Self::Proxy(proxy) => vec![&proxy.password],
            Self::SshKey(key) => vec![&key.private, &key.passphrase],
            _ => Vec::new(),
        }
    }

    /// Clears passwords, private keys and passphrases. Returns whether there were any.
    pub fn hide(&mut self) -> bool {
        let fields = match self {
            Self::Identity(identity) => vec![&mut identity.password],
            Self::Proxy(proxy) => vec![&mut proxy.password],
            Self::SshKey(key) => vec![&mut key.private, &mut key.passphrase],
            _ => Vec::new(),
        };
        let mut found = false;
        for field in fields {
            found |= field.take().is_some();
        }
        found
    }

    /// The records this one needs, with the kind each must have.
    pub fn references(&self) -> Vec<(Kind, Id)> {
        let mut found = Vec::new();
        let mut add = |kind, id: Option<Reference>| found.extend(id.map(|id| (kind, id.0)));
        let settings = |settings: &Settings, add: &mut dyn FnMut(Kind, Option<Reference>)| {
            add(Kind::Identity, settings.identity);
            add(Kind::Proxy, settings.proxy);
            add(Kind::Snippet, settings.startup_snippet);
            for host in settings.jump_hosts.iter().flatten() {
                add(Kind::Host, Some(*host));
            }
        };
        match self {
            Self::Host(host) => {
                add(Kind::Group, host.group);
                settings(&host.settings, &mut add);
            }
            Self::Group(group) => {
                add(Kind::Group, group.parent);
                settings(&group.settings, &mut add);
            }
            Self::Identity(identity) => add(Kind::SshKey, identity.key),
            Self::Forward(forward) => add(Kind::Host, Some(forward.host)),
            Self::SshKey(_)
            | Self::KnownHost(_)
            | Self::Proxy(_)
            | Self::Snippet(_)
            | Self::Device(_) => (),
        }
        found
    }
}

impl KnownHost {
    /// One exact address and key, so that equal claims are equal text.
    pub fn check(&self) -> Result<()> {
        let host = if self.address.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("https://[{}]", self.address)
        } else if self.address.contains([':', '[']) {
            return Err(Error::Unusable);
        } else {
            format!("https://{}", self.address)
        };
        if self.port == 0 || !valid_origin(&host) {
            return Err(Error::Unusable);
        }
        content(|| check_key(&self.key))
    }
}

/// Exactly one complete public key. A newer version may know more algorithms.
fn check_key(text: &str) -> Result<()> {
    let (algorithm, encoded) = text.split_once(' ').ok_or(Error::Unusable)?;
    let key = STANDARD.decode(encoded).map_err(|_| Error::Unusable)?;
    let mut key = Decoder::new(&key, MAX_VALUE)?;
    let known = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-.@".contains(&c);
    let name = key.bytes(64)?;
    if name != algorithm.as_bytes() || name.is_empty() || !name.iter().all(|c| known(*c)) {
        return Err(Error::Unusable);
    }
    let mut part = || key.bytes(MAX_VALUE);
    let valid = match algorithm {
        "ssh-ed25519" => part()?.len() == 32,
        "ssh-rsa" => is_positive(part()?) && is_positive(part()?),
        "ecdsa-sha2-nistp256" => part()? == b"nistp256" && is_point(part()?, 32),
        "ecdsa-sha2-nistp384" => part()? == b"nistp384" && is_point(part()?, 48),
        "ecdsa-sha2-nistp521" => part()? == b"nistp521" && is_point(part()?, 66),
        _ => return Err(Error::Newer),
    };
    if !valid {
        return Err(Error::Unusable);
    }
    key.finish()
}

/// Large numbers are signed and have no needless zero in front.
fn is_positive(number: &[u8]) -> bool {
    match number {
        [0, second, ..] => *second >= 0x80,
        [first, ..] => *first != 0 && *first < 0x80,
        [] => false,
    }
}

/// Both coordinates in full.
fn is_point(point: &[u8], size: usize) -> bool {
    point.len() == 1 + 2 * size && point[0] == 4
}
