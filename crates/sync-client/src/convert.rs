//! Between the records of the vault and those on the wire.
use std::collections::BTreeMap;

use termirust_sync_protocol::records::{self as wire, Hidden, Kind, Reference, Value};
use termirust_sync_protocol::{Hash, Id, hash};
use termirust_vault as vault;
use termirust_vault::{Record as _, Secret, Writer};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::Result;

/// A record of the vault that can be synced.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Local {
    Host(vault::Host),
    Group(vault::Group),
    Identity(vault::Identity),
    SshKey(vault::SshKey),
    KnownHost(vault::KnownHost),
    Proxy(vault::Proxy),
    Forward(vault::Forward),
    Snippet(vault::Snippet),
}

macro_rules! each {
    ($local:expr, $record:ident => $body:expr) => {
        match $local {
            Local::Host($record) => $body,
            Local::Group($record) => $body,
            Local::Identity($record) => $body,
            Local::SshKey($record) => $body,
            Local::KnownHost($record) => $body,
            Local::Proxy($record) => $body,
            Local::Forward($record) => $body,
            Local::Snippet($record) => $body,
        }
    };
}

pub(crate) type Locals = BTreeMap<Uuid, Local>;

pub(crate) fn read_all(writer: &Writer<'_>) -> Result<Locals> {
    let mut all = Locals::new();
    macro_rules! read {
        ($($record:ident)*) => {$(
            let records = writer.list::<vault::$record>()?.into_iter();
            all.extend(records.map(|record| (record.uuid(), Local::$record(record))));
        )*};
    }
    read!(Host Group Identity SshKey KnownHost Proxy Forward Snippet);
    Ok(all)
}

pub(crate) fn delete(writer: &Writer<'_>, kind: Kind, id: Uuid) -> Result<()> {
    Ok(match kind {
        Kind::Host => writer.delete::<vault::Host>(id),
        Kind::Group => writer.delete::<vault::Group>(id),
        Kind::Identity => writer.delete::<vault::Identity>(id),
        Kind::SshKey => writer.delete::<vault::SshKey>(id),
        Kind::KnownHost => writer.delete::<vault::KnownHost>(id),
        Kind::Proxy => writer.delete::<vault::Proxy>(id),
        Kind::Forward => writer.delete::<vault::Forward>(id),
        Kind::Snippet => writer.delete::<vault::Snippet>(id),
        // Not a part of the vault.
        Kind::Device => return Ok(()),
    }?)
}

fn show(secret: &Secret) -> Hidden {
    (!secret.is_empty()).then(|| Zeroizing::new(secret.expose().to_owned()))
}

fn hide(secret: Hidden) -> Option<Secret> {
    secret.map(|text| Secret::new(text.as_str()))
}

/// Finds the other name of a record, if it has one.
type Find<'a, From, To> = &'a dyn Fn(From) -> Option<To>;

fn settings_to_wire(from: &vault::Settings, find: Find<'_, Uuid, Reference>) -> wire::Settings {
    wire::Settings {
        port: from.port,
        identity: from.identity.and_then(|id| find(id.uuid())),
        proxy: from.proxy.and_then(|id| find(id.uuid())),
        jump_hosts: from
            .jump_hosts
            .as_ref()
            .map(|hosts| hosts.iter().filter_map(|id| find(id.uuid())).collect()),
        agent_forwarding: from.agent_forwarding,
        legacy_algorithms: from.legacy_algorithms,
        keepalive_seconds: from.keepalive_seconds,
        startup_snippet: from.startup_snippet.and_then(|id| find(id.uuid())),
        log_sessions: None,
        environment: from.environment.clone(),
    }
}

fn settings_from_wire(
    from: wire::Settings,
    old: Option<&vault::Settings>,
    find: Find<'_, Reference, Uuid>,
) -> vault::Settings {
    vault::Settings {
        port: from.port,
        identity: from
            .identity
            .and_then(find)
            .map(vault::IdentityId::from_uuid),
        proxy: from.proxy.and_then(find).map(vault::ProxyId::from_uuid),
        jump_hosts: from.jump_hosts.map(|hosts| {
            let hosts = hosts.into_iter().filter_map(find);
            hosts.map(vault::HostId::from_uuid).collect()
        }),
        agent_forwarding: from.agent_forwarding,
        legacy_algorithms: from.legacy_algorithms,
        keepalive_seconds: from.keepalive_seconds,
        startup_snippet: from
            .startup_snippet
            .and_then(find)
            .map(vault::SnippetId::from_uuid),
        // Each device decides this for itself.
        log_sessions: old.and_then(|old| old.log_sessions),
        environment: from.environment,
    }
}

impl Local {
    pub(crate) fn kind(&self) -> Kind {
        match self {
            Self::Host(_) => Kind::Host,
            Self::Group(_) => Kind::Group,
            Self::Identity(_) => Kind::Identity,
            Self::SshKey(_) => Kind::SshKey,
            Self::KnownHost(_) => Kind::KnownHost,
            Self::Proxy(_) => Kind::Proxy,
            Self::Forward(_) => Kind::Forward,
            Self::Snippet(_) => Kind::Snippet,
        }
    }

    pub(crate) fn id(&self) -> Uuid {
        each!(self, record => record.uuid())
    }

    pub(crate) fn put(&self, writer: &Writer<'_>) -> Result<()> {
        Ok(each!(self, record => writer.put(record))?)
    }

    /// Whether this kind of record leaves the computer at all.
    pub(crate) fn is_synced(&self) -> bool {
        match self {
            Self::Host(host) => !matches!(host.protocol, vault::Protocol::Serial(_)),
            Self::KnownHost(known) => claim(known, Reference(Id::MAX)).check().is_ok(),
            _ => true,
        }
    }

    /// Identifies the secrets of this record. `None` when it has none.
    pub(crate) fn secrets(&self) -> Option<Hash> {
        let parts = match self {
            Self::Identity(identity) => [identity.password.as_ref(), None],
            Self::Proxy(proxy) => [proxy.password.as_ref(), None],
            Self::SshKey(key) => [Some(&key.private), key.passphrase.as_ref()],
            _ => [None, None],
        };
        let parts = parts.map(|part| part.map_or("", Secret::expose));
        if parts == ["", ""] {
            return None;
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(8 + parts[0].len() + parts[1].len()));
        bytes.extend_from_slice(&(parts[0].len() as u64).to_be_bytes());
        bytes.extend_from_slice(parts[0].as_bytes());
        bytes.extend_from_slice(parts[1].as_bytes());
        Some(hash(&bytes))
    }

    /// `None` when others could not use it. References that `find` does not know are left
    /// out, as if nothing had been chosen.
    pub(crate) fn to_wire(
        &self,
        id: Id,
        find: Find<'_, Uuid, Reference>,
        secrets: bool,
    ) -> Option<Value> {
        if !self.is_synced() {
            return None;
        }
        let id = Reference(id);
        let show = |secret: Option<&Secret>| secret.filter(|_| secrets).and_then(show);
        Some(match self {
            Self::Host(host) => Value::Host(wire::Host {
                id,
                label: host.label.clone(),
                address: host.address.clone(),
                protocol: match host.protocol {
                    vault::Protocol::Ssh => wire::Protocol::Ssh,
                    vault::Protocol::Telnet => wire::Protocol::Telnet,
                    vault::Protocol::Mosh => wire::Protocol::Mosh,
                    vault::Protocol::Serial(_) => return None,
                },
                group: host.group.and_then(|id| find(id.uuid())),
                tags: host.tags.clone(),
                notes: host.notes.clone(),
                settings: settings_to_wire(&host.settings, find),
            }),
            Self::Group(group) => Value::Group(wire::Group {
                id,
                label: group.label.clone(),
                parent: group.parent.and_then(|id| find(id.uuid())),
                settings: settings_to_wire(&group.settings, find),
            }),
            Self::Identity(identity) => Value::Identity(wire::Identity {
                id,
                label: identity.label.clone(),
                username: identity.username.clone(),
                password: show(identity.password.as_ref()),
                key: identity.key.and_then(|id| find(id.uuid())),
            }),
            Self::SshKey(key) => Value::SshKey(wire::SshKey {
                id,
                label: key.label.clone(),
                private: show(Some(&key.private)),
                passphrase: show(key.passphrase.as_ref()),
                public: key.public.clone(),
                certificate: key.certificate.clone(),
            }),
            Self::KnownHost(known) => Value::KnownHost(claim(known, id)),
            Self::Proxy(proxy) => Value::Proxy(wire::Proxy {
                id,
                label: proxy.label.clone(),
                kind: match proxy.kind {
                    vault::ProxyKind::Socks5 => wire::ProxyKind::Socks5,
                    vault::ProxyKind::Http => wire::ProxyKind::Http,
                    vault::ProxyKind::Command => wire::ProxyKind::Command,
                },
                address: proxy.address.clone(),
                port: proxy.port,
                command: proxy.command.clone(),
                username: proxy.username.clone(),
                password: show(proxy.password.as_ref()),
            }),
            Self::Forward(forward) => Value::Forward(wire::Forward {
                id,
                label: forward.label.clone(),
                host: find(forward.host.uuid())?,
                kind: match forward.kind {
                    vault::ForwardKind::Local => wire::ForwardKind::Local,
                    vault::ForwardKind::Remote => wire::ForwardKind::Remote,
                    vault::ForwardKind::Dynamic => wire::ForwardKind::Dynamic,
                },
                bind_address: forward.bind_address.clone(),
                bind_port: forward.bind_port,
                target_address: forward.target_address.clone(),
                target_port: forward.target_port,
            }),
            Self::Snippet(snippet) => Value::Snippet(wire::Snippet {
                id,
                label: snippet.label.clone(),
                package: snippet.package.clone(),
                script: snippet.script.clone(),
            }),
        })
    }

    /// What `value` means here. With `keep`, missing secrets are taken from the record before
    /// as long as they still belong to the same thing.
    pub(crate) fn from_wire(
        value: Value,
        id: Uuid,
        old: Option<&Self>,
        find: Find<'_, Reference, Uuid>,
        keep: bool,
    ) -> Option<Self> {
        let old = old.filter(|old| old.kind() == value.kind());
        Some(match value {
            Value::Host(host) => Self::Host(vault::Host {
                id: vault::HostId::from_uuid(id),
                label: host.label,
                address: host.address,
                protocol: match host.protocol {
                    wire::Protocol::Ssh => vault::Protocol::Ssh,
                    wire::Protocol::Telnet => vault::Protocol::Telnet,
                    wire::Protocol::Mosh => vault::Protocol::Mosh,
                },
                group: host.group.and_then(find).map(vault::GroupId::from_uuid),
                tags: host.tags,
                notes: host.notes,
                settings: settings_from_wire(host.settings, old.and_then(Self::settings), find),
            }),
            Value::Group(group) => Self::Group(vault::Group {
                id: vault::GroupId::from_uuid(id),
                label: group.label,
                parent: group.parent.and_then(find).map(vault::GroupId::from_uuid),
                settings: settings_from_wire(group.settings, old.and_then(Self::settings), find),
            }),
            Value::Identity(identity) => {
                let kept = match old {
                    Some(Self::Identity(old)) if keep && old.username == identity.username => {
                        old.password.clone()
                    }
                    _ => None,
                };
                Self::Identity(vault::Identity {
                    id: vault::IdentityId::from_uuid(id),
                    label: identity.label,
                    username: identity.username,
                    password: hide(identity.password).or(kept),
                    key: identity.key.and_then(find).map(vault::KeyId::from_uuid),
                })
            }
            Value::SshKey(key) => {
                let (private, passphrase) = match old {
                    Some(Self::SshKey(old))
                        if keep
                            && key.private.is_none()
                            && is_same_key(&old.public, &key.public) =>
                    {
                        (old.private.clone(), old.passphrase.clone())
                    }
                    _ => (hide(key.private).unwrap_or_default(), hide(key.passphrase)),
                };
                Self::SshKey(vault::SshKey {
                    id: vault::KeyId::from_uuid(id),
                    label: key.label,
                    private,
                    passphrase,
                    public: key.public,
                    certificate: key.certificate,
                })
            }
            Value::Proxy(proxy) => {
                let kind = match proxy.kind {
                    wire::ProxyKind::Socks5 => vault::ProxyKind::Socks5,
                    wire::ProxyKind::Http => vault::ProxyKind::Http,
                    wire::ProxyKind::Command => vault::ProxyKind::Command,
                };
                let kept = match old {
                    Some(Self::Proxy(old))
                        if keep
                            && old.kind == kind
                            && old.address == proxy.address
                            && old.port == proxy.port
                            && old.command == proxy.command
                            && old.username == proxy.username =>
                    {
                        old.password.clone()
                    }
                    _ => None,
                };
                Self::Proxy(vault::Proxy {
                    id: vault::ProxyId::from_uuid(id),
                    label: proxy.label,
                    kind,
                    address: proxy.address,
                    port: proxy.port,
                    command: proxy.command,
                    username: proxy.username,
                    password: hide(proxy.password).or(kept),
                })
            }
            Value::Forward(forward) => Self::Forward(vault::Forward {
                id: vault::ForwardId::from_uuid(id),
                label: forward.label,
                host: vault::HostId::from_uuid(find(forward.host)?),
                kind: match forward.kind {
                    wire::ForwardKind::Local => vault::ForwardKind::Local,
                    wire::ForwardKind::Remote => vault::ForwardKind::Remote,
                    wire::ForwardKind::Dynamic => vault::ForwardKind::Dynamic,
                },
                bind_address: forward.bind_address,
                bind_port: forward.bind_port,
                target_address: forward.target_address,
                target_port: forward.target_port,
            }),
            Value::Snippet(snippet) => Self::Snippet(vault::Snippet {
                id: vault::SnippetId::from_uuid(id),
                label: snippet.label,
                package: snippet.package,
                script: snippet.script,
            }),
            Value::Device(_) => return None,
            // Trust is never taken over from another device.
            Value::KnownHost(_) => return None,
        })
    }

    /// The group that this is in.
    pub(crate) fn above(&self) -> Option<Uuid> {
        match self {
            Self::Host(host) => host.group.map(|id| id.uuid()),
            Self::Group(group) => group.parent.map(|id| id.uuid()),
            _ => None,
        }
    }

    pub(crate) fn jump_hosts(&self) -> Vec<Uuid> {
        let hosts = self
            .settings()
            .and_then(|settings| settings.jump_hosts.as_ref());
        hosts.into_iter().flatten().map(|id| id.uuid()).collect()
    }

    pub(crate) fn port(&self) -> Option<u16> {
        self.settings()?.port
    }

    /// What this cannot do without, except for the group and the host of a forward.
    pub(crate) fn uses(&self) -> Vec<Uuid> {
        let mut used = self.jump_hosts();
        if let Some(settings) = self.settings() {
            used.extend(settings.identity.map(|id| id.uuid()));
            used.extend(settings.proxy.map(|id| id.uuid()));
            used.extend(settings.startup_snippet.map(|id| id.uuid()));
        }
        if let Self::Identity(identity) = self {
            used.extend(identity.key.map(|id| id.uuid()));
        }
        used
    }

    fn settings(&self) -> Option<&vault::Settings> {
        match self {
            Self::Host(host) => Some(&host.settings),
            Self::Group(group) => Some(&group.settings),
            _ => None,
        }
    }

    /// Stops using a record that is gone, except for groups and forwards, which are cleaned
    /// up on their own. Returns whether anything changed.
    pub(crate) fn forget(&mut self, gone: Uuid) -> bool {
        let settings = match self {
            Self::Host(host) => &mut host.settings,
            Self::Group(group) => &mut group.settings,
            Self::Identity(identity) => {
                return identity.key.take_if(|id| id.uuid() == gone).is_some();
            }
            _ => return false,
        };
        let identity = &mut settings.identity;
        let mut found = identity.take_if(|id| id.uuid() == gone).is_some();
        found |= settings.proxy.take_if(|id| id.uuid() == gone).is_some();
        let snippet = &mut settings.startup_snippet;
        found |= snippet.take_if(|id| id.uuid() == gone).is_some();
        if let Some(hosts) = &mut settings.jump_hosts {
            let count = hosts.len();
            hosts.retain(|id| id.uuid() != gone);
            found |= hosts.len() != count;
        }
        found
    }

    /// The same content as a record of its own.
    pub(crate) fn copy(&self) -> Self {
        let mut copy = self.clone();
        match &mut copy {
            Self::Host(host) => host.id = vault::HostId::new(),
            Self::Group(group) => group.id = vault::GroupId::new(),
            Self::Identity(identity) => identity.id = vault::IdentityId::new(),
            Self::SshKey(key) => key.id = vault::KeyId::new(),
            Self::KnownHost(known) => known.id = vault::KnownHostId::new(),
            Self::Proxy(proxy) => proxy.id = vault::ProxyId::new(),
            Self::Forward(forward) => forward.id = vault::ForwardId::new(),
            Self::Snippet(snippet) => snippet.id = vault::SnippetId::new(),
        }
        copy
    }
}

/// The comment at the end does not matter.
fn is_same_key(a: &str, b: &str) -> bool {
    a.split_whitespace()
        .take(2)
        .eq(b.split_whitespace().take(2))
}

fn claim(known: &vault::KnownHost, id: Reference) -> wire::KnownHost {
    wire::KnownHost {
        id,
        address: known.address.to_ascii_lowercase(),
        port: known.port,
        key: known.key.clone(),
    }
}
