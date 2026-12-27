//! Turns Termius' tables into vault records.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use termirust_vault::{
    Forward, ForwardId, ForwardKind, Group, GroupId, Host, HostId, Identity, IdentityId, KeyId,
    KnownHost, KnownHostId, Protocol, Proxy, ProxyId, ProxyKind, Secret, Settings, Snippet,
    SnippetId, SshKey,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::Error;
use super::crypto::Cipher;
use super::indexeddb::{Row, Tables};
use super::v8::Value;
use crate::Import;
use crate::common::{self, known_addresses};

/// Never change this: it gives records the same id on every import.
const NAMESPACE: Uuid = Uuid::from_u128(0x6e0f_8a51_3c1d_4f0a_9a53_27b8_54c4_d1e6);

/// Rows are referenced by a server id, or by a local one before they were synced.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum RowId {
    Server(u64),
    Local(u64),
}

fn number(value: Option<&Value>) -> Option<u64> {
    match value {
        Some(Value::Number(n)) if n.fract() == 0. && *n > 0. => Some(*n as u64),
        _ => None,
    }
}

fn referenced(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Nothing | Value::Number(0.0)) => false,
        Some(Value::Text(text)) => !text.trim().is_empty(),
        Some(Value::Object(fields)) => ["id", "local_id"]
            .iter()
            .any(|key| referenced(fields.get(*key))),
        _ => true,
    }
}

/// One table without outdated copies.
struct Table<'a> {
    name: &'static str,
    rows: Vec<&'a Row>,
    index: HashMap<RowId, usize>,
}

impl<'a> Table<'a> {
    fn new(tables: &'a Tables, name: &'static str) -> Self {
        let mut table = Self {
            name,
            rows: Vec::new(),
            index: HashMap::new(),
        };
        let mut rows: Vec<_> = tables.rows.get(name).into_iter().flatten().collect();
        // Termius keeps older copies of rows. Newest first, so the first one wins.
        let updated = |row: &Row| match row.fields.get("updated_at") {
            Some(Value::Text(time)) => time.clone(),
            _ => String::new(),
        };
        rows.sort_by_cached_key(|row| std::cmp::Reverse(updated(row)));
        for row in rows {
            let ids = row_ids(row);
            // Two rows with different server ids are never copies of each other.
            let Some(id) = ids.iter().flatten().next() else {
                continue;
            };
            if table.index.contains_key(id) {
                continue;
            }
            for id in ids.into_iter().flatten() {
                table.index.entry(id).or_insert(table.rows.len());
            }
            table.rows.push(row);
        }
        table
    }

    /// Follows a reference such as `{id, local_id}`.
    fn find(&self, reference: Option<&Value>) -> Option<&'a Row> {
        let ids = match reference? {
            Value::Object(fields) => [
                number(fields.get("id")).map(RowId::Server),
                number(fields.get("local_id")).map(RowId::Local),
            ],
            value => [number(Some(value)).map(RowId::Server), None],
        };
        let index = ids.iter().flatten().find_map(|id| self.index.get(id))?;
        Some(self.rows[*index])
    }

    fn uuid(&self, row: &Row) -> Uuid {
        uuid(self.name, row)
    }
}

fn row_ids(row: &Row) -> [Option<RowId>; 2] {
    let local = number(row.fields.get("local_id"));
    let key = row.key.map(Value::Number);
    [
        number(row.fields.get("id")).map(RowId::Server),
        local.or_else(|| number(key.as_ref())).map(RowId::Local),
    ]
}

fn uuid(kind: &str, row: &Row) -> Uuid {
    let id = match row_ids(row).into_iter().flatten().next() {
        Some(RowId::Server(id)) => id.to_string(),
        Some(RowId::Local(id)) => format!("local {id}"),
        // `Table::new` drops rows without an id.
        None => String::new(),
    };
    Uuid::new_v5(&NAMESPACE, format!("termius {kind} {id}").as_bytes())
}

struct Source<'a> {
    cipher: &'a Cipher,
    configs: Table<'a>,
    identities: Table<'a>,
    keys: Table<'a>,
    groups: Table<'a>,
    proxies: Table<'a>,
    snippets: Table<'a>,
    /// The identity of a config, for configs that do not name it themselves.
    linked: HashMap<Uuid, &'a Row>,
}

/// A login with the fields that Termius inherits one by one.
#[derive(Default)]
struct Login {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    key: Option<KeyId>,
}

pub(super) fn convert(tables: &Tables, cipher: &Cipher) -> Result<Import, Error> {
    let table = |name| Table::new(tables, name);
    let mut source = Source {
        cipher,
        configs: table("ssh_configs"),
        identities: table("ssh_identities"),
        keys: table("keys"),
        groups: table("groups"),
        proxies: table("proxies"),
        snippets: table("snippets"),
        linked: HashMap::new(),
    };
    for link in table("ssh_config_identities").rows {
        if let Some(config) = source.configs.find(link.fields.get("ssh_config"))
            && let Some(identity) = source.identities.find(link.fields.get("identity"))
        {
            let config = source.configs.uuid(config);
            source.linked.insert(config, identity);
        }
    }

    let mut out = Import::default();
    out.skipped.unreadable = tables.unreadable;

    // Identities refer to keys, so find out first which keys are usable.
    source.keys.rows.iter().try_for_each(|row| {
        let id = KeyId::from_uuid(source.keys.uuid(row));
        keep(
            &mut out.keys,
            &mut out.skipped.unreadable,
            source.key(id, row),
        )
    })?;
    for row in &source.identities.rows {
        let id = IdentityId::from_uuid(source.identities.uuid(row));
        let identity = source.identity(id, row);
        keep(&mut out.identities, &mut out.skipped.unreadable, identity)?;
    }
    for row in &source.proxies.rows {
        let id = ProxyId::from_uuid(source.proxies.uuid(row));
        let proxy = source.proxy(id, row);
        keep(&mut out.proxies, &mut out.skipped.unreadable, proxy)?;
    }

    let packages = table("snippets_packages");
    for row in &source.snippets.rows {
        let snippet = (|| {
            let package = packages.find(row.fields.get("package"));
            Ok(Some(Snippet {
                id: SnippetId::from_uuid(source.snippets.uuid(row)),
                label: source.text(row, "label")?,
                package: match package {
                    Some(package) => source.text(package, "label")?,
                    None => String::new(),
                },
                script: source.text(row, "script")?,
            }))
        })();
        keep(&mut out.snippets, &mut out.skipped.unreadable, snippet)?;
    }

    let proxies: HashSet<_> = out.proxies.iter().map(|p| p.id).collect();
    // Never use an actual proxy id here, even one from an earlier import.
    let missing = ProxyId::from_uuid(Uuid::new_v5(&NAMESPACE, b"missing route"));
    let settings = |row: &Row, outer: &[&Row], login, extra: &mut Option<Identity>| {
        let config = source.configs.find(row.fields.get("ssh_config"));
        let mut settings = match source.settings(config, outer, login, extra) {
            Err(Error::Unreadable) => Settings {
                proxy: Some(missing),
                ..Settings::default()
            },
            result => result?,
        };
        let needs_proxy = config.is_some_and(|c| referenced(c.fields.get("proxycommand")));
        if (config.is_none() && referenced(row.fields.get("ssh_config")))
            || (needs_proxy && !settings.proxy.is_some_and(|id| proxies.contains(&id)))
        {
            settings.proxy = Some(missing);
        }
        Ok::<_, Error>(settings)
    };
    for row in &source.groups.rows {
        let chain = source.group_chain(Some(row));
        let mut extra = None;
        let group = (|| {
            let mut settings = settings(row, &chain[1..], uuid("group login", row), &mut extra)?;
            if chain.len() == 1 && referenced(row.fields.get("parent_group")) {
                settings.proxy = Some(missing);
            }
            Ok(Some(Group {
                id: GroupId::from_uuid(source.groups.uuid(row)),
                label: source.text(row, "label")?,
                parent: chain
                    .get(1)
                    .map(|parent| GroupId::from_uuid(source.groups.uuid(parent))),
                settings,
            }))
        })();
        keep(&mut out.groups, &mut out.skipped.unreadable, group)?;
        out.identities.extend(extra);
    }

    // A group may have failed conversion after its children were read.
    let parents: HashMap<_, _> = out
        .groups
        .iter()
        .filter(|g| g.settings.proxy != Some(missing))
        .map(|g| (g.id, g.parent))
        .collect();
    let broken = |mut next: Option<GroupId>| {
        let mut seen = HashSet::new();
        while let Some(id) = next {
            let Some(parent) = parents.get(&id) else {
                return true;
            };
            if !seen.insert(id) {
                return true;
            }
            next = *parent;
        }
        false
    };
    for group in &mut out.groups {
        if broken(Some(group.id)) {
            group.settings.proxy = Some(missing);
            out.skipped.unreadable += 1;
        }
    }

    let hosts = table("hosts");
    let telnet_configs = table("telnet_configs");
    let tags = table("tags");
    let mut tags_of: HashMap<Uuid, Vec<String>> = HashMap::new();
    for link in table("tag_hosts").rows {
        if let Some(host) = hosts.find(link.fields.get("host"))
            && let Some(tag) = tags.find(link.fields.get("tag"))
            && let Ok(label) = source.text(tag, "label")
        {
            tags_of.entry(hosts.uuid(host)).or_default().push(label);
        }
    }
    for row in &hosts.rows {
        let uses_telnet = !referenced(row.fields.get("ssh_config"))
            && referenced(row.fields.get("telnet_config"));
        let telnet = telnet_configs.find(row.fields.get("telnet_config"));
        // Without its settings the port would only be a guess.
        if uses_telnet && telnet.is_none() {
            out.skipped.unreadable += 1;
            continue;
        }
        let group = source.groups.find(row.fields.get("group"));
        let chain = source.group_chain(group);
        let mut extra = None;
        let host = (|| {
            let address = source.text(row, "address")?;
            if address.is_empty() {
                return Ok(None);
            }
            let mut tags = tags_of.remove(&hosts.uuid(row)).unwrap_or_default();
            tags.sort();
            tags.dedup();
            let mut settings = settings(row, &chain, uuid("host login", row), &mut extra)?;
            let group = group.map(|g| GroupId::from_uuid(source.groups.uuid(g)));
            if (group.is_none() && referenced(row.fields.get("group"))) || broken(group) {
                settings.proxy = Some(missing);
            }
            let protocol = if uses_telnet {
                settings.port = telnet.and_then(|config| port(config, "port"));
                Protocol::Telnet
            } else {
                Protocol::Ssh
            };
            Ok(Some(Host {
                id: HostId::from_uuid(hosts.uuid(row)),
                label: source.text(row, "label")?,
                address: expand_ipv4(address),
                protocol,
                group,
                tags,
                notes: String::new(),
                settings,
            }))
        })();
        if let Ok(Some(host)) = &host
            && host.settings.proxy == Some(missing)
        {
            out.skipped.unreadable += 1;
        }
        keep(&mut out.hosts, &mut out.skipped.unreadable, host)?;
        out.identities.extend(extra);
    }

    let rules = table("pf_rules");
    for row in &rules.rows {
        let forward = (|| {
            let Some(host) = hosts.find(row.fields.get("host")) else {
                return Ok(None);
            };
            let kind = source.text(row, "pf_type")?.to_lowercase();
            let bind_address = source.text(row, "bound_address")?;
            Ok(Some(Forward {
                id: ForwardId::from_uuid(rules.uuid(row)),
                label: source.text(row, "label")?,
                host: HostId::from_uuid(hosts.uuid(host)),
                // Such as "Local Rule".
                kind: match kind.split(' ').next() {
                    Some("remote") => ForwardKind::Remote,
                    Some("dynamic") => ForwardKind::Dynamic,
                    _ => ForwardKind::Local,
                },
                bind_address: if bind_address.is_empty() {
                    "127.0.0.1".into()
                } else {
                    bind_address
                },
                bind_port: port(row, "local_port").unwrap_or_default(),
                target_address: source.text(row, "hostname")?,
                target_port: port(row, "remote_port").unwrap_or_default(),
            }))
        })();
        keep(&mut out.forwards, &mut out.skipped.unreadable, forward)?;
    }

    let known = table("known_hosts");
    let mut revoked = HashSet::new();
    for row in &known.rows {
        let entry = (|| {
            Ok((
                source.text(row, "hostnames")?,
                source.text(row, "key")?,
                source.text(row, "marker")?,
            ))
        })();
        let (names, key, marker) = match entry {
            Err(Error::Unreadable) => {
                out.skipped.unreadable += 1;
                continue;
            }
            entry => entry?,
        };
        let Some(key) = public_key(&key) else {
            out.skipped.unreadable += 1;
            continue;
        };
        let marker = marker.trim_start_matches('\u{feff}').trim();
        if marker.to_ascii_lowercase().contains("revoked") {
            revoked.insert(key.clone());
        }
        if !marker.is_empty() {
            out.skipped.known_hosts += 1;
            continue;
        }
        let Ok(addresses) = known_addresses(&names, &mut out.skipped) else {
            out.skipped.unreadable += 1;
            continue;
        };
        for (address, port) in addresses {
            let name = match port {
                22 => address.to_owned(),
                port => format!("[{address}]:{port}"),
            };
            out.known_hosts.push(KnownHost {
                id: KnownHostId::from_uuid(Uuid::new_v5(&known.uuid(row), name.as_bytes())),
                address: address.into(),
                port,
                key: key.clone(),
            });
        }
    }

    out.known_hosts.retain(|known| {
        let keep = !revoked.contains(&known.key);
        out.skipped.known_hosts += usize::from(!keep);
        keep
    });

    // Logins that were typed into a host nobody has any more.
    let used: HashSet<_> = out
        .hosts
        .iter()
        .map(|h| h.settings.identity)
        .chain(out.groups.iter().map(|g| g.settings.identity))
        .flatten()
        .collect();
    out.identities
        .retain(|i| !i.label.is_empty() || used.contains(&i.id));
    Ok(out)
}

/// Adds a converted row. Only problems that concern a single row are tolerated.
fn keep<T>(
    records: &mut Vec<T>,
    unreadable: &mut usize,
    converted: Result<Option<T>, Error>,
) -> Result<(), Error> {
    match converted {
        Ok(Some(record)) => records.push(record),
        Ok(None) | Err(Error::Unreadable) => *unreadable += 1,
        Err(err) => return Err(err),
    }
    Ok(())
}

impl<'a> Source<'a> {
    fn text(&self, row: &Row, name: &str) -> Result<String, Error> {
        let text = self.cipher.text(row.fields.get(name))?;
        Ok(text.trim().to_owned())
    }

    fn secret(&self, row: &Row, name: &str) -> Result<Option<Secret>, Error> {
        let text = self.cipher.secret(row.fields.get(name))?;
        Ok((!text.is_empty()).then(|| Secret::new(text.as_str())))
    }

    fn key(&self, id: KeyId, row: &Row) -> Result<Option<SshKey>, Error> {
        let Some(private) = self.secret(row, "private_key")? else {
            return Ok(None);
        };
        Ok(Some(SshKey {
            id,
            label: self.text(row, "label")?,
            private,
            passphrase: self.secret(row, "passphrase")?,
            public: self.text(row, "public_key")?,
            certificate: None,
        }))
    }

    fn identity(&self, id: IdentityId, row: &Row) -> Result<Option<Identity>, Error> {
        let hidden = row.fields.get("is_visible") == Some(&Value::Bool(false));
        let login = self.login(row)?;
        Ok(Some(Identity {
            label: match self.text(row, "label")? {
                _ if hidden => String::new(),
                label if label.is_empty() => login.username.to_string(),
                label => label,
            },
            ..login.into_identity(id)
        }))
    }

    fn login(&self, row: &Row) -> Result<Login, Error> {
        let key = self.keys.find(row.fields.get("ssh_key"));
        let usable = key.filter(|key| {
            let private = self.cipher.secret(key.fields.get("private_key"));
            private.is_ok_and(|text| !text.is_empty())
        });
        Ok(Login {
            username: Zeroizing::new(self.text(row, "username")?),
            // Not trimmed: spaces can be part of a password.
            password: self.cipher.secret(row.fields.get("password"))?,
            key: usable.map(|key| KeyId::from_uuid(self.keys.uuid(key))),
        })
    }

    fn proxy(&self, id: ProxyId, row: &Row) -> Result<Option<Proxy>, Error> {
        let kind = self.text(row, "type")?.to_lowercase();
        let kind = match kind.as_str() {
            "socks" | "socks5" => ProxyKind::Socks5,
            "http" => ProxyKind::Http,
            _ => return Ok(None),
        };
        let address = self.text(row, "hostname")?;
        let Some(port) = port(row, "port").filter(|_| !address.is_empty()) else {
            return Ok(None);
        };
        let login = match self.identities.find(row.fields.get("identity")) {
            Some(identity) => self.login(identity)?,
            None => Login::default(),
        };
        Ok(Some(Proxy {
            id,
            label: String::new(),
            kind,
            address,
            port,
            command: String::new(),
            username: login.username.to_string(),
            password: login.password(),
        }))
    }

    /// A group followed by the groups around it.
    fn group_chain(&self, group: Option<&'a Row>) -> Vec<&'a Row> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut next = group;
        while let Some(group) = next
            && seen.insert(self.groups.uuid(group))
        {
            chain.push(group);
            next = self.groups.find(group.fields.get("parent_group"));
        }
        chain
    }

    fn identity_of(&self, config: Option<&Row>) -> Option<&'a Row> {
        let config = config?;
        let named = self.identities.find(config.fields.get("identity"));
        named.or_else(|| self.linked.get(&self.configs.uuid(config)).copied())
    }

    /// The settings of a host or group. `outer` are the groups around it, closest first.
    ///
    /// Termius inherits username, password and key one by one, the vault inherits logins
    /// as a whole. Where that makes a difference, `extra` receives a combined login.
    fn settings(
        &self,
        config: Option<&'a Row>,
        outer: &[&'a Row],
        extra_id: Uuid,
        extra: &mut Option<Identity>,
    ) -> Result<Settings, Error> {
        let Some(config) = config else {
            return Ok(Settings::default());
        };
        let mut identity = None;
        if let Some(own) = self.identity_of(Some(config)) {
            let mut login = self.login(own)?;
            if !login.is_empty() {
                identity = Some(IdentityId::from_uuid(self.identities.uuid(own)));
                let mut combined = false;
                for group in outer {
                    let config = self.configs.find(group.fields.get("ssh_config"));
                    if let Some(row) = self.identity_of(config) {
                        combined |= login.fill(self.login(row)?);
                    }
                }
                if combined {
                    let id = IdentityId::from_uuid(extra_id);
                    identity = Some(id);
                    *extra = Some(login.into_identity(id));
                }
            }
        }
        let proxy = self.proxies.find(config.fields.get("proxycommand"));
        let snippet = self.snippets.find(config.fields.get("startup_snippet"));
        let environment = self.text(config, "env_variables")?;
        Ok(Settings {
            port: port(config, "port"),
            identity,
            // Also when the proxy could not be converted: a missing proxy is an error when
            // connecting, but without any the host would be reached directly.
            proxy: proxy.map(|row| ProxyId::from_uuid(self.proxies.uuid(row))),
            // "false" is also the value of hosts where nobody ever touched the switch.
            agent_forwarding: (config.fields.get("agent_forwarding") == Some(&Value::Bool(true)))
                .then_some(true),
            startup_snippet: snippet.map(|row| SnippetId::from_uuid(self.snippets.uuid(row))),
            environment: environment
                .lines()
                .filter_map(|line| line.split_once('='))
                .map(|(name, value)| (name.trim().to_owned(), value.to_owned()))
                .filter(|(name, _)| !name.is_empty())
                .collect(),
            ..Settings::default()
        })
    }
}

impl Login {
    fn is_empty(&self) -> bool {
        self.username.is_empty() && self.password.is_empty() && self.key.is_none()
    }

    /// Takes over what is still missing. Returns whether that changed anything.
    fn fill(&mut self, other: Self) -> bool {
        let mut changed = false;
        for (own, other) in [
            (&mut self.username, other.username),
            (&mut self.password, other.password),
        ] {
            if own.is_empty() && !other.is_empty() {
                *own = other;
                changed = true;
            }
        }
        if self.key.is_none() && other.key.is_some() {
            self.key = other.key;
            changed = true;
        }
        changed
    }

    fn password(&self) -> Option<Secret> {
        (!self.password.is_empty()).then(|| Secret::new(self.password.as_str()))
    }

    fn into_identity(self, id: IdentityId) -> Identity {
        Identity {
            id,
            label: String::new(),
            username: self.username.to_string(),
            password: self.password(),
            key: self.key,
        }
    }
}

fn port(row: &Row, name: &str) -> Option<u16> {
    number(row.fields.get(name))?.try_into().ok()
}

/// Termius stores some IPv4 addresses as one number.
fn expand_ipv4(address: String) -> String {
    let is_number = address.bytes().all(|b| b.is_ascii_digit());
    match address.parse::<u32>() {
        Ok(packed) if is_number => Ipv4Addr::from(packed).to_string(),
        _ => address,
    }
}

/// Brings a public key into the form `type base64`. The type is also part of the data, so
/// it can be missing.
fn public_key(text: &str) -> Option<String> {
    let data = text
        .split_whitespace()
        .find(|part| part.starts_with("AAAA"))?;
    let bytes = STANDARD.decode(data).ok()?;
    let (len, rest) = bytes.split_first_chunk::<4>()?;
    let kind = rest.get(..u32::from_be_bytes(*len) as usize)?;
    let kind = std::str::from_utf8(kind).ok()?;
    common::public_key(kind, data)
}

#[cfg(test)]
mod tests {
    use super::super::crypto::testing::{KEY, seal};
    use super::super::indexeddb::testing;
    use super::super::{Error, read};
    use super::*;
    use termirust_vault::{DeviceKeys, Opened, Vault, group_chain};

    macro_rules! row {
        ($($name:ident: $value:expr),* $(,)?) => {
            Value::Object(HashMap::from([$((stringify!($name).trim_start_matches("r#").to_owned(), $value.into())),*]))
        };
    }

    impl From<&str> for Value {
        fn from(text: &str) -> Self {
            Self::Text(text.into())
        }
    }
    impl From<String> for Value {
        fn from(text: String) -> Self {
            Self::Text(text)
        }
    }
    impl From<i32> for Value {
        fn from(n: i32) -> Self {
            Self::Number(n.into())
        }
    }
    impl From<bool> for Value {
        fn from(b: bool) -> Self {
            Self::Bool(b)
        }
    }

    fn to(id: i32) -> Value {
        row! { id: id, local_id: id + 1000 }
    }

    const HOST_KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn profile() -> Vec<(&'static str, Vec<Value>)> {
        vec![
            (
                "groups",
                vec![
                    row! { id: 1, label: "Müşteriler", ssh_config: to(1) },
                    row! { id: 2, label: seal("Web"), parent_group: to(1) },
                ],
            ),
            (
                "hosts",
                vec![
                    // An outdated copy of the first host.
                    row! { id: 1, updated_at: "2025-01-01", address: seal("old.example"), label: "" },
                    row! {
                        id: 1, updated_at: "2026-01-01", address: seal("web.example"),
                        label: seal(""), group: to(2), ssh_config: to(2),
                    },
                    // Never synced: no server id, and a packed address.
                    row! { local_id: 77, address: "3221226008", label: "ip", ssh_config: row! { local_id: 1003 } },
                    row! { id: 3, address: "switch", label: "", telnet_config: to(1) },
                    row! { id: 4, address: "", label: "no address" },
                    row! { id: 5, address: "gone", label: "", telnet_config: to(2) },
                ],
            ),
            ("telnet_configs", vec![row! { id: 1, port: 2323 }]),
            (
                "ssh_configs",
                vec![
                    row! { id: 1, port: 2222, agent_forwarding: true, identity: to(1) },
                    row! {
                        id: 2, agent_forwarding: false, startup_snippet: to(1),
                        env_variables: seal("LANG=tr_TR\nbroken"), proxycommand: to(1),
                    },
                    row! { id: 3, local_id: 1003, port: 22, identity: to(3) },
                ],
            ),
            (
                "ssh_config_identities",
                vec![row! { id: 1, ssh_config: to(2), identity: to(2) }],
            ),
            (
                "ssh_identities",
                vec![
                    row! { id: 1, label: "shared", is_visible: true, username: seal("root"), password: seal("group pw") },
                    row! { id: 2, label: "", is_visible: false, username: seal("deploy"), password: seal(""), ssh_key: to(1) },
                    row! { id: 3, label: "", is_visible: false, username: "admin", password: seal(" spaces ") },
                    row! { id: 4, label: "", is_visible: false, username: "forgotten", password: "" },
                ],
            ),
            (
                "keys",
                vec![
                    row! { id: 1, label: seal("key"), private_key: seal("PRIVATE"), passphrase: seal("phrase"), public_key: "ssh-ed25519 X" },
                    row! { id: 2, label: "public only", private_key: "", passphrase: "", public_key: "" },
                ],
            ),
            (
                "known_hosts",
                vec![
                    row! { id: 1, hostnames: seal("a.example,[b.example]:2200,*.c"), key: seal(&format!("ssh-ed25519 {HOST_KEY}")), marker: "" },
                    row! { id: 2, hostnames: "d.example", key: HOST_KEY, marker: "@cert-authority" },
                ],
            ),
            (
                "proxies",
                vec![
                    row! { id: 1, r#type: "SOCKS5", hostname: "proxy", port: 1080, identity: to(3) },
                ],
            ),
            (
                "snippets",
                vec![row! { id: 1, label: seal("up"), script: seal("uptime\n"), package: to(1) }],
            ),
            (
                "snippets_packages",
                vec![row! { id: 1, label: seal("tools") }],
            ),
            ("tags", vec![row! { id: 1, label: "prod" }]),
            ("tag_hosts", vec![row! { id: 1, tag: to(1), host: to(1) }]),
            (
                "pf_rules",
                vec![
                    row! { id: 1, label: "db", host: to(1), pf_type: "Remote Rule", local_port: 5432, hostname: "db", remote_port: 5433 },
                ],
            ),
        ]
    }

    /// Reads a profile. The right key is stored under the second name only.
    fn import(profile: &[(&str, Vec<Value>)], key: [u8; 32]) -> Result<Import, Error> {
        let dir = tempfile::tempdir().expect("dir");
        testing::write(dir.path(), profile);
        read(dir.path(), |service| {
            Ok(match service {
                "Termius" => Some([1; 32]),
                "termius-app" => Some(key),
                _ => None,
            }
            .map(|key| Zeroizing::new(STANDARD.encode(key).into_bytes())))
        })
    }

    #[test]
    fn everything_is_connected_the_way_termius_shows_it() {
        let import = import(&profile(), KEY).expect("imports");
        let switch = import.hosts.iter().find(|h| h.address == "switch");
        let switch = switch.expect("switch");
        assert_eq!(switch.protocol, Protocol::Telnet);
        assert_eq!(switch.settings.port, Some(2323));
        assert_eq!(import.skipped.known_hosts, 2);
        // The host without an address, the key without a private part and the Telnet host
        // without settings.
        assert_eq!(import.skipped.unreadable, 3);

        let identity = |id: Option<IdentityId>| {
            let identity = import.identities.iter().find(|i| Some(i.id) == id);
            identity.expect("identity")
        };
        let [web, ip] = ["web.example", "192.0.2.24"].map(|address| {
            let host = import.hosts.iter().find(|h| h.address == address);
            host.expect("host")
        });
        assert_eq!(import.hosts.len(), 3);
        assert_eq!(web.name(), "web.example");
        assert_eq!(web.tags, ["prod"]);

        let chain = group_chain(web.group, |id| import.groups.iter().find(|g| g.id == id));
        let labels: Vec<_> = chain.iter().map(|g| g.label.as_str()).collect();
        assert_eq!(labels, ["Web", "Müşteriler"]);
        let settings = web.settings.inherit(chain);
        assert_eq!(settings.port, Some(2222));
        assert_eq!(settings.agent_forwarding, Some(true));
        assert_eq!(settings.environment, [("LANG".into(), "tr_TR".into())]);
        assert_eq!(settings.startup_snippet, Some(import.snippets[0].id));
        assert_eq!(settings.proxy, Some(import.proxies[0].id));

        // The host has a user and a key, the password comes from the outer group.
        let login = identity(settings.identity);
        assert_eq!(login.username, "deploy");
        assert_eq!(login.password, Some(Secret::new("group pw")));
        assert_eq!(login.key, Some(import.keys[0].id));
        let login = identity(ip.settings.identity);
        assert_eq!(login.password, Some(Secret::new(" spaces ")));
        assert!(!import.identities.iter().any(|i| i.username == "forgotten"));

        assert_eq!(import.keys[0].private, Secret::new("PRIVATE"));
        assert_eq!(import.keys[0].passphrase, Some(Secret::new("phrase")));
        assert_eq!(import.proxies[0].username, "admin");
        assert_eq!(import.snippets[0].package, "tools");
        let known: Vec<_> = import
            .known_hosts
            .iter()
            .map(|k| (&*k.address, k.port))
            .collect();
        assert_eq!(known, [("a.example", 22), ("b.example", 2200)]);
        assert_eq!(import.known_hosts[0].key, format!("ssh-ed25519 {HOST_KEY}"));
        assert_eq!(import.forwards[0].host, web.id);
        assert_eq!(import.forwards[0].kind, ForwardKind::Remote);
        assert_eq!(import.forwards[0].bind_port, 5432);
    }

    #[test]
    fn nothing_becomes_less_safe() {
        let import = import(
            &[
                (
                    "hosts",
                    vec![row! { id: 1, address: seal("a.example"), ssh_config: to(1) }],
                ),
                ("ssh_configs", vec![row! { id: 1, proxycommand: to(1) }]),
                (
                    "proxies",
                    vec![row! { id: 1, r#type: "unknown", hostname: "proxy", port: 1080 }],
                ),
                (
                    "known_hosts",
                    vec![
                        row! { id: 1, hostnames: "a.example", key: HOST_KEY, marker: "" },
                        row! { id: 2, hostnames: "*", key: HOST_KEY, marker: "@revoked" },
                    ],
                ),
            ],
            KEY,
        )
        .expect("import");
        assert!(import.proxies.is_empty());
        assert!(import.hosts[0].settings.proxy.is_some());
        assert!(import.known_hosts.is_empty());
        assert_eq!(import.skipped.known_hosts, 2);
    }

    #[test]
    fn only_exact_proxy_types_are_supported() {
        for (kind, expected) in [
            ("socks", Some(ProxyKind::Socks5)),
            ("http", Some(ProxyKind::Http)),
            ("https", None),
            ("socks4", None),
        ] {
            let rows = [
                (
                    "hosts",
                    vec![row! {id:1,address:seal("web"),ssh_config:to(1)}],
                ),
                ("ssh_configs", vec![row! {id:1,proxycommand:to(1)}]),
                (
                    "proxies",
                    vec![row! {id:1,r#type:kind,hostname:"gateway",port:80}],
                ),
            ];
            let out = import(&rows, KEY).expect("import");
            let id = out.hosts[0].settings.proxy.expect("required");
            assert_eq!(
                out.proxies.iter().find(|p| p.id == id).map(|p| &p.kind),
                expected.as_ref()
            );
        }
    }

    #[test]
    fn broken_routes_block_hosts_and_descendants() {
        let rows = [
            (
                "groups",
                vec![
                    row! {id:1,parent_group:to(9)},
                    row! {id:2,parent_group:to(1)},
                    row! {id:3,ssh_config:to(9)},
                    row! {id:4,ssh_config:to(1)},
                ],
            ),
            (
                "hosts",
                vec![
                    row! {id:1,address:seal("a"),group:to(2)},
                    row! {id:2,address:"b",group:to(9)},
                    row! {id:3,address:"c",ssh_config:to(9),telnet_config:to(1)},
                    row! {id:4,address:"d",ssh_config:to(1)},
                    row! {id:5,address:"e",group:to(3)},
                    row! {id:6,address:"f",group:to(4)},
                    row! {id:7,address:"g",ssh_config:0,group:row!{},telnet_config:to(1)},
                    row! {id:8,address:"h",ssh_config:Value::Nothing,group:"",telnet_config:row!{}},
                ],
            ),
            ("ssh_configs", vec![row! {id:1,proxycommand:to(9)}]),
            ("telnet_configs", vec![row! {id:1,port:23}]),
        ];
        let out = import(&rows, KEY).expect("import");
        let missing = out.groups[0].settings.proxy.expect("blocked");
        assert!(out.proxies.is_empty());
        assert_eq!(out.skipped.unreadable, 10);
        assert!(out.groups.iter().all(|g| g.settings.proxy == Some(missing)));
        assert_eq!(out.hosts.len(), 8);
        for host in &out.hosts {
            let address = host.address.as_str();
            let blocked = !matches!(address, "g" | "h");
            assert_eq!(host.settings.proxy, blocked.then_some(missing), "{address}");
            assert_eq!(host.protocol == Protocol::Telnet, address == "g");
        }
        assert_eq!(
            import(&rows, KEY).expect("again").groups[0].settings.proxy,
            Some(missing)
        );
    }

    #[test]
    fn unreadable_groups_and_configs_block_descendants() {
        let damaged = STANDARD.encode([&[4, 1][..], &[0; 60]].concat());
        let rows = [
            (
                "groups",
                vec![
                    row! {id:1,label:damaged.clone()},
                    row! {id:2,parent_group:to(1)},
                ],
            ),
            (
                "hosts",
                vec![
                    row! {id:1,address:"a",group:to(2)},
                    row! {id:2,address:"b",ssh_config:to(1)},
                ],
            ),
            ("ssh_configs", vec![row! {id:1,env_variables:damaged}]),
        ];
        let dir = tempfile::tempdir().expect("dir");
        testing::write(dir.path(), &rows);
        let tables = super::super::indexeddb::read(dir.path(), |_| true).expect("read");
        let cipher = Cipher::from_keychain(STANDARD.encode(KEY).as_bytes()).expect("cipher");
        let out = convert(&tables, &cipher).expect("convert");
        assert_eq!(
            (out.groups.len(), out.hosts.len(), out.skipped.unreadable),
            (1, 2, 4)
        );
        assert!(out.groups[0].settings.proxy.is_some());
        assert!(out.hosts.iter().all(|h| h.settings.proxy.is_some()));
    }

    #[test]
    fn mixed_case_revocation_applies_to_other_names() {
        let rows = [(
            "known_hosts",
            vec![
                row! {id:1,hostnames:seal("web"),key:HOST_KEY,marker:""},
                row! {id:2,hostnames:"*",key:HOST_KEY,marker:"\u{feff}@ReVoKeD"},
            ],
        )];
        let out = import(&rows, KEY).expect("import");
        assert!(out.known_hosts.is_empty());
        assert_eq!(out.skipped.known_hosts, 2);
    }

    #[test]
    fn wrong_and_unknown_encryption_is_an_error() {
        assert!(matches!(import(&profile(), [2; 32]), Err(Error::WrongKey)));
        let mut changed = profile();
        let newer = STANDARD.encode([[5, 1].as_slice(), &[0; 60]].concat());
        changed.push((
            "ssh_identities",
            vec![row! { id: 9, password: newer.clone() }],
        ));
        assert!(matches!(
            import(&changed, KEY),
            Err(Error::UnknownEncryption)
        ));
        let only = [("hosts", vec![row! { id: 1, address: newer }])];
        assert!(matches!(import(&only, KEY), Err(Error::UnknownEncryption)));
    }

    #[test]
    fn importing_twice_adds_nothing_and_keeps_changes() {
        struct NoKeychain(parking_lot::Mutex<Vec<u8>>);
        impl DeviceKeys for NoKeychain {
            fn load(&self, _: &str) -> termirust_vault::Result<Option<Zeroizing<Vec<u8>>>> {
                Ok(Some(Zeroizing::new(self.0.lock().clone())))
            }
            fn save(&self, _: &str, key: &[u8]) -> termirust_vault::Result<()> {
                *self.0.lock() = key.to_vec();
                Ok(())
            }
            fn delete(&self, _: &str) -> termirust_vault::Result<()> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().expect("dir");
        let keys = std::sync::Arc::new(NoKeychain(Default::default()));
        let Ok(Opened::Unlocked(vault)) = Vault::open(&dir.path().join("vault.db"), keys) else {
            panic!("not opened");
        };
        let added = import(&profile(), KEY).and_then(|i| Ok(i.save(&vault)?));
        let added = added.expect("saved");
        assert_eq!((added.hosts, added.groups, added.keys), (3, 2, 1));

        let mut host = vault.list::<Host>().expect("hosts").remove(0);
        host.label = "renamed".into();
        vault.put(&host).expect("stored");
        let again = import(&profile(), KEY).and_then(|i| Ok(i.save(&vault)?));
        assert_eq!(again.expect("saved"), crate::Added::default());
        assert_eq!(vault.get::<Host>(host.id.uuid()).expect("host"), host);

        let mut incoming = Import::default();
        for (port, key) in [(22, "unexpected"), (2222, "a"), (2222, "b")] {
            incoming
                .known_hosts
                .push(common::known_host("A.EXAMPLE", port, key.into()));
        }
        assert_eq!(incoming.save(&vault).expect("saved").known_hosts, 2);
        let keys = vault.list::<KnownHost>().expect("keys");
        assert!(keys.iter().all(|h| h.key != "unexpected"));
    }
}
