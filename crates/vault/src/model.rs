use std::collections::HashSet;
use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Secret;

/// Something the vault stores. New fields need `#[serde(default)]` so old vaults open.
pub trait Record: Serialize + DeserializeOwned {
    /// Stored next to the encrypted data. Never reuse or change a value.
    const KIND: u8;
    fn uuid(&self) -> Uuid;
}

macro_rules! ids {
    ($($id:ident for $record:ident = $kind:literal,)*) => {$(
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $id(Uuid);

        impl $id {
            /// A new id. Ids sort by creation time.
            #[allow(clippy::new_without_default)]
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            /// For records that must get the same id every time, such as imported ones.
            pub fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            pub fn uuid(self) -> Uuid {
                self.0
            }
        }

        impl fmt::Debug for $id {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($id), self.0)
            }
        }

        /// Only the id: many fields can contain passwords or tokens.
        impl fmt::Debug for $record {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($record), self.id.0)
            }
        }

        impl Record for $record {
            const KIND: u8 = $kind;
            fn uuid(&self) -> Uuid {
                self.id.0
            }
        }
    )*

        /// Reads an encoded record only to check it, and returns its id. `None` if this
        /// version does not know the kind or cannot read the data.
        pub(crate) fn decode_id(kind: u8, data: &[u8]) -> Option<Uuid> {
            match kind {
                $($kind => crate::crypto::decode::<$record>(data).ok().map(|r| r.uuid()),)*
                _ => None,
            }
        }
    };
}

ids! {
    HostId for Host = 1,
    GroupId for Group = 2,
    IdentityId for Identity = 3,
    KeyId for SshKey = 4,
    KnownHostId for KnownHost = 5,
    ProxyId for Proxy = 6,
    ForwardId for Forward = 7,
    SnippetId for Snippet = 8,
    LogId for SessionLog = 9,
    HistoryId for CommandHistory = 10,
    TemplateId for WorkspaceTemplate = 11,
    SystemId for HostSystem = 12,
    UseId for HostUse = 13,
}

pub(crate) fn local_only(kind: u8) -> bool {
    matches!(kind, HostSystem::KIND | HostUse::KIND)
}

/// Latest successful connection on this device, in Unix microseconds.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct HostUse {
    pub id: UseId,
    pub host: HostId,
    pub connected: i64,
    pub written: i64,
}

#[derive(Serialize, Deserialize)]
pub struct HostSystem {
    pub id: SystemId,
    pub host: HostId,
    pub system: OperatingSystem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatingSystem {
    Ubuntu,
    Debian,
    Fedora,
    RedHat,
    CentOs,
    Rocky,
    AlmaLinux,
    Arch,
    Alpine,
    OpenSuse,
    RaspberryPi,
    Amazon,
    Linux,
    FreeBsd,
    MacOs,
    Windows,
}

#[derive(Serialize, Deserialize)]
pub struct CommandHistory {
    pub id: HistoryId,
    pub entries: termirust_complete::History,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitAxis {
    Horizontal,
    Vertical,
}

/// What a pane inside a saved workspace template opens. Hosts are kept by id only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateSource {
    Local,
    Host(HostId),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateNode {
    Pane(TemplateSource),
    Split {
        axis: SplitAxis,
        children: Vec<TemplateNode>,
    },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateTab {
    Terminals(TemplateNode),
    Files { host: Option<HostId> },
}

/// A saved arrangement of tabs and splits. Never stores passwords or terminal contents.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTemplate {
    pub id: TemplateId,
    pub label: String,
    #[serde(default)]
    pub tabs: Vec<TemplateTab>,
}

/// Connection settings of a host or a group. `None` means "inherit from the group above".
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub port: Option<u16>,
    pub identity: Option<IdentityId>,
    pub proxy: Option<ProxyId>,
    /// Hosts to connect through, first hop first.
    pub jump_hosts: Option<Vec<HostId>>,
    pub agent_forwarding: Option<bool>,
    /// Allows outdated algorithms for equipment that supports nothing better.
    pub legacy_algorithms: Option<bool>,
    pub keepalive_seconds: Option<u32>,
    pub startup_snippet: Option<SnippetId>,
    /// Records what sessions show. The output can contain secrets, so this is off unless
    /// the user turns it on.
    pub log_sessions: Option<bool>,
    /// Added to the ones from the groups above; the closest value of a name wins.
    pub environment: Vec<(String, String)>,
}

/// How the terminal of a host is reached.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Ssh,
    /// Nothing is encrypted, and nobody checks who answers.
    Telnet,
    Serial(SerialLine),
    Mosh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SerialLine {
    pub baud: u32,
    /// 5 to 8.
    pub data_bits: u8,
    pub parity: Parity,
    /// 1 or 2.
    pub stop_bits: u8,
    pub flow_control: FlowControl,
}

impl Default for SerialLine {
    fn default() -> Self {
        Self {
            baud: 115_200,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            flow_control: FlowControl::None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Parity {
    None,
    Odd,
    Even,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowControl {
    None,
    /// XON and XOFF.
    Software,
    /// RTS and CTS.
    Hardware,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    pub id: HostId,
    /// Shown instead of the address when it is not empty.
    #[serde(default)]
    pub label: String,
    /// The path of the port for serial lines.
    pub address: String,
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default)]
    pub group: Option<GroupId>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub settings: Settings,
}

impl Host {
    pub fn name(&self) -> &str {
        if self.label.is_empty() {
            &self.address
        } else {
            &self.label
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub label: String,
    #[serde(default)]
    pub parent: Option<GroupId>,
    #[serde(default)]
    pub settings: Settings,
}

/// How to log in. Several hosts can share one identity.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub id: IdentityId,
    /// Empty when it was entered directly on a host and is not listed on its own.
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: Option<Secret>,
    #[serde(default)]
    pub key: Option<KeyId>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKey {
    pub id: KeyId,
    pub label: String,
    /// The private key file's text, in any format OpenSSH writes.
    pub private: Secret,
    #[serde(default)]
    pub passphrase: Option<Secret>,
    /// The public key in one-line OpenSSH format, when known.
    #[serde(default)]
    pub public: String,
    /// An OpenSSH certificate for the key.
    #[serde(default)]
    pub certificate: Option<String>,
}

/// A host key the user trusts.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHost {
    pub id: KnownHostId,
    pub address: String,
    pub port: u16,
    /// One-line OpenSSH format without a comment.
    pub key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    Socks5,
    Http,
    /// Runs a local program and talks to the server through it.
    Command,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proxy {
    pub id: ProxyId,
    #[serde(default)]
    pub label: String,
    pub kind: ProxyKind,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub port: u16,
    /// Only used by [`ProxyKind::Command`], with `%h` and `%p` for the target.
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: Option<Secret>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardKind {
    /// Listens here and connects from the server.
    Local,
    /// Listens on the server and connects from here.
    Remote,
    /// Listens here as a SOCKS proxy.
    Dynamic,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub id: ForwardId,
    #[serde(default)]
    pub label: String,
    pub host: HostId,
    pub kind: ForwardKind,
    pub bind_address: String,
    pub bind_port: u16,
    /// Not used by dynamic forwards.
    #[serde(default)]
    pub target_address: String,
    #[serde(default)]
    pub target_port: u16,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub id: SnippetId,
    pub label: String,
    /// Packages are folders for snippets. Empty for none.
    #[serde(default)]
    pub package: String,
    pub script: String,
}

/// A recorded session. Its output is in a file of its own.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLog {
    pub id: LogId,
    pub host: HostId,
    /// The host's name at that time. The log outlives the host.
    pub name: String,
    /// Seconds since 1970.
    pub started: u64,
    pub(crate) key: Secret,
}

/// The groups of a host from the closest one up to the root.
pub fn group_chain<'a>(
    group: Option<GroupId>,
    find: impl Fn(GroupId) -> Option<&'a Group>,
) -> Vec<&'a Group> {
    let mut chain = Vec::new();
    // Imported or synced data could contain a cycle.
    let mut seen = HashSet::new();
    let mut next = group;
    while let Some(id) = next
        && seen.insert(id)
        && let Some(group) = find(id)
    {
        chain.push(group);
        next = group.parent;
    }
    chain
}

/// Without the values: the environment can contain passwords or tokens.
impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Settings(..)")
    }
}

impl Settings {
    /// Fills everything unset from the groups, closest first.
    pub fn inherit<'a>(&self, groups: impl IntoIterator<Item = &'a Group>) -> Self {
        let mut merged = self.clone();
        for group in groups {
            let from = &group.settings;
            merged.port = merged.port.or(from.port);
            merged.identity = merged.identity.or(from.identity);
            merged.proxy = merged.proxy.or(from.proxy);
            merged.jump_hosts = merged.jump_hosts.or_else(|| from.jump_hosts.clone());
            merged.agent_forwarding = merged.agent_forwarding.or(from.agent_forwarding);
            merged.legacy_algorithms = merged.legacy_algorithms.or(from.legacy_algorithms);
            merged.keepalive_seconds = merged.keepalive_seconds.or(from.keepalive_seconds);
            merged.startup_snippet = merged.startup_snippet.or(from.startup_snippet);
            merged.log_sessions = merged.log_sessions.or(from.log_sessions);
            for (name, value) in &from.environment {
                if !merged.environment.iter().any(|(n, _)| n == name) {
                    merged.environment.push((name.clone(), value.clone()));
                }
            }
        }
        merged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(parent: Option<GroupId>, settings: Settings) -> Group {
        Group {
            id: GroupId::new(),
            label: String::new(),
            parent,
            settings,
        }
    }

    #[test]
    fn closest_setting_wins() {
        let var = |v: &str| ("LANG".to_owned(), v.to_owned());
        let root = group(
            None,
            Settings {
                port: Some(22),
                keepalive_seconds: Some(30),
                environment: vec![var("root"), ("A".into(), "1".into())],
                ..Settings::default()
            },
        );
        let child = group(
            Some(root.id),
            Settings {
                port: Some(2222),
                agent_forwarding: Some(false),
                ..Settings::default()
            },
        );
        let groups = [root, child];
        let chain = group_chain(Some(groups[1].id), |id| groups.iter().find(|g| g.id == id));
        let own = Settings {
            environment: vec![var("host")],
            ..Settings::default()
        };
        let merged = own.inherit(chain);
        assert_eq!(merged.port, Some(2222));
        assert_eq!(merged.keepalive_seconds, Some(30));
        assert_eq!(merged.agent_forwarding, Some(false));
        assert_eq!(merged.environment, [var("host"), ("A".into(), "1".into())]);
    }

    #[test]
    fn group_cycles_end() {
        let mut a = group(None, Settings::default());
        let b = group(Some(a.id), Settings::default());
        a.parent = Some(b.id);
        let groups = [a, b];
        let chain = group_chain(Some(groups[0].id), |id| groups.iter().find(|g| g.id == id));
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn records_from_older_versions_still_load() {
        #[derive(Serialize)]
        struct Old {
            id: HostId,
            address: &'static str,
            removed: u8,
        }
        let old = Old {
            id: HostId::new(),
            address: "example.org",
            removed: 1,
        };
        let encoded = crate::crypto::encode(&old).expect("encoded");
        let host: Host = crate::crypto::decode(&encoded).expect("minimal host");
        assert_eq!(host.name(), "example.org");
    }

    #[test]
    fn workspace_template_round_trips() {
        let host = HostId::new();
        let template = WorkspaceTemplate {
            id: TemplateId::new(),
            label: "Deploy".into(),
            tabs: vec![
                TemplateTab::Terminals(TemplateNode::Split {
                    axis: SplitAxis::Horizontal,
                    children: vec![
                        TemplateNode::Pane(TemplateSource::Local),
                        TemplateNode::Split {
                            axis: SplitAxis::Vertical,
                            children: vec![
                                TemplateNode::Pane(TemplateSource::Host(host)),
                                TemplateNode::Pane(TemplateSource::Local),
                            ],
                        },
                    ],
                }),
                TemplateTab::Files { host: Some(host) },
            ],
        };
        let encoded = crate::crypto::encode(&template).expect("encoded");
        assert_eq!(
            decode_id(WorkspaceTemplate::KIND, &encoded),
            Some(template.id.uuid())
        );
        let decoded: WorkspaceTemplate = crate::crypto::decode(&encoded).expect("decoded");
        assert_eq!(decoded, template);
    }
}
