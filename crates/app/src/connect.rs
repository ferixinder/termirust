//! Turns a saved host into an SSH connection: what to connect to, whom to trust and how
//! to ask the user.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_channel::Sender;
use termirust_i18n::Msg;
use termirust_ssh::{
    Auth, Endpoint, Error, Hop, HostKeyPrompt, InteractivePrompt, KnownHosts, Peer, PromptFuture,
    Prompter, Proxy, ProxyCredentials, Target,
};
use termirust_vault::{
    Host, HostId, Identity, IdentityId, KnownHost, KnownHostId, Protocol, ProxyKind, Result,
    Secret, SshKey, Writer,
};

use crate::store::Data;

const KEEPALIVE_SECONDS: u32 = 30;

pub struct Route {
    pub target: Target,
    pub mosh: bool,
    /// The host behind every hop, the destination last.
    pub hosts: Vec<HostId>,
    /// Passwords to answer questions with that ask for one.
    pub passwords: Vec<Option<Secret>>,
}

/// Collects everything needed to reach a host. The error says what is missing.
pub fn route(data: &Data, id: HostId) -> std::result::Result<Route, Msg> {
    let host = data.host(id).ok_or(Msg::ErrorHostMissing)?;
    let mosh = host.protocol == Protocol::Mosh;
    if !mosh && host.protocol != Protocol::Ssh {
        return Err(Msg::ErrorNotSsh);
    }
    let settings = data.effective(host);
    if mosh
        && (settings.proxy.is_some() || settings.jump_hosts.as_ref().is_some_and(|h| !h.is_empty()))
    {
        return Err(Msg::MoshRoute);
    }
    let mut hosts = Vec::new();
    add_hops(data, host, &mut vec![id], &mut hosts)?;

    // Only the first server is reached directly, so its proxy counts before the others.
    let first = hosts.first().copied().unwrap_or(host);
    let proxy = data.effective(first).proxy.or(settings.proxy);
    let proxy = proxy
        .map(|id| proxy_of(data.proxy(id).ok_or(Msg::ErrorProxyMissing)?))
        .transpose()?;

    let mut target = Target::new(hop(data, host));
    target.jumps = hosts.iter().map(|host| hop(data, host)).collect();
    target.proxy = proxy;
    target.agent_forwarding = settings.agent_forwarding.unwrap_or(false);
    let keepalive = settings.keepalive_seconds.unwrap_or(KEEPALIVE_SECONDS);
    target.keepalive = (keepalive > 0).then(|| Duration::from_secs(keepalive.into()));
    target.environment = settings.environment;
    hosts.push(host);
    Ok(Route {
        mosh,
        target,
        passwords: hosts.iter().map(|h| data.login(h).password).collect(),
        hosts: hosts.iter().map(|h| h.id).collect(),
    })
}

/// Where a connection to a host goes and as whom, to notice that this changed meanwhile.
#[derive(Clone)]
pub struct Way {
    path: String,
    username: String,
}

impl Way {
    pub fn new(data: &Data, id: HostId) -> Option<Self> {
        let target = route(data, id).ok()?.target;
        let mut path = match &target.proxy {
            None => String::new(),
            Some(Proxy::Socks5 { endpoint, .. }) => {
                format!("socks {} {}", endpoint.host, endpoint.port)
            }
            Some(Proxy::HttpConnect { endpoint, .. }) => {
                format!("http {} {}", endpoint.host, endpoint.port)
            }
            Some(Proxy::Command { program, args }) => format!("command {program:?} {args:?}"),
        };
        for hop in target.jumps.iter().chain([&target.destination]) {
            path += &format!("\n{} {}", hop.endpoint.host, hop.endpoint.port);
        }
        Some(Self {
            path,
            username: target.destination.username,
        })
    }

    /// Whether `now` is the same. A missing user name may have been filled in.
    pub fn leads_to(&self, now: Option<&Self>) -> bool {
        now.is_some_and(|now| {
            self.path == now.path && (self.username == now.username || self.username.is_empty())
        })
    }

    pub fn with_user(self, username: String) -> Self {
        Self { username, ..self }
    }
}

/// Adds the hosts on the way to `host`. A jump host can need others itself. When a group
/// sends everything through one of its own hosts, that host is reached directly.
fn add_hops<'a>(
    data: &'a Data,
    host: &'a Host,
    seen: &mut Vec<HostId>,
    hops: &mut Vec<&'a Host>,
) -> std::result::Result<(), Msg> {
    for id in data.effective(host).jump_hosts.unwrap_or_default() {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        let jump = data.host(id).ok_or(Msg::ErrorJumpHostMissing)?;
        if jump.protocol != Protocol::Ssh {
            return Err(Msg::ErrorNotSsh);
        }
        add_hops(data, jump, seen, hops)?;
        hops.push(jump);
    }
    Ok(())
}

fn hop(data: &Data, host: &Host) -> Hop {
    let settings = data.effective(host);
    let login = data.login(host);
    let mut auth = Vec::new();
    if let Some(key) = login.key.and_then(|id| data.key(id)) {
        auth.push(Auth::Key {
            private_key: secret(&key.private),
            passphrase: key.passphrase.as_ref().map(secret),
            certificate: key.certificate.clone(),
        });
    }
    if let Some(password) = &login.password {
        auth.push(Auth::Password(Some(secret(password))));
    }
    // Servers allow only a few attempts, and an agent can hold many keys.
    if auth.is_empty() {
        auth.push(Auth::Agent);
    }
    auth.extend([Auth::Password(None), Auth::KeyboardInteractive]);
    Hop {
        endpoint: Endpoint {
            // Addresses can be entered the way URLs contain them.
            host: host.address.trim_matches(['[', ']']).to_owned(),
            port: settings.port.unwrap_or(22),
        },
        username: login.username,
        auth,
        legacy_algorithms: settings.legacy_algorithms.unwrap_or(false),
    }
}

fn proxy_of(proxy: &termirust_vault::Proxy) -> std::result::Result<Proxy, Msg> {
    let endpoint = Endpoint {
        host: proxy.address.trim_matches(['[', ']']).to_owned(),
        port: proxy.port,
    };
    let credentials = (!proxy.username.is_empty()).then(|| ProxyCredentials {
        username: termirust_ssh::Secret::new(proxy.username.clone()),
        password: proxy
            .password
            .as_ref()
            .map_or_else(|| termirust_ssh::Secret::new(String::new()), secret),
    });
    Ok(match proxy.kind {
        ProxyKind::Socks5 => Proxy::Socks5 {
            endpoint,
            credentials,
        },
        ProxyKind::Http => Proxy::HttpConnect {
            endpoint,
            credentials,
        },
        ProxyKind::Command => {
            let mut words = split_command(&proxy.command).into_iter();
            Proxy::Command {
                program: words.next().ok_or(Msg::ErrorProxyMissing)?.into(),
                args: words.collect(),
            }
        }
    })
}

/// Splits a command at spaces outside of quotes. No shell is involved, and backslashes
/// stay as they are because Windows paths contain them.
fn split_command(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    for c in command.chars() {
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => word.get_or_insert_default().push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            None if c.is_whitespace() => words.extend(word.take()),
            None => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    words
}

pub(crate) fn secret(secret: &Secret) -> termirust_ssh::Secret {
    termirust_ssh::Secret::new(secret.expose().to_owned())
}

/// The host keys a connection accepts.
pub struct Trusted(Mutex<Vec<(Endpoint, termirust_ssh::KnownHost)>>);

impl Trusted {
    pub fn new(known: &[KnownHost]) -> Self {
        let known = known.iter().filter_map(|k| {
            let endpoint = Endpoint {
                host: k.address.clone(),
                port: k.port,
            };
            Some((endpoint, pinned(&k.key)?))
        });
        Self(Mutex::new(known.collect()))
    }

    /// From now on only this key is right for the server.
    fn replace(&self, endpoint: &Endpoint, key: &str) {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        known.retain(|(of, _)| !same(of, endpoint));
        known.extend(pinned(key).map(|key| (endpoint.clone(), key)));
    }
}

/// The endpoint is compared here, so that an address is never read as a pattern.
fn pinned(key: &str) -> Option<termirust_ssh::KnownHost> {
    format!("* {key}").parse().ok()
}

fn same(a: &Endpoint, b: &Endpoint) -> bool {
    a.port == b.port && a.host.eq_ignore_ascii_case(&b.host)
}

impl KnownHosts for Trusted {
    fn entries(&self, endpoint: &Endpoint) -> Vec<termirust_ssh::KnownHost> {
        let known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        known
            .iter()
            .filter(|(of, _)| same(of, endpoint))
            .map(|(_, key)| key.clone())
            .collect()
    }
}

/// Stores a key the user trusts and forgets the server's previous ones.
pub fn trust(w: &Writer<'_>, old: &[KnownHostId], endpoint: &Endpoint, key: String) -> Result<()> {
    for id in old {
        w.delete::<KnownHost>(id.uuid())?;
    }
    w.put(&KnownHost {
        id: KnownHostId::new(),
        address: endpoint.host.clone(),
        port: endpoint.port,
        key,
    })
}

pub fn known_ids(data: &Data, endpoint: &Endpoint) -> Vec<KnownHostId> {
    let matches =
        |k: &&KnownHost| k.port == endpoint.port && k.address.eq_ignore_ascii_case(&endpoint.host);
    let known = data.known_hosts.iter().filter(matches);
    known.map(|k| k.id).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    Username,
    Password,
    Passphrase,
    /// Whatever the server wants to know, for example a one-time code.
    Answers,
}

pub struct Field {
    /// Text from the server, or empty when `Wanted` says enough.
    pub label: String,
    pub masked: bool,
}

/// Something only the user can answer. Dropping the question refuses it.
pub enum Question {
    HostKey {
        prompt: HostKeyPrompt,
        reply: Sender<bool>,
    },
    Login {
        peer: Peer,
        wanted: Wanted,
        instructions: String,
        fields: Vec<Field>,
        reply: Sender<Vec<Secret>>,
    },
}

/// Passes questions of a connection on to the UI.
pub struct Asker {
    pub system: std::sync::OnceLock<Option<termirust_vault::OperatingSystem>>,
    questions: Sender<Question>,
    trusted: Arc<Trusted>,
    passwords: Mutex<Vec<Option<Secret>>>,
}

impl Asker {
    pub fn new(
        questions: Sender<Question>,
        trusted: Arc<Trusted>,
        passwords: Vec<Option<Secret>>,
    ) -> Self {
        Self {
            questions,
            trusted,
            system: Default::default(),
            passwords: Mutex::new(passwords),
        }
    }

    pub async fn login(
        &self,
        peer: Peer,
        wanted: Wanted,
        instructions: String,
        fields: Vec<Field>,
    ) -> Option<Vec<Secret>> {
        let (reply, answer) = async_channel::bounded(1);
        let question = Question::Login {
            peer,
            wanted,
            instructions,
            fields,
            reply,
        };
        self.questions.send(question).await.ok()?;
        answer.recv().await.ok()
    }

    fn one(&self, peer: Peer, wanted: Wanted) -> PromptFuture<'_, Option<termirust_ssh::Secret>> {
        Box::pin(async move {
            let field = Field {
                label: String::new(),
                masked: true,
            };
            let answers = self.login(peer, wanted, String::new(), vec![field]).await?;
            answers.first().map(secret)
        })
    }

    /// Some servers accept passwords only as the answer to a question. The saved password
    /// is used once and never for a question about something else.
    fn saved_answer(&self, prompt: &InteractivePrompt) -> Option<Secret> {
        let [question] = &prompt.questions[..] else {
            return None;
        };
        if question.echo || !question.text.to_lowercase().contains("password") {
            return None;
        }
        let mut passwords = self
            .passwords
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        passwords.get_mut(prompt.peer.hop_index)?.take()
    }
}

impl Prompter for Asker {
    fn identification(&self, id: &[u8]) {
        self.system
            .get_or_init(|| crate::system::identification(id));
    }

    fn verify_host_key(&self, prompt: HostKeyPrompt) -> PromptFuture<'_, bool> {
        Box::pin(async move {
            let endpoint = prompt.peer.endpoint.clone();
            let key = prompt.openssh_key.clone();
            let (reply, answer) = async_channel::bounded(1);
            let question = Question::HostKey { prompt, reply };
            let accepted =
                self.questions.send(question).await.is_ok() && answer.recv().await.unwrap_or(false);
            if accepted {
                self.trusted.replace(&endpoint, &key);
            }
            accepted
        })
    }

    fn password(&self, peer: Peer) -> PromptFuture<'_, Option<termirust_ssh::Secret>> {
        self.one(peer, Wanted::Password)
    }

    fn key_passphrase(&self, peer: Peer) -> PromptFuture<'_, Option<termirust_ssh::Secret>> {
        self.one(peer, Wanted::Passphrase)
    }

    fn keyboard_interactive(
        &self,
        prompt: InteractivePrompt,
    ) -> PromptFuture<'_, Option<Vec<termirust_ssh::Secret>>> {
        Box::pin(async move {
            if let Some(password) = self.saved_answer(&prompt) {
                return Some(vec![secret(&password)]);
            }
            let fields = prompt
                .questions
                .into_iter()
                .map(|q| Field {
                    label: q.text,
                    masked: !q.echo,
                })
                .collect();
            let text = [prompt.name, prompt.instructions].join("\n");
            let text = text.trim().to_owned();
            let answers = self
                .login(prompt.peer, Wanted::Answers, text, fields)
                .await?;
            Some(answers.iter().map(secret).collect())
        })
    }
}

/// An answer the user wants to keep once it turned out to be right.
pub struct Remembered {
    pub host: HostId,
    pub wanted: Wanted,
    pub answer: Secret,
}

/// Prepares the records that keep the answers.
pub fn remember(data: &Data, answers: Vec<Remembered>) -> (Vec<Host>, Vec<Identity>, Vec<SshKey>) {
    let mut hosts: Vec<Host> = Vec::new();
    let mut identities: Vec<Identity> = Vec::new();
    let mut keys = Vec::new();
    for Remembered {
        host,
        wanted,
        answer,
    } in answers
    {
        let changed = hosts.iter().find(|h| h.id == host);
        let Some(host) = changed.or_else(|| data.host(host)).cloned() else {
            continue;
        };
        if wanted == Wanted::Passphrase {
            let key = data.login(&host).key.and_then(|id| data.key(id));
            keys.extend(key.cloned().map(|key| SshKey {
                passphrase: Some(answer),
                ..key
            }));
            continue;
        }
        let own = host.settings.identity;
        let position = identities.iter().position(|i| Some(i.id) == own);
        let position = position.unwrap_or_else(|| {
            let identity = own.and_then(|id| data.identity(id)).cloned();
            identities.push(identity.unwrap_or_else(|| Identity {
                id: IdentityId::new(),
                label: String::new(),
                username: String::new(),
                password: None,
                key: None,
            }));
            identities.len() - 1
        });
        let identity = &mut identities[position];
        match wanted {
            Wanted::Username => identity.username = answer.expose().trim().to_owned(),
            Wanted::Password => identity.password = Some(answer),
            Wanted::Passphrase | Wanted::Answers => {}
        }
        if own != Some(identity.id) {
            let id = identity.id;
            hosts.push(Host {
                settings: termirust_vault::Settings {
                    identity: Some(id),
                    ..host.settings.clone()
                },
                ..host
            });
        }
    }
    (hosts, identities, keys)
}

pub fn error_text(error: &Error) -> Msg {
    match error {
        Error::Dns => Msg::SshErrorDns,
        Error::Connect => Msg::SshErrorConnect,
        Error::Timeout => Msg::SshErrorTimeout,
        Error::Proxy => Msg::SshErrorProxy,
        Error::HostKeyRejected => Msg::SshErrorHostKey,
        Error::AuthFailed { .. } => Msg::SshErrorAuth,
        Error::KeyUnreadable => Msg::SshErrorKey,
        Error::WrongPassphrase => Msg::SshErrorPassphrase,
        Error::AgentUnavailable => Msg::SshErrorAgent,
        Error::Cancelled => Msg::SshErrorCancelled,
        Error::Disconnected => Msg::SshErrorDisconnected,
        Error::Runtime | Error::Protocol | Error::OutputLimit | Error::Forward => {
            Msg::SshErrorProtocol
        }
    }
}

#[cfg(test)]
mod tests {
    use termirust_vault::{Group, GroupId, KeyId, Settings};

    use super::*;

    fn host(address: &str, group: Option<GroupId>, settings: Settings) -> Host {
        Host {
            id: HostId::new(),
            label: String::new(),
            address: address.into(),
            protocol: Protocol::Ssh,
            group,
            tags: Vec::new(),
            notes: String::new(),
            settings,
        }
    }

    fn identity(username: &str, password: Option<&str>, key: Option<KeyId>) -> Identity {
        Identity {
            id: IdentityId::new(),
            label: String::new(),
            username: username.into(),
            password: password.map(Secret::new),
            key,
        }
    }

    fn addresses(route: &Route) -> Vec<&str> {
        let jumps = route.target.jumps.iter();
        jumps.map(|hop| hop.endpoint.host.as_str()).collect()
    }

    #[test]
    fn mosh_never_bypasses_a_route() {
        let group = GroupId::new();
        let mut dest = host("box", Some(group), Settings::default());
        dest.protocol = Protocol::Mosh;
        let id = dest.id;
        let mut data = Data {
            groups: vec![Group {
                id: group,
                label: String::new(),
                parent: None,
                settings: Settings::default(),
            }],
            hosts: vec![dest],
            ..Data::default()
        };
        assert!(route(&data, id).expect("direct").mosh);
        for settings in [
            Settings {
                proxy: Some(termirust_vault::ProxyId::new()),
                ..Settings::default()
            },
            Settings {
                jump_hosts: Some(vec![id]),
                ..Settings::default()
            },
        ] {
            data.hosts[0].settings = settings.clone();
            assert!(matches!(route(&data, id), Err(Msg::MoshRoute)));
            data.hosts[0].settings = Settings::default();
            data.groups[0].settings = settings;
            assert!(matches!(route(&data, id), Err(Msg::MoshRoute)));
            data.groups[0].settings = Settings::default();
        }
    }

    #[test]
    fn jump_hosts_bring_their_own_and_never_repeat() {
        let group = GroupId::new();
        let edge = host("edge", None, Settings::default());
        let through = |id| Settings {
            jump_hosts: Some(vec![id]),
            ..Settings::default()
        };
        let mut bastion = host("bastion", Some(group), through(edge.id));
        let web = host("web", Some(group), Settings::default());
        let mut data = Data {
            groups: vec![Group {
                id: group,
                label: "prod".into(),
                parent: None,
                settings: through(bastion.id),
            }],
            hosts: vec![edge, bastion.clone(), web.clone()],
            ..Data::default()
        };
        let route_to = |data: &Data, id| route(data, id).unwrap_or_else(|_| panic!("a route"));
        let found = route_to(&data, web.id);
        assert_eq!(addresses(&found), ["edge", "bastion"]);
        assert_eq!(found.hosts.last(), Some(&web.id));

        // The group sends the bastion through itself.
        bastion.settings.jump_hosts = None;
        data.hosts[1] = bastion.clone();
        assert!(route_to(&data, bastion.id).target.jumps.is_empty());

        data.hosts[1].protocol = Protocol::Telnet;
        assert!(matches!(route(&data, web.id), Err(Msg::ErrorNotSsh)));
        data.hosts.remove(1);
        assert!(matches!(
            route(&data, web.id),
            Err(Msg::ErrorJumpHostMissing)
        ));
    }

    #[test]
    fn logins_are_completed_by_groups_but_passwords_stay_with_their_user() {
        let key = KeyId::new();
        let outer = identity("deploy", Some("secret"), Some(key));
        let group = Group {
            id: GroupId::new(),
            label: "prod".into(),
            parent: None,
            settings: Settings {
                identity: Some(outer.id),
                ..Settings::default()
            },
        };
        let own = identity("root", None, None);
        let web = host(
            "web",
            Some(group.id),
            Settings {
                identity: Some(own.id),
                ..Settings::default()
            },
        );
        let plain = host("db", Some(group.id), Settings::default());
        let data = Data {
            groups: vec![group],
            identities: vec![outer, own],
            ..Data::default()
        };
        let login = data.login(&web);
        assert_eq!(login.username, "root");
        assert_eq!(login.key, Some(key));
        assert!(login.password.is_none());
        let login = data.login(&plain);
        assert_eq!(login.username, "deploy");
        assert!(login.password.is_some());
    }

    #[test]
    fn remembered_answers_end_in_one_login() {
        let web = host("web", None, Settings::default());
        let data = Data {
            hosts: vec![web.clone()],
            ..Data::default()
        };
        let answer = |wanted, answer| Remembered {
            host: web.id,
            wanted,
            answer: Secret::new(answer),
        };
        let (hosts, identities, keys) = remember(
            &data,
            vec![
                answer(Wanted::Username, "root"),
                answer(Wanted::Password, "secret"),
            ],
        );
        assert!(keys.is_empty());
        assert_eq!((hosts.len(), identities.len()), (1, 1));
        assert_eq!(hosts[0].settings.identity, Some(identities[0].id));
        assert_eq!(identities[0].username, "root");
        assert!(identities[0].password.is_some());
    }

    #[test]
    fn addresses_are_not_patterns() {
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
        let known = KnownHost {
            id: KnownHostId::new(),
            address: "*".into(),
            port: 22,
            key: key.into(),
        };
        let trusted = Trusted::new(&[known]);
        let endpoint = |host: &str| Endpoint {
            host: host.into(),
            port: 22,
        };
        assert!(trusted.entries(&endpoint("example.org")).is_empty());
        trusted.replace(&endpoint("Example.org"), key);
        assert_eq!(trusted.entries(&endpoint("example.org")).len(), 1);
    }

    #[test]
    fn commands_are_split_at_spaces_outside_of_quotes() {
        assert_eq!(
            split_command(r#""C:\Program Files\nc.exe"  -x '' %h  %p"#),
            [r"C:\Program Files\nc.exe", "-x", "", "%h", "%p"]
        );
        assert!(split_command("  ").is_empty());
    }
}
