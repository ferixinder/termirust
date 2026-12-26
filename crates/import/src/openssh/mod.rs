//! Reads the config and the known hosts of the OpenSSH client.

mod config;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use termirust_vault::{
    ForwardKind, Host, HostId, Identity, IdentityId, KeyId, Proxy, ProxyId, ProxyKind, Settings,
};

use crate::common::{
    KeyFiles, forward, known_host, parse_port, public_key, read_certificate, read_file, uuid,
};
use crate::{Error, Import};
use config::{Config, Directive, MAX_HOSTS, expand_home};

const MAX_KNOWN_HOSTS_FILE: usize = 4 * 1024 * 1024;
const MAX_KNOWN_HOSTS: usize = 50_000;
/// `Host *` can give every host the same forwards.
const MAX_FORWARDS: usize = 100_000;
const MAX_JUMPS: usize = 16;
/// The longest name DNS allows. Tokens could make names longer from hop to hop.
const MAX_JUMP_NAME: usize = 255;

/// Where OpenSSH keeps its files.
#[derive(Clone, Debug)]
pub struct Locations {
    pub config: PathBuf,
    pub known_hosts: PathBuf,
    pub home: PathBuf,
}

/// The default locations, if at least one of the files exists.
pub fn find() -> Option<Locations> {
    let home = std::env::home_dir()?;
    let locations = Locations {
        config: home.join(".ssh/config"),
        known_hosts: home.join(".ssh/known_hosts"),
        home,
    };
    (locations.config.is_file() || locations.known_hosts.is_file()).then_some(locations)
}

/// Reads everything that can be imported and changes nothing. One of the two files may be
/// missing. `home` is what `~` stands for in the config.
pub fn read(config: &Path, known_hosts: &Path, home: &Path) -> Result<Import, Error> {
    let config = Config::read(config, home)?;
    let known_hosts = read_file(known_hosts, MAX_KNOWN_HOSTS_FILE)?;
    if config.is_none() && known_hosts.is_none() {
        return Err(Error::NotFound);
    }
    let mut out = match config {
        Some(config) => convert(&config, home)?,
        None => Import::default(),
    };
    if let Some(bytes) = known_hosts {
        read_known_hosts(&String::from_utf8_lossy(&bytes), &mut out)?;
    }
    Ok(out)
}

fn read_known_hosts(text: &str, out: &mut Import) -> Result<(), Error> {
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('@') {
            out.skipped.known_hosts += 1;
            continue;
        }
        let mut fields = line.split_whitespace();
        let (names, kind, data) = (fields.next(), fields.next(), fields.next());
        let key = kind.zip(data);
        let key = key.and_then(|(kind, data)| public_key(kind, data));
        let (Some(names), Some(key)) = (names, key) else {
            out.skipped.unreadable += 1;
            continue;
        };
        for name in names.split(',').filter(|name| !name.is_empty()) {
            if name.contains(['|', '*', '?', '!']) {
                out.skipped.known_hosts += 1;
                continue;
            }
            let (address, port) = match name.strip_prefix('[') {
                None => (name, Some(22)),
                Some(rest) => match rest.split_once("]:") {
                    Some((address, port)) => (address, parse_port(port)),
                    None => (rest, None),
                },
            };
            let Some(port) = port else {
                out.skipped.unreadable += 1;
                continue;
            };
            if out.known_hosts.len() >= MAX_KNOWN_HOSTS {
                return Err(Error::TooLarge);
            }
            out.known_hosts.push(known_host(address, port, key.clone()));
        }
    }
    Ok(())
}

/// A name to connect to, with what a `ProxyJump` says about it in addition to the config.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Target {
    name: String,
    user: Option<String>,
    port: Option<u16>,
}

impl Target {
    /// Reads `[user@]host[:port]`, also as an `ssh://` address.
    fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = match text.strip_prefix("ssh://") {
            Some(rest) => rest.trim_end_matches('/'),
            None => text,
        };
        let (user, rest) = match text.rsplit_once('@') {
            Some((user, rest)) => (Some(user.to_owned()), rest),
            None => (None, text),
        };
        let (name, port) = match rest.strip_prefix('[') {
            Some(rest) => {
                let (name, port) = rest.split_once(']')?;
                (name, port.strip_prefix(':'))
            }
            // More than one colon is an IPv6 address.
            None => match rest.split_once(':') {
                Some((name, port)) if !port.contains(':') => (name, Some(port)),
                _ => (rest, None),
            },
        };
        if name.is_empty()
            || name.len() > MAX_JUMP_NAME
            || name.contains(char::is_whitespace)
            || user.as_ref().is_some_and(String::is_empty)
        {
            return None;
        }
        let port = match port {
            Some(port) => Some(parse_port(port)?),
            None => None,
        };
        Some(Self {
            name: name.into(),
            user,
            port,
        })
    }

    fn label(&self) -> String {
        let user = self.user.iter().map(|user| format!("{user}@"));
        let port = self.port.iter().map(|port| format!(":{port}"));
        user.chain([self.name.clone()]).chain(port).collect()
    }

    fn id(&self) -> HostId {
        HostId::from_uuid(uuid("ssh host", &[&self.label()]))
    }
}

/// The settings that apply to one target. The first value of a keyword counts.
struct Resolved<'a> {
    name: String,
    directives: Vec<&'a Directive>,
    address: String,
    user: Option<String>,
    port: Option<u16>,
}

impl<'a> Resolved<'a> {
    fn new(config: &'a Config, target: &Target) -> Self {
        let mut resolved = Self {
            name: target.name.clone(),
            directives: config.directives(&target.name),
            address: target.name.clone(),
            user: target.user.clone(),
            port: target.port,
        };
        if let Some(address) = resolved.first(&["hostname"])
            && let Some(address) = expand(&address.args[0], &[('h', &target.name)])
        {
            resolved.address = address;
        }
        if resolved.user.is_none() {
            let user = resolved.first(&["user"]);
            resolved.user = user.map(|user| user.args[0].clone());
        }
        if resolved.port.is_none() {
            let port = resolved.first(&["port"]);
            resolved.port = port.and_then(|port| parse_port(&port.args[0]));
        }
        resolved
    }

    fn all(&self, keyword: &str) -> impl Iterator<Item = &'a Directive> {
        let all = self.directives.iter().copied();
        all.filter(move |directive| directive.keyword == keyword)
    }

    fn first(&self, keywords: &[&str]) -> Option<&'a Directive> {
        let mut all = self.directives.iter().copied();
        all.find(|directive| keywords.contains(&directive.keyword))
    }

    /// Replaces the `%` tokens that describe the host and the user's folder.
    fn expand(&self, text: &str, home: &Path) -> Option<String> {
        let (home, port) = (home.to_string_lossy(), self.port.unwrap_or(22).to_string());
        let mut tokens = vec![
            ('d', &*home),
            ('h', &self.address),
            ('n', &self.name),
            ('p', &port),
        ];
        tokens.extend(self.user.as_ref().map(|user| ('r', &**user)));
        expand(text, &tokens)
    }

    fn path(&self, text: &str, home: &Path) -> Option<PathBuf> {
        Some(home.join(expand_home(&self.expand(text, home)?, home)))
    }
}

/// Replaces `%` tokens. Returns `None` if there are others.
fn expand(text: &str, tokens: &[(char, &str)]) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '%' => out.push('%'),
            token => out.push_str(tokens.iter().find(|(name, _)| *name == token)?.1),
        }
    }
    Some(out)
}

struct Converter<'a> {
    config: &'a Config,
    home: &'a Path,
    out: Import,
    keys: KeyFiles,
    /// All hosts to import. Jump hosts that are not listed get added on the way.
    targets: Vec<Target>,
    known: HashSet<Target>,
    /// Remembers the results of the function with this name.
    direct_jumps: HashMap<Target, Vec<Target>>,
    proxies: HashSet<ProxyId>,
    /// Lines that could not be used. Each one counts once, however many hosts it applies to.
    bad: HashSet<usize>,
}

fn convert(config: &Config, home: &Path) -> Result<Import, Error> {
    let target = |name: &String| Target {
        name: name.clone(),
        user: None,
        port: None,
    };
    let targets: Vec<_> = config.names.iter().map(target).collect();
    let mut converter = Converter {
        config,
        home,
        out: Import::default(),
        keys: KeyFiles::default(),
        known: targets.iter().cloned().collect(),
        targets,
        direct_jumps: HashMap::new(),
        proxies: HashSet::new(),
        bad: HashSet::new(),
    };
    let mut next = 0;
    while let Some(target) = converter.targets.get(next).cloned() {
        // OpenSSH opens no forwards on the way to another host.
        let with_forwards = next < config.names.len();
        converter.host(&target, with_forwards)?;
        next += 1;
    }
    let mut out = converter.out;
    out.keys = converter.keys.keys;
    out.skipped.unreadable = config.unreadable + converter.bad.len();
    out.skipped.match_blocks = config.match_blocks;
    Ok(out)
}

impl Converter<'_> {
    /// The value of a directive. Remembers the line if its value cannot be used.
    fn parse<T>(
        &mut self,
        directive: Option<&Directive>,
        parse: impl FnOnce(&Directive) -> Option<T>,
    ) -> Option<T> {
        let directive = directive?;
        let value = parse(directive);
        if value.is_none() {
            self.bad.insert(directive.index);
        }
        value
    }

    fn host(&mut self, target: &Target, with_forwards: bool) -> Result<(), Error> {
        let resolved = Resolved::new(self.config, target);
        let id = target.id();
        // `Resolved` leaves these out silently if they are wrong.
        self.parse(resolved.first(&["hostname"]), |d| {
            expand(&d.args[0], &[('h', "")])
        });
        self.parse(resolved.first(&["port"]), |d| parse_port(&d.args[0]));

        let key = self.key(&resolved)?;
        let identity = (resolved.user.is_some() || key.is_some()).then(|| Identity {
            id: IdentityId::from_uuid(uuid("ssh login", &[&target.label()])),
            label: String::new(),
            username: resolved.user.clone().unwrap_or_default(),
            password: None,
            key,
        });
        let agent_forwarding = self.parse(resolved.first(&["forwardagent"]), |d| {
            match &*d.args[0].to_ascii_lowercase() {
                "yes" | "true" => Some(true),
                "no" | "false" => Some(false),
                // The path of a particular agent.
                _ => None,
            }
        });
        let keepalive_seconds = self.parse(resolved.first(&["serveraliveinterval"]), |d| {
            seconds(&d.args[0])
        });
        let environment = self.parse(resolved.first(&["setenv"]), |d| variables(&d.args));
        let proxy = self.proxy(&resolved);
        let jumps = self.jumps(target);
        for jump in &jumps {
            if self.known.insert(jump.clone()) {
                if self.targets.len() >= MAX_HOSTS {
                    return Err(Error::TooLarge);
                }
                self.targets.push(jump.clone());
            }
        }

        let label = target.label();
        self.out.hosts.push(Host {
            id,
            label: if label == resolved.address {
                String::new()
            } else {
                label
            },
            address: resolved.address.clone(),
            group: None,
            tags: Vec::new(),
            notes: String::new(),
            settings: Settings {
                port: resolved.port,
                identity: identity.as_ref().map(|identity| identity.id),
                proxy,
                jump_hosts: (!jumps.is_empty()).then(|| jumps.iter().map(Target::id).collect()),
                agent_forwarding,
                keepalive_seconds,
                environment: environment.unwrap_or_default(),
                ..Settings::default()
            },
        });
        self.out.identities.extend(identity);
        if with_forwards {
            self.forwards(&resolved, id)?;
        }
        Ok(())
    }

    /// The first key file that can be used.
    fn key(&mut self, resolved: &Resolved) -> Result<Option<KeyId>, Error> {
        let home = self.home;
        let is_none = |d: &Directive| d.args[0].eq_ignore_ascii_case("none");
        let certificate = resolved.first(&["certificatefile"]);
        let certificate = self.parse(certificate.filter(|d| !is_none(d)), |d| {
            let path = resolved.path(&d.args[0], home)?;
            read_certificate(&path).map(|_| path)
        });
        for file in resolved.all("identityfile") {
            if is_none(file) {
                break;
            }
            let key = match resolved.path(&file.args[0], home) {
                Some(path) => self.keys.load(&path, certificate.as_deref())?,
                None => None,
            };
            if key.is_some() {
                return Ok(key);
            }
            self.bad.insert(file.index);
        }
        Ok(None)
    }

    fn proxy(&mut self, resolved: &Resolved) -> Option<ProxyId> {
        // Of these two OpenSSH only uses the one that comes first.
        let command = resolved
            .first(&["proxyjump", "proxycommand"])
            .filter(|d| d.keyword == "proxycommand")
            .map(|d| &*d.args[0])
            .filter(|command| !command.eq_ignore_ascii_case("none"))?;
        // The vault knows `%h` and `%p` only.
        let mut command = replace_token(command, "%n", &resolved.name);
        if let Some(user) = &resolved.user {
            command = replace_token(&command, "%r", user);
        }
        let id = ProxyId::from_uuid(uuid("ssh proxy command", &[&command]));
        if self.proxies.insert(id) {
            self.out.proxies.push(Proxy {
                id,
                label: String::new(),
                kind: ProxyKind::Command,
                address: String::new(),
                port: 0,
                command,
                username: String::new(),
                password: None,
            });
        }
        Some(id)
    }

    /// All hosts on the way, first hop first. OpenSSH also follows the jumps in the settings
    /// of the first hop, while the vault wants a complete list.
    fn jumps(&mut self, target: &Target) -> Vec<Target> {
        let mut chain = self.direct_jumps(target);
        chain.retain(|jump| jump != target);
        let mut followed = HashSet::new();
        while let Some(first) = chain.first().cloned()
            && chain.len() < MAX_JUMPS
            && followed.insert(first.clone())
        {
            let mut outer = self.direct_jumps(&first);
            // `Host *` often applies to the jump hosts as well.
            outer.retain(|jump| jump != target && !chain.contains(jump));
            outer.append(&mut chain);
            chain = outer;
        }
        chain
    }

    /// The hosts of the `ProxyJump` line for a target.
    fn direct_jumps(&mut self, target: &Target) -> Vec<Target> {
        if let Some(jumps) = self.direct_jumps.get(target) {
            return jumps.clone();
        }
        let resolved = Resolved::new(self.config, target);
        let home = self.home;
        let jump = resolved
            .first(&["proxyjump", "proxycommand"])
            .filter(|d| d.keyword == "proxyjump" && !d.args[0].eq_ignore_ascii_case("none"));
        let jumps = self.parse(jump, |d| {
            let list = resolved.expand(&d.args[0], home)?;
            let jumps: Vec<_> = list.split(',').map(Target::parse).collect::<Option<_>>()?;
            (jumps.len() <= MAX_JUMPS).then_some(jumps)
        });
        // `user@host` is simply the listed host if that has the same user anyway.
        let simplify = |jump: Target| {
            let plain = Target {
                name: jump.name.clone(),
                user: None,
                port: None,
            };
            if jump == plain {
                return plain;
            }
            let a = Resolved::new(self.config, &jump);
            let b = Resolved::new(self.config, &plain);
            if a.user == b.user && a.port.unwrap_or(22) == b.port.unwrap_or(22) {
                plain
            } else {
                jump
            }
        };
        let jumps: Vec<_> = jumps.into_iter().flatten().map(simplify).collect();
        self.direct_jumps.insert(target.clone(), jumps.clone());
        jumps
    }

    fn forwards(&mut self, resolved: &Resolved, host: HostId) -> Result<(), Error> {
        for (keyword, kind) in [
            ("localforward", ForwardKind::Local),
            ("remoteforward", ForwardKind::Remote),
            ("dynamicforward", ForwardKind::Dynamic),
        ] {
            for directive in resolved.all(keyword) {
                let forward = self.parse(Some(directive), |d| {
                    let target = d.args.get(1).map_or("", String::as_str);
                    forward(host, kind, &d.args[0], target)
                });
                self.out.forwards.extend(forward);
                if self.out.forwards.len() > MAX_FORWARDS {
                    return Err(Error::TooLarge);
                }
            }
        }
        Ok(())
    }
}

/// Reads `NAME=value` words. The first value of a name counts.
fn variables(args: &[String]) -> Option<Vec<(String, String)>> {
    let mut names = HashSet::new();
    let mut variables = Vec::new();
    for arg in args {
        let (name, value) = arg.split_once('=').filter(|(name, _)| !name.is_empty())?;
        if names.insert(name) {
            variables.push((name.to_owned(), value.to_owned()));
        }
    }
    Some(variables)
}

/// Puts a value into a command. The token stays, and the command will be refused when it is
/// used, if the value contains anything that could have a meaning for a shell.
fn replace_token(command: &str, token: &str, value: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    if value.is_empty() || value.starts_with('-') || !value.chars().all(is_plain) {
        return command.to_owned();
    }
    let mut out = String::with_capacity(command.len());
    let mut rest = command;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        // One token at a time, so that the `%n` in `%%n` is left alone.
        let next = rest[start + 1..].chars().next().map_or(0, char::len_utf8);
        let (found, after) = rest[start..].split_at(1 + next);
        out.push_str(if found == token { value } else { found });
        rest = after;
    }
    out + rest
}

/// Reads a time such as `30`, `5m` or `1h30m`.
fn seconds(text: &str) -> Option<u32> {
    let mut total: u32 = 0;
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest.find(|c: char| !c.is_ascii_digit());
        let (number, unit) = rest.split_at(end.unwrap_or(rest.len()));
        let mut unit = unit.chars();
        let factor = match unit.next() {
            None | Some('s' | 'S') => 1,
            Some('m' | 'M') => 60,
            Some('h' | 'H') => 60 * 60,
            Some('d' | 'D') => 24 * 60 * 60,
            Some('w' | 'W') => 7 * 24 * 60 * 60,
            Some(_) => return None,
        };
        let part = number.parse::<u32>().ok()?.checked_mul(factor)?;
        total = total.checked_add(part)?;
        rest = unit.as_str();
    }
    (!text.is_empty()).then_some(total)
}
