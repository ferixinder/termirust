//! Reads the saved sessions and host keys of PuTTY.

use std::collections::HashMap;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use termirust_vault::{
    FlowControl, Forward, ForwardKind, Host, HostId, Identity, IdentityId, Parity, Protocol, Proxy,
    ProxyId, ProxyKind, Secret, SerialLine, Settings,
};
use zeroize::Zeroizing;

use crate::common::{
    KeyFiles, forward, is_plain, known_host, parse_port, read_certificate, read_file, uuid,
};
use crate::{Error, Import};

const MAX_SESSION_BYTES: usize = 64 * 1024 * 1024;
const MAX_FORWARDS: usize = 100_000;
const MAX_SESSIONS: usize = 10_000;
const MAX_HOST_KEYS: usize = 50_000;
const MAX_SESSION_FILE: usize = 256 * 1024;
const MAX_HOST_KEY_FILE: usize = 16 * 1024 * 1024;

/// The settings of a session by name. Numbers are decimal. Can contain a proxy password.
type Values = HashMap<String, Zeroizing<String>>;

/// What PuTTY stored, no matter where.
#[derive(Default)]
struct Source {
    /// By their encoded names.
    sessions: Vec<(String, Values)>,
    /// Such as `ssh-ed25519@22:example.org` and `0x12,0x34`.
    host_keys: Vec<(String, String)>,
    unreadable: usize,
}

/// Reads the sessions of this user from the registry. Changes nothing.
#[cfg(windows)]
pub fn read() -> Result<Import, Error> {
    use windows_registry::{CURRENT_USER, Type, Value};

    let text = |value: Value| match value.ty() {
        Type::U32 => u32::try_from(value).ok().map(|number| number.to_string()),
        _ => String::try_from(value).ok(),
    };
    let sessions = CURRENT_USER.open(r"Software\SimonTatham\PuTTY\Sessions");
    let host_keys = CURRENT_USER.open(r"Software\SimonTatham\PuTTY\SshHostKeys");
    if sessions.is_err() && host_keys.is_err() {
        return Err(Error::NotFound);
    }
    let mut source = Source::default();
    let mut remaining = MAX_SESSION_BYTES;
    if let Ok(sessions) = sessions {
        for name in sessions.keys().map_err(std::io::Error::from)? {
            if source.sessions.len() >= MAX_SESSIONS {
                return Err(Error::TooLarge);
            }
            let Ok(session) = sessions.open(&name) else {
                source.unreadable += 1;
                continue;
            };
            remaining = remaining.checked_sub(name.len()).ok_or(Error::TooLarge)?;
            let mut values = Values::new();
            for (key, value) in session.values().map_err(std::io::Error::from)? {
                remaining = remaining
                    .checked_sub(key.len() + value.len())
                    .ok_or(Error::TooLarge)?;
                if let Some(value) = text(value) {
                    values.insert(key, Zeroizing::new(value));
                }
            }
            source.sessions.push((name, values));
        }
    }
    if let Ok(host_keys) = host_keys {
        let mut remaining = MAX_HOST_KEY_FILE;
        for (name, value) in host_keys.values().map_err(std::io::Error::from)? {
            if source.host_keys.len() >= MAX_HOST_KEYS {
                return Err(Error::TooLarge);
            }
            remaining = remaining
                .checked_sub(name.len() + value.len())
                .ok_or(Error::TooLarge)?;
            match text(value) {
                Some(value) => source.host_keys.push((decode(&name), value)),
                None => source.unreadable += 1,
            }
        }
    }
    convert(source)
}

/// Reads the sessions of this user. Changes nothing.
#[cfg(unix)]
pub fn read() -> Result<Import, Error> {
    let home = std::env::home_dir().ok_or(Error::NotFound)?;
    let dirs = [home.join(".putty"), home.join(".config/putty")];
    let dir = dirs.iter().find(|dir| dir.is_dir());
    read_dir(dir.ok_or(Error::NotFound)?)
}

/// Reads a folder such as `~/.putty`, where PuTTY keeps everything on Unix.
pub fn read_dir(dir: &Path) -> Result<Import, Error> {
    read_folder(dir, MAX_SESSION_BYTES)
}

fn read_folder(dir: &Path, mut remaining: usize) -> Result<Import, Error> {
    let sessions = std::fs::read_dir(dir.join("sessions"));
    let host_keys = read_file(&dir.join("sshhostkeys"), MAX_HOST_KEY_FILE)?;
    if sessions.is_err() && host_keys.is_none() {
        return Err(Error::NotFound);
    }
    let mut source = Source::default();
    for entry in sessions.into_iter().flatten().flatten() {
        if source.sessions.len() >= MAX_SESSIONS {
            return Err(Error::TooLarge);
        }
        let bytes = match read_file(&entry.path(), MAX_SESSION_FILE) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(_) => {
                source.unreadable += 1;
                continue;
            }
        };
        remaining = remaining.checked_sub(bytes.len()).ok_or(Error::TooLarge)?;
        let text = Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());
        let values = text
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(name, value)| (name.to_owned(), Zeroizing::new(value.to_owned())))
            .collect();
        let name = entry.file_name().to_string_lossy().into_owned();
        source.sessions.push((name, values));
    }
    if let Some(bytes) = host_keys {
        for line in String::from_utf8_lossy(&bytes).lines() {
            if source.host_keys.len() >= MAX_HOST_KEYS {
                return Err(Error::TooLarge);
            }
            match line.split_once(' ') {
                Some((name, key)) => source.host_keys.push((name.into(), key.into())),
                None => source.unreadable += 1,
            }
        }
    }
    convert(source)
}

fn convert(source: Source) -> Result<Import, Error> {
    let mut out = Import::default();
    out.skipped.unreadable = source.unreadable;
    let mut keys = KeyFiles::default();
    let mut sessions = source.sessions;
    sessions.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, values) in &sessions {
        let session = Session { name, values };
        // Not a session, but what new ones start with.
        if name == "Default%20Settings" && session.text("HostName").is_empty() {
            continue;
        }
        match session.text("Protocol") {
            "ssh" | "" => session.convert(&mut keys, &mut out)?,
            "telnet" => session.convert_telnet(&mut out),
            "serial" => session.convert_serial(&mut out),
            _ => out.skipped.other_protocols += 1,
        }
    }
    out.keys = keys.keys;

    for (name, value) in &source.host_keys {
        let parts = name.split_once('@').and_then(|(kind, rest)| {
            let (port, address) = rest.split_once(':')?;
            Some((kind, parse_port(port)?, address))
        });
        match parts {
            // Outdated kinds, and Ed448, which hardly any server has.
            Some(("rsa" | "dss" | "ssh-ed448", ..)) => out.skipped.known_hosts += 1,
            Some((kind, port, address)) if !address.is_empty() => match host_key(kind, value) {
                Some(key) => out.known_hosts.push(known_host(address, port, key)),
                None => out.skipped.unreadable += 1,
            },
            _ => out.skipped.unreadable += 1,
        }
    }
    Ok(out)
}

/// PuTTY ignores a port in an address. Several colons are an IPv6 address.
fn plain_address(address: &str) -> &str {
    match address.split_once(':') {
        Some((host, port)) if !port.contains(':') => host,
        _ => address.trim_start_matches('[').trim_end_matches(']'),
    }
}

struct Session<'a> {
    /// Still encoded.
    name: &'a str,
    values: &'a Values,
}

impl Session<'_> {
    fn text(&self, name: &str) -> &str {
        self.values.get(name).map_or("", |value| value.trim())
    }

    fn number(&self, name: &str) -> u32 {
        self.text(name).parse().unwrap_or(0)
    }

    /// The path of a file. PuTTY always stores complete ones.
    fn path(&self, name: &str) -> Option<&Path> {
        Some(Path::new(self.text(name))).filter(|path| path.is_absolute())
    }

    fn convert(&self, keys: &mut KeyFiles, out: &mut Import) -> Result<(), Error> {
        let (user, address) = match self.text("HostName").rsplit_once('@') {
            Some(parts) => parts,
            None => (self.text("UserName"), self.text("HostName")),
        };
        let address = plain_address(address);
        if address.is_empty() {
            out.skipped.unreadable += 1;
            return Ok(());
        }
        let has_proxy = self.has_proxy();
        let proxy = if has_proxy { self.proxy() } else { None };
        if has_proxy && proxy.is_none() {
            out.skipped.unsupported_proxies += 1;
            return Ok(());
        }
        let mut host = self.host(address, Protocol::Ssh, parse_port(self.text("PortNumber")));
        let id = host.id;

        let mut key = None;
        if !self.text("PublicKeyFile").is_empty() {
            let certificate = self.path("DetachedCertificate");
            let certificate = certificate.filter(|path| read_certificate(path).is_some());
            if certificate.is_none() && !self.text("DetachedCertificate").is_empty() {
                out.skipped.unreadable += 1;
            }
            if let Some(file) = self.path("PublicKeyFile") {
                key = keys.load(file, certificate)?;
            }
            out.skipped.unreadable += usize::from(key.is_none());
        }
        let identity = (!user.is_empty() || key.is_some()).then(|| Identity {
            id: IdentityId::from_uuid(uuid("putty login", &[self.name])),
            label: String::new(),
            username: user.into(),
            password: None,
            key,
        });

        for (listen, target) in pairs(
            self.text("PortForwardings"),
            MAX_FORWARDS - out.forwards.len(),
        )? {
            match self.forward(id, &listen, &target) {
                Some(forward) => out.forwards.push(forward),
                None => out.skipped.unreadable += 1,
            }
        }
        // Older versions counted in minutes.
        let minutes = self.number("PingInterval");
        let keepalive = minutes
            .saturating_mul(60)
            .saturating_add(self.number("PingIntervalSecs"));

        let settings = &mut host.settings;
        settings.identity = identity.as_ref().map(|identity| identity.id);
        settings.proxy = proxy.as_ref().map(|proxy| proxy.id);
        // 0 is also the value of sessions where nobody touched the setting.
        settings.agent_forwarding = (self.number("AgentFwd") != 0).then_some(true);
        settings.keepalive_seconds = (keepalive != 0).then_some(keepalive);
        out.hosts.push(host);
        out.identities.extend(identity);
        out.proxies.extend(proxy);
        Ok(())
    }

    fn has_proxy(&self) -> bool {
        match self.text("ProxyMethod") {
            // Very old versions had another setting, which is not converted.
            "" => !matches!(self.text("ProxyType"), "" | "0"),
            method => method != "0",
        }
    }

    fn convert_telnet(&self, out: &mut Import) {
        let address = plain_address(self.text("HostName"));
        if address.is_empty() {
            out.skipped.unreadable += 1;
        } else if self.has_proxy() {
            out.skipped.unsupported_proxies += 1;
        } else {
            let port = parse_port(self.text("PortNumber"));
            out.hosts.push(self.host(address, Protocol::Telnet, port));
        }
    }

    fn convert_serial(&self, out: &mut Import) {
        let setting = |name| match self.text(name) {
            "" => None,
            text => Some(text.parse::<u32>().ok()),
        };
        let line = (|| {
            Some(SerialLine {
                baud: setting("SerialSpeed").unwrap_or(Some(9600))?,
                data_bits: match setting("SerialDataBits").unwrap_or(Some(8))? {
                    bits @ 5..=8 => bits as u8,
                    _ => return None,
                },
                parity: match setting("SerialParity").unwrap_or(Some(0))? {
                    0 => Parity::None,
                    1 => Parity::Odd,
                    2 => Parity::Even,
                    _ => return None,
                },
                // Counted in halves.
                stop_bits: match setting("SerialStopHalfbits").unwrap_or(Some(2))? {
                    2 => 1,
                    4 => 2,
                    _ => return None,
                },
                flow_control: match setting("SerialFlowControl").unwrap_or(Some(1))? {
                    0 => FlowControl::None,
                    1 => FlowControl::Software,
                    2 => FlowControl::Hardware,
                    _ => return None,
                },
            })
        })();
        let path = self.text("SerialLine");
        match line.filter(|_| !path.is_empty()) {
            Some(line) => out
                .hosts
                .push(self.host(path, Protocol::Serial(line), None)),
            None => out.skipped.unreadable += 1,
        }
    }

    fn host(&self, address: &str, protocol: Protocol, port: Option<u16>) -> Host {
        let label = decode(self.name);
        Host {
            id: HostId::from_uuid(uuid("putty host", &[self.name])),
            label: if label == address {
                String::new()
            } else {
                label
            },
            address: address.into(),
            protocol,
            group: None,
            tags: Vec::new(),
            notes: String::new(),
            settings: Settings {
                port,
                ..Settings::default()
            },
        }
    }

    /// Returns `None` for kinds of proxies the vault does not have.
    fn proxy(&self) -> Option<Proxy> {
        let kind = match self.text("ProxyMethod") {
            "2" => ProxyKind::Socks5,
            "3" => ProxyKind::Http,
            "5" => ProxyKind::Command,
            _ => return None,
        };
        let mut proxy = Proxy {
            id: ProxyId::from_uuid(uuid("putty proxy", &[self.name])),
            label: String::new(),
            kind,
            address: String::new(),
            port: 0,
            command: String::new(),
            username: String::new(),
            password: None,
        };
        if kind == ProxyKind::Command {
            proxy.command = self.proxy_command()?;
            return Some(proxy);
        }
        proxy.address = self.text("ProxyHost").into();
        proxy.port = parse_port(self.text("ProxyPort"))?;
        proxy.username = self.text("ProxyUsername").into();
        // Not trimmed: spaces can be part of a password.
        let password = self.values.get("ProxyPassword");
        let password = password.filter(|password| !password.is_empty());
        proxy.password = password.map(|password| Secret::new(password.as_str()));
        let is_valid = !proxy.address.is_empty() && !proxy.address.contains(char::is_whitespace);
        is_valid.then_some(proxy)
    }

    /// Rewrites PuTTY's placeholders and escapes. Returns `None` for a command that needs the
    /// password, special characters or values that could have a meaning for a shell.
    fn proxy_command(&self) -> Option<String> {
        let mut rest = self.text("ProxyTelnetCommand");
        if rest.is_empty() {
            return None;
        }
        let plain = |name| Some(self.text(name)).filter(|value| is_plain(value));
        let known = [
            ("%host", Some("%h")),
            ("%port", Some("%p")),
            ("%proxyhost", plain("ProxyHost")),
            ("%proxyport", plain("ProxyPort")),
            ("%user", plain("ProxyUsername")),
            ("%%", Some("%%")),
            ("\\%", Some("%%")),
            ("\\\\", Some("\\")),
            ("%", Some("%%")),
        ];
        let unsupported = ["%pass", "\\n", "\\r", "\\t", "\\x"];
        let mut out = String::new();
        while let Some(c) = rest.chars().next() {
            let starts_with = |name: &str| {
                let start = rest.get(..name.len());
                start.is_some_and(|start| start.eq_ignore_ascii_case(name))
            };
            if unsupported.iter().any(|name| starts_with(name)) {
                return None;
            }
            let len = match known.iter().find(|(name, _)| starts_with(name)) {
                Some((name, value)) => {
                    out.push_str((*value)?);
                    name.len()
                }
                None => {
                    out.push(c);
                    c.len_utf8()
                }
            };
            rest = &rest[len..];
        }
        Some(out)
    }

    /// `listen` is such as `L8080` or `4Rlocalhost:80`.
    fn forward(&self, host: HostId, listen: &str, target: &str) -> Option<Forward> {
        // Restricts the forward to IPv4 or IPv6.
        let listen = listen.strip_prefix(['4', '6']).unwrap_or(listen);
        let (kind, accept_all) = match listen.chars().next()? {
            'L' if target == "D" => (ForwardKind::Dynamic, "LocalPortAcceptAll"),
            'L' => (ForwardKind::Local, "LocalPortAcceptAll"),
            'D' => (ForwardKind::Dynamic, "LocalPortAcceptAll"),
            'R' => (ForwardKind::Remote, "RemotePortAcceptAll"),
            _ => return None,
        };
        let listen = &listen[1..];
        if self.number(accept_all) != 0 && !listen.contains(':') {
            return forward(host, kind, &format!("*:{listen}"), target);
        }
        forward(host, kind, listen, target)
    }
}

/// Splits `name=value,name=value`, where a backslash protects the next character.
fn pairs(text: &str, limit: usize) -> Result<Vec<(String, String)>, Error> {
    let mut out = Vec::new();
    let mut push = |pair: (String, String)| {
        if !pair.0.is_empty() {
            if out.len() == limit {
                return Err(Error::TooLarge);
            }
            out.push(pair);
        }
        Ok(())
    };
    let mut pair = (String::new(), String::new());
    let mut in_value = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        let part = if in_value { &mut pair.1 } else { &mut pair.0 };
        match c {
            '\\' => part.extend(chars.next()),
            '=' if !in_value => in_value = true,
            ',' => {
                push(std::mem::take(&mut pair))?;
                in_value = false;
            }
            c => part.push(c),
        }
    }
    push(pair)?;
    Ok(out)
}

/// Decodes `%20` and the like in names.
fn decode(name: &str) -> String {
    let mut out = Vec::with_capacity(name.len());
    let mut rest = name.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        let code = after.get(..2).filter(|_| byte == b'%').and_then(hex);
        if let Some(code) = code {
            out.extend(code);
            rest = &after[2..];
        } else {
            out.push(byte);
            rest = after;
        }
    }
    // Windows versions use the code page of the system, which is often close to Latin-1.
    String::from_utf8(out).unwrap_or_else(|err| {
        err.as_bytes()
            .iter()
            .map(|&byte| char::from(byte))
            .collect()
    })
}

/// Decodes hexadecimal digits. An odd number of them gets a zero in front.
fn hex(digits: &[u8]) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16).map(|digit| digit as u8);
    let (first, pairs) = digits.as_rchunks::<2>();
    let pairs = pairs.iter();
    let pairs = pairs.map(|&[high, low]| Some(digit(high)? << 4 | digit(low)?));
    let first = first.iter().map(|&byte| digit(byte));
    first.chain(pairs).collect()
}

/// Turns the numbers PuTTY stores into a key in OpenSSH's one-line format.
fn host_key(kind: &str, value: &str) -> Option<String> {
    // Enough for RSA with 16384 bits.
    if value.len() > 4200 {
        return None;
    }
    // Without leading zeros.
    let number = |text: &str| {
        let digits = text
            .strip_prefix("0x")
            .filter(|digits| !digits.is_empty())?;
        hex(digits.trim_start_matches('0').as_bytes())
    };
    let padded = |number: Vec<u8>, len: usize| {
        let missing = len.checked_sub(number.len())?;
        Some([vec![0; missing], number].concat())
    };
    let (rest, last) = value.trim().rsplit_once(',')?;
    let last = number(last)?;

    let (name, fields) = match kind {
        "rsa2" => {
            let signed = |mut number: Vec<u8>| {
                // A set first bit would make it negative.
                if number.first()? & 0x80 != 0 {
                    number.insert(0, 0);
                }
                Some(number)
            };
            ("ssh-rsa", vec![signed(number(rest)?)?, signed(last)?])
        }
        "ssh-ed25519" => {
            let x = number(rest)?;
            let mut key = padded(last, 32)?;
            key.reverse();
            if key[31] & 0x80 != 0 {
                return None;
            }
            key[31] |= (x.last().unwrap_or(&0) & 1) << 7;
            (kind, vec![key])
        }
        _ => {
            let curve = kind.strip_prefix("ecdsa-sha2-")?;
            let len = match curve {
                "nistp256" => 32,
                "nistp384" => 48,
                "nistp521" => 66,
                _ => return None,
            };
            let x = rest.strip_prefix(curve)?.strip_prefix(',')?;
            let point = [vec![4], padded(number(x)?, len)?, padded(last, len)?].concat();
            (kind, vec![curve.into(), point])
        }
    };
    let mut blob = Vec::new();
    for field in [vec![name.into()], fields].concat() {
        blob.extend_from_slice(&u32::try_from(field.len()).ok()?.to_be_bytes());
        blob.extend_from_slice(&field);
    }
    Some(format!("{name} {}", STANDARD.encode(blob)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::testing::HOST_KEY;

    fn session(name: &str, values: &[(&str, &str)]) -> (String, Values) {
        let value = |(name, value): &(&str, &str)| {
            let value = Zeroizing::new((*value).to_owned());
            ((*name).to_owned(), value)
        };
        (name.into(), values.iter().map(value).collect())
    }

    fn import(sessions: Vec<(String, Values)>) -> Import {
        let source = Source {
            sessions,
            ..Source::default()
        };
        convert(source).expect("imports")
    }

    #[test]
    fn session_bytes_and_forward_counts_are_bounded() {
        let dir = tempfile::tempdir().expect("dir");
        let sessions = dir.path().join("sessions");
        std::fs::create_dir(&sessions).expect("directory");
        for name in ["a", "b"] {
            std::fs::write(sessions.join(name), "HostName=x").expect("session");
        }
        assert!(read_folder(dir.path(), 20).is_ok());
        assert!(matches!(read_folder(dir.path(), 19), Err(Error::TooLarge)));
        let forwards = "D1=,".repeat(MAX_FORWARDS + 1);
        let source = Source {
            sessions: vec![session(
                "web",
                &[("HostName", "x"), ("PortForwardings", &forwards)],
            )],
            ..Source::default()
        };
        assert!(matches!(convert(source), Err(Error::TooLarge)));
    }

    #[test]
    fn sessions() {
        let forwards = r"L8080=db:80,4R\:\:1:1=a:2,D1081=,L1082=D,Lx=y";
        let import = import(vec![
            session("Default%20Settings", &[("Protocol", "ssh")]),
            session("empty", &[("Protocol", "ssh")]),
            session("switch", &[("HostName", "s"), ("Protocol", "telnet")]),
            session("raw", &[("HostName", "s"), ("Protocol", "raw")]),
            session(
                "telnet proxy",
                &[
                    ("HostName", "s"),
                    ("Protocol", "telnet"),
                    ("ProxyMethod", "2"),
                ],
            ),
            session(
                "console",
                &[
                    ("Protocol", "serial"),
                    ("SerialLine", "COM3"),
                    ("SerialSpeed", "115200"),
                    ("SerialParity", "2"),
                    ("SerialStopHalfbits", "4"),
                ],
            ),
            session(
                "mark parity",
                &[
                    ("Protocol", "serial"),
                    ("SerialLine", "COM4"),
                    ("SerialParity", "3"),
                ],
            ),
            session(
                "My%20%C5%9Fey",
                &[
                    ("HostName", "root@web.example"),
                    ("UserName", "ignored"),
                    ("Protocol", "ssh"),
                    ("PortNumber", "2222"),
                    ("AgentFwd", "1"),
                    ("PingInterval", "1"),
                    ("PingIntervalSecs", "5"),
                    ("ProxyMethod", "2"),
                    ("ProxyHost", "proxy"),
                    ("ProxyPort", "1080"),
                    ("ProxyUsername", "me"),
                    ("ProxyPassword", " pw "),
                    ("PortForwardings", forwards),
                ],
            ),
            session("v6", &[("HostName", "2001:db8::1"), ("PortNumber", "22")]),
        ]);
        assert_eq!(import.skipped.unsupported_proxies, 1);
        assert_eq!(import.skipped.other_protocols, 1);
        // The empty session, the last forward and the unknown parity.
        assert_eq!(import.skipped.unreadable, 3);
        let [web, console, switch, v6] = &import.hosts[..] else {
            panic!("hosts");
        };
        assert_eq!((web.name(), &*web.address), ("My şey", "web.example"));
        assert_eq!((v6.name(), &*v6.address), ("v6", "2001:db8::1"));
        assert_eq!(
            (switch.name(), switch.protocol),
            ("switch", Protocol::Telnet)
        );
        assert_eq!((console.name(), &*console.address), ("console", "COM3"));
        let line = SerialLine {
            baud: 115_200,
            data_bits: 8,
            parity: Parity::Even,
            stop_bits: 2,
            flow_control: FlowControl::Software,
        };
        assert_eq!(console.protocol, Protocol::Serial(line));
        assert_eq!(web.settings.port, Some(2222));
        assert_eq!(web.settings.agent_forwarding, Some(true));
        assert_eq!(web.settings.keepalive_seconds, Some(65));
        assert_eq!(v6.settings.keepalive_seconds, None);
        assert_eq!(import.identities.len(), 1);
        assert_eq!(import.identities[0].username, "root");
        let proxy = &import.proxies[0];
        assert_eq!(web.settings.proxy, Some(proxy.id));
        assert_eq!((proxy.kind, proxy.port), (ProxyKind::Socks5, 1080));
        assert_eq!(proxy.password, Some(Secret::new(" pw ")));
        let forwards: Vec<_> = import
            .forwards
            .iter()
            .map(|f| (f.kind, &*f.bind_address, f.bind_port, f.target_port))
            .collect();
        let expected = [
            (ForwardKind::Local, "127.0.0.1", 8080, 80),
            (ForwardKind::Remote, "::1", 1, 2),
            (ForwardKind::Dynamic, "127.0.0.1", 1081, 0),
            (ForwardKind::Dynamic, "127.0.0.1", 1082, 0),
        ];
        assert_eq!(forwards, expected);
    }

    #[test]
    fn proxies() {
        let proxy = |values: &[(&str, &str)]| {
            let mut all = vec![("HostName", "a"), ("ProxyHost", "p.q"), ("ProxyPort", "3")];
            all.extend(values);
            let import = import(vec![session("a", &all)]);
            // Never a host without its proxy.
            assert_eq!(import.hosts.len(), import.proxies.len());
            assert_eq!(import.skipped.unsupported_proxies, 1 - import.hosts.len());
            assert_eq!(import.skipped.unreadable, 0);
            import.proxies.into_iter().next()
        };
        let command = |command| {
            let values = [("ProxyMethod", "5"), ("ProxyTelnetCommand", command)];
            proxy(&values).map(|proxy| proxy.command)
        };
        let converted = command(r"C:\\nc.exe %host %PORT -x %proxyhost:%proxyport 5% ş%%");
        let expected = r"C:\nc.exe %h %p -x p.q:3 5%% ş%%";
        assert_eq!(converted.as_deref(), Some(expected));
        assert_eq!(command("nc %pass"), None);
        assert_eq!(command(r"connect %host\n"), None);
        assert_eq!(command(""), None);
        for unsafe_value in ["", "-x", "a b", "a;b", "$(a)", "%h", "a\"b", "a&b"] {
            for (setting, token) in [
                ("ProxyHost", "%proxyhost"),
                ("ProxyPort", "%proxyport"),
                ("ProxyUsername", "%USER"),
            ] {
                let command = format!("nc {token}");
                let values = [
                    ("ProxyMethod", "5"),
                    ("ProxyTelnetCommand", &*command),
                    (setting, unsafe_value),
                ];
                assert!(proxy(&values).is_none(), "{token} {unsafe_value}");
            }
        }
        let http = proxy(&[("ProxyMethod", "3")]).expect("proxy");
        assert_eq!(http.kind, ProxyKind::Http);
        for other in ["1", "4", "6", "x"] {
            assert!(proxy(&[("ProxyMethod", other)]).is_none());
        }
        assert!(proxy(&[("ProxyType", "1")]).is_none());
        for (setting, wrong) in [
            ("ProxyHost", ""),
            ("ProxyHost", "a b"),
            ("ProxyPort", "0"),
            ("ProxyPort", "x"),
        ] {
            assert!(proxy(&[("ProxyMethod", "2"), (setting, wrong)]).is_none());
        }
    }

    #[test]
    fn folder_with_keys() {
        let dir = tempfile::tempdir().expect("dir");
        assert!(matches!(read_dir(dir.path()), Err(Error::NotFound)));
        let key = "PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: none\r\n";
        let key_file = dir.path().join("key.ppk");
        std::fs::write(&key_file, key).expect("written");
        let sessions = dir.path().join("sessions");
        std::fs::create_dir(&sessions).expect("folder");
        let file = key_file.display();
        for name in ["a", "b%20c"] {
            let text = format!("HostName={name}.example\nProtocol=ssh\nPublicKeyFile={file}\n");
            std::fs::write(sessions.join(name), text).expect("written");
        }
        let text = "HostName=d\nPublicKeyFile=relative.ppk\nRemotePortAcceptAll=1\n\
                    PortForwardings=R80=x:81\n";
        std::fs::write(sessions.join("d"), text).expect("written");
        let host_keys = "ssh-ed25519@2200:h.example 0x0,0x0\nrsa2@22:::1 0x10001,0x80ff\n\
                         dss@22:x 0x1,0x2\nbroken\n";
        std::fs::write(dir.path().join("sshhostkeys"), host_keys).expect("written");

        let import = read_dir(dir.path()).expect("imports");
        let names: Vec<_> = import.hosts.iter().map(Host::name).collect();
        assert_eq!(names, ["a", "b c", "d"]);
        assert_eq!(import.keys.len(), 1);
        assert_eq!(import.keys[0].private.expose(), key);
        let keys: Vec<_> = import.identities.iter().map(|i| i.key).collect();
        assert_eq!(keys, [Some(import.keys[0].id); 2]);
        assert_eq!(import.forwards[0].bind_address, "0.0.0.0");
        let known: Vec<_> = import
            .known_hosts
            .iter()
            .map(|k| (&*k.address, k.port, &*k.key))
            .collect();
        let ed25519 = format!("ssh-ed25519 {HOST_KEY}");
        let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAwCA/w==";
        assert_eq!(known, [("h.example", 2200, &*ed25519), ("::1", 22, rsa)]);
        assert_eq!(import.skipped.known_hosts, 1);
        // The relative key file and the broken host key.
        assert_eq!(import.skipped.unreadable, 2);
    }

    #[test]
    fn host_keys() {
        // Base point of the curve, whose x is even, and the same with an odd x.
        let y = "6666666666666666666666666666666666666666666666666666666666666658";
        let key = |x| host_key("ssh-ed25519", &format!("{x},0x{y}")).expect("key");
        let data = |key: &str| STANDARD.decode(&key["ssh-ed25519 ".len()..]).expect("data");
        assert_eq!(data(&key("0x1a"))[19..], hex_reversed(y)[..]);
        assert_eq!(data(&key("0x1b"))[50], 0x66 | 0x80);
        for (kind, value) in [
            ("rsa2", ""),
            ("rsa2", "0x0,0x0"),
            ("rsa2", "0x1,0xzz"),
            ("ssh-ed25519", "0x1,0x"),
            ("ssh-ed25519", &format!("0x1,0x{}", "f".repeat(64))),
            ("ssh-ed25519", &format!("0x1,0x1{}", "0".repeat(64))),
            ("ecdsa-sha2-nistp256", "nistp384,0x1,0x2"),
            ("ecdsa-sha2-nistp256", "0x1,0x2"),
            ("unknown", "0x1,0x2"),
        ] {
            assert_eq!(host_key(kind, value), None, "{kind} {value}");
        }
        let key = host_key("ecdsa-sha2-nistp256", "nistp256,0x1,0x2").expect("key");
        let data = STANDARD.decode(&key["ecdsa-sha2-nistp256 ".len()..]);
        assert_eq!(data.expect("base64").len(), 4 + 19 + 4 + 8 + 4 + 65);
    }

    fn hex_reversed(digits: &str) -> Vec<u8> {
        let mut bytes = hex(digits.as_bytes()).expect("digits");
        bytes.reverse();
        bytes
    }

    #[test]
    fn names() {
        assert_eq!(decode("a%20b%2Fc"), "a b/c");
        assert_eq!(decode("%FCber"), "über");
        assert_eq!(decode("100%"), "100%");
        assert_eq!(decode("%+1%ş"), "%+1%ş");
    }
}
