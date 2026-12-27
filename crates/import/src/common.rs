//! What the importers of plain files share.

use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use termirust_vault::{
    Forward, ForwardId, ForwardKind, HostId, KeyId, KnownHost, KnownHostId, Secret, SshKey,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{Error, Skipped};

/// Never change this: it gives records the same id on every import.
const NAMESPACE: Uuid = Uuid::from_u128(0x0f2b_71c4_9e0d_4b7e_8c36_d1a5_40e9_732f);
const MAX_KEY_FILE: usize = 64 * 1024;
const MAX_KEY_FILES: usize = 10_000;
/// Patterns such as `!host` in one line. Every name of the line is compared with all of them.
pub(crate) const MAX_EXCLUDED: usize = 100;
pub(crate) const MAX_NAME: usize = 512;

pub(crate) fn uuid(kind: &str, parts: &[&str]) -> Uuid {
    let name = [&[kind], parts].concat().join("\0");
    Uuid::new_v5(&NAMESPACE, name.as_bytes())
}

/// Reads a whole file. Returns `None` if there is no regular file at `path`.
pub(crate) fn read_file(path: &Path, limit: usize) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    // Checked before opening, because opening a pipe could wait forever.
    let len = match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => meta.len(),
        Ok(_) => return Ok(None),
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    };
    if len > limit as u64 {
        return Err(Error::TooLarge);
    }
    // Large enough from the start, so that growing leaves no copies of secrets behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(len as usize + 1));
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    Ok(Some(bytes))
}

/// Matches a whole text against a pattern with `*` and `?`.
pub(crate) fn wildcard(pattern: &str, text: &str) -> bool {
    let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
    let (mut p, mut t) = (0, 0);
    // Where to continue when the text after the last star does not fit.
    let mut retry = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                p += 1;
                retry = Some((p, t));
            }
            Some(&c) if c == b'?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => {
                let Some((after_star, start)) = retry else {
                    return false;
                };
                retry = Some((after_star, start + 1));
                (p, t) = (after_star, start + 1);
            }
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

/// Private keys by file, so that hosts with the same key file share one record.
#[derive(Default)]
pub(crate) struct KeyFiles {
    ids: HashMap<(PathBuf, Option<PathBuf>), Option<KeyId>>,
    pub keys: Vec<SshKey>,
}

impl KeyFiles {
    /// Returns `None` if the file is missing or not a private key. Without a `certificate`
    /// the one next to the key is used, like OpenSSH does.
    pub fn load(
        &mut self,
        path: &Path,
        certificate: Option<&Path>,
    ) -> Result<Option<KeyId>, Error> {
        // Removes differences such as `/` and `\` on Windows.
        let clean = |path: &Path| path.components().collect::<PathBuf>();
        let file = (clean(path), certificate.map(clean));
        if let Some(id) = self.ids.get(&file) {
            return Ok(*id);
        }
        if self.ids.len() >= MAX_KEY_FILES {
            return Err(Error::TooLarge);
        }
        let key = read_key(&file.0, file.1.as_deref());
        let id = key.as_ref().map(|key| key.id);
        self.keys.extend(key);
        self.ids.insert(file, id);
        Ok(id)
    }
}

fn read_key(path: &Path, certificate: Option<&Path>) -> Option<SshKey> {
    let bytes = read_file(path, MAX_KEY_FILE).ok()??;
    let private = std::str::from_utf8(&bytes).ok()?;
    let is_pem = |line: &str| line.starts_with("-----BEGIN ") && line.ends_with("PRIVATE KEY-----");
    if !private.starts_with("PuTTY-User-Key-File-") && !private.lines().any(is_pem) {
        return None;
    }
    let beside = |suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    let text = |path: &Path| path.to_string_lossy().into_owned();
    let names = [&*text(path), &certificate.map(text).unwrap_or_default()];
    Some(SshKey {
        id: KeyId::from_uuid(uuid("key", &names)),
        label: path.file_name()?.to_string_lossy().into_owned(),
        private: Secret::new(private),
        passphrase: None,
        public: read_public_key(&beside(".pub")).unwrap_or_default(),
        certificate: match certificate {
            Some(path) => read_certificate(path),
            None => read_certificate(&beside("-cert.pub")),
        },
    })
}

fn read_public_key(path: &Path) -> Option<String> {
    let bytes = read_file(path, MAX_KEY_FILE).ok()??;
    let mut fields = std::str::from_utf8(&bytes).ok()?.split_whitespace();
    public_key(fields.next()?, fields.next()?)
}

pub(crate) fn read_certificate(path: &Path) -> Option<String> {
    let bytes = read_file(path, MAX_KEY_FILE).ok()??;
    let line = std::str::from_utf8(&bytes).ok()?.trim().lines().next()?;
    let kind = line.split_whitespace().next()?;
    kind.ends_with("-cert-v01@openssh.com")
        .then(|| line.to_owned())
}

/// Whether a value can be put into a command without having a meaning for a shell.
pub(crate) fn is_plain(value: &str) -> bool {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    !value.is_empty() && !value.starts_with('-') && value.chars().all(is_plain)
}

/// Returns `type base64` if the data really is a key of that type.
pub(crate) fn public_key(kind: &str, data: &str) -> Option<String> {
    // Enough for RSA with 16384 bits.
    if data.len() > 4096 {
        return None;
    }
    let bytes = STANDARD.decode(data).ok()?;
    let (name, mut rest) = split_field(&bytes)?;
    if name != kind.as_bytes() || rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let (field, after) = split_field(rest)?;
        if field.is_empty() {
            return None;
        }
        rest = after;
    }
    Some(format!("{kind} {data}"))
}

/// Splits off a field that has its length in front.
fn split_field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = bytes.split_first_chunk::<4>()?;
    rest.split_at_checked(u32::from_be_bytes(*len) as usize)
}

pub(crate) fn known_host(address: &str, port: u16, key: String) -> KnownHost {
    let id = uuid("known host", &[address, &port.to_string(), &key]);
    KnownHost {
        id: KnownHostId::from_uuid(id),
        address: address.into(),
        port,
        key,
    }
}

/// The addresses and ports that a line of a known hosts file is about.
pub(crate) fn known_addresses<'a>(
    names: &'a str,
    skipped: &mut Skipped,
) -> Result<Vec<(&'a str, u16)>, Error> {
    let names = || names.split(',').map(str::trim).filter(|n| !n.is_empty());
    if names().any(|name| name.len() > MAX_NAME) {
        return Err(Error::TooLarge);
    }
    let excluded: Vec<_> = names()
        .filter_map(|name| name.strip_prefix('!'))
        .map(str::to_ascii_lowercase)
        .collect();
    if excluded.len() > MAX_EXCLUDED {
        return Err(Error::TooLarge);
    }
    let mut addresses = Vec::new();
    for name in names() {
        if name.contains(['|', '*', '?', '!']) {
            skipped.known_hosts += 1;
            continue;
        }
        let (address, port) = match name.strip_prefix('[') {
            None => (name, Some(22)),
            Some(rest) => match rest.split_once("]:") {
                Some((address, port)) => (address, parse_port(port)),
                None => (rest, None),
            },
        };
        let Some(port) = port.filter(|_| !address.is_empty()) else {
            skipped.unreadable += 1;
            continue;
        };
        let plain = address.to_ascii_lowercase();
        let full = format!("[{plain}]:{port}");
        let is_excluded = |pattern: &String| {
            wildcard(pattern, &full) || (port == 22 && wildcard(pattern, &plain))
        };
        if excluded.iter().any(is_excluded) {
            skipped.known_hosts += 1;
            continue;
        }
        addresses.push((address, port));
    }
    Ok(addresses)
}

pub(crate) fn parse_port(text: &str) -> Option<u16> {
    text.parse().ok().filter(|&port| port != 0)
}

/// Splits `host:port` and `[host]:port`.
fn split_address(text: &str) -> Option<(&str, u16)> {
    let (host, port) = text.rsplit_once(':')?;
    let inner = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    Some((inner.unwrap_or(host), parse_port(port)?))
}

/// `listen` is `port` or `address:port`. Unix sockets are not supported.
pub(crate) fn forward(
    host: HostId,
    kind: ForwardKind,
    listen: &str,
    target: &str,
) -> Option<Forward> {
    let (bind_address, bind_port) = match parse_port(listen) {
        Some(port) => ("127.0.0.1", port),
        None => match split_address(listen)? {
            ("" | "*", port) => ("0.0.0.0", port),
            ("localhost", port) => ("127.0.0.1", port),
            other => other,
        },
    };
    let (target_address, target_port) = match kind {
        ForwardKind::Dynamic => ("", 0),
        _ => split_address(target).filter(|(host, _)| !host.is_empty())?,
    };
    if bind_address.contains('/') || target_address.contains('/') {
        return None;
    }
    let (host_text, port) = (host.uuid().to_string(), bind_port.to_string());
    let kind_text = match kind {
        ForwardKind::Local => "local",
        ForwardKind::Remote => "remote",
        ForwardKind::Dynamic => "dynamic",
    };
    let id = uuid("forward", &[&host_text, kind_text, bind_address, &port]);
    Some(Forward {
        id: ForwardId::from_uuid(id),
        label: String::new(),
        host,
        kind,
        bind_address: bind_address.into(),
        bind_port,
        target_address: target_address.into(),
        target_port,
    })
}

#[cfg(test)]
pub(crate) mod testing {
    /// Not a usable key, but shaped like one.
    pub const PRIVATE_KEY: &str =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
    pub const HOST_KEY: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        for (pattern, text) in [
            ("*", ""),
            ("a*c", "abcbc"),
            ("*.example", "a.example"),
            ("10.0.0.?", "10.0.0.7"),
            ("**b*", "aab"),
        ] {
            assert!(wildcard(pattern, text), "{pattern} {text}");
        }
        for (pattern, text) in [("", "a"), ("a?", "a"), ("*.example", "example"), ("a", "A")] {
            assert!(!wildcard(pattern, text), "{pattern} {text}");
        }
    }

    #[test]
    fn public_keys_need_their_data() {
        use testing::HOST_KEY;
        let kind = "ssh-ed25519";
        assert!(public_key(kind, HOST_KEY).is_some());
        assert!(public_key("ssh-rsa", HOST_KEY).is_none());
        let key = STANDARD.decode(HOST_KEY).expect("base64");
        let name = &key[..4 + kind.len()];
        for bad in [
            name.to_vec(),
            [name, &[0; 4]].concat(),
            key[..key.len() - 1].to_vec(),
            [&*key, b"x"].concat(),
        ] {
            assert_eq!(public_key(kind, &STANDARD.encode(bad)), None);
        }
    }

    #[test]
    fn oversized_files_are_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("file");
        std::fs::write(&file, "12345").expect("written");
        assert!(matches!(read_file(&file, 4), Err(Error::TooLarge)));
        assert!(read_file(&file, 5).expect("read").is_some());
        assert!(read_file(dir.path(), 5).expect("read").is_none());
        assert!(read_file(&file.join("x"), 5).expect("read").is_none());
    }
}
