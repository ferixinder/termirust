use std::str::FromStr;

use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use russh::keys::{HashAlg, PublicKey};
use sha1::Sha1;

use crate::{Endpoint, Error};

/// Lookup used during initial exchange and every rekey. Implementations may
/// return every record or filter candidates without losing wildcard results.
pub trait KnownHosts: Send + Sync + 'static {
    /// Called on the SSH runtime. Return cached records without blocking.
    fn entries(&self, endpoint: &Endpoint) -> Vec<KnownHost>;
}

impl KnownHosts for Vec<KnownHost> {
    fn entries(&self, _: &Endpoint) -> Vec<KnownHost> {
        self.clone()
    }
}

#[derive(Clone)]
pub struct KnownHost {
    patterns: Vec<Pattern>,
    pub key: PublicKey,
    pub revoked: bool,
}

#[derive(Clone)]
enum Pattern {
    Glob { text: String, negated: bool },
    Hashed { salt: Vec<u8>, digest: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyStatus {
    Known,
    Unknown,
    Changed { known_fingerprints: Vec<String> },
    Revoked,
}

impl FromStr for KnownHost {
    type Err = Error;

    /// Parses a plain or @revoked OpenSSH known_hosts record.
    fn from_str(line: &str) -> Result<Self, Self::Err> {
        let mut fields = line.trim_start_matches('\u{feff}').split_whitespace();
        let first = fields.next().ok_or(Error::KeyUnreadable)?;
        let revoked = first.eq_ignore_ascii_case("@revoked");
        let hosts = if revoked {
            fields.next().ok_or(Error::KeyUnreadable)?
        } else {
            first
        };
        let algorithm = fields.next().ok_or(Error::KeyUnreadable)?;
        let data = fields.next().ok_or(Error::KeyUnreadable)?;
        let key = PublicKey::from_openssh(&format!("{algorithm} {data}"))
            .map_err(|_| Error::KeyUnreadable)?;
        Self::new(hosts, key, revoked)
    }
}

impl KnownHost {
    pub fn new(patterns: &str, key: PublicKey, revoked: bool) -> Result<Self, Error> {
        let patterns = if let Some(encoded) = patterns.strip_prefix("|1|") {
            let (salt, digest) = encoded.split_once('|').ok_or(Error::KeyUnreadable)?;
            let salt = STANDARD.decode(salt).map_err(|_| Error::KeyUnreadable)?;
            let digest = STANDARD.decode(digest).map_err(|_| Error::KeyUnreadable)?;
            if salt.len() != 20 || digest.len() != 20 {
                return Err(Error::KeyUnreadable);
            }
            vec![Pattern::Hashed { salt, digest }]
        } else {
            patterns
                .split(',')
                .map(|text| {
                    let (text, negated) = text
                        .strip_prefix('!')
                        .map_or((text, false), |text| (text, true));
                    if text.is_empty() || text.starts_with(['@', '|', '#']) {
                        return Err(Error::KeyUnreadable);
                    }
                    Ok(Pattern::Glob {
                        text: text.to_ascii_lowercase(),
                        negated,
                    })
                })
                .collect::<Result<_, _>>()?
        };
        Ok(Self {
            patterns,
            key,
            revoked,
        })
    }

    pub fn matches(&self, endpoint: &Endpoint) -> bool {
        let host = endpoint.host.to_ascii_lowercase();
        let bracketed = format!("[{host}]:{}", endpoint.port);
        let plain = (endpoint.port == 22).then_some(host.as_str());
        let names = || std::iter::once(bracketed.as_str()).chain(plain);
        let mut included = false;
        for pattern in &self.patterns {
            match pattern {
                Pattern::Glob { text, negated }
                    if names().any(|name| wildcard(text.as_bytes(), name.as_bytes())) =>
                {
                    if *negated {
                        return false;
                    }
                    included = true;
                }
                Pattern::Hashed { salt, digest } => {
                    // OpenSSH |1| hostname records use HMAC-SHA1.
                    included |= names().any(|name| {
                        Hmac::<Sha1>::new_from_slice(salt).is_ok_and(|mut mac| {
                            mac.update(name.as_bytes());
                            mac.verify_slice(digest).is_ok()
                        })
                    });
                }
                _ => {}
            }
        }
        included
    }
}

pub fn check(entries: &[KnownHost], endpoint: &Endpoint, key: &PublicKey) -> HostKeyStatus {
    let mut known = false;
    let mut known_fingerprints = Vec::new();
    for entry in entries.iter().filter(|entry| entry.matches(endpoint)) {
        if entry.key.key_data() == key.key_data() {
            if entry.revoked {
                return HostKeyStatus::Revoked;
            }
            known = true;
        }
        if !entry.revoked {
            known_fingerprints.push(entry.key.fingerprint(HashAlg::Sha256).to_string());
        }
    }
    if known {
        HostKeyStatus::Known
    } else if known_fingerprints.is_empty() {
        HostKeyStatus::Unknown
    } else {
        known_fingerprints.sort_unstable();
        known_fingerprints.dedup();
        HostKeyStatus::Changed { known_fingerprints }
    }
}

fn wildcard(mut pattern: &[u8], mut input: &[u8]) -> bool {
    let mut restart = None;
    while let Some((&byte, rest)) = input.split_first() {
        match pattern.split_first() {
            Some((&b'*', tail)) => {
                pattern = tail;
                restart = Some((tail, input));
            }
            Some((&expected, tail)) if expected == b'?' || expected == byte => {
                pattern = tail;
                input = rest;
            }
            _ => match restart {
                Some((tail, [_, rest @ ..])) => {
                    pattern = tail;
                    input = rest;
                    restart = Some((tail, rest));
                }
                _ => return false,
            },
        }
    }
    pattern.iter().all(|&byte| byte == b'*')
}
