//! Imports hosts and keys from other SSH clients.

mod common;
pub mod csv;
pub mod openssh;
pub mod putty;
pub mod termius;

use termirust_vault::{
    Forward, Group, Host, Identity, KnownHost, Proxy, Record, Result, Snippet, SshKey, Vault,
    Writer,
};

/// Why nothing could be imported. Never contains a path or anything from the files.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("there is nothing to import")]
    NotFound,
    #[error("could not read a file: {0}")]
    Io(#[from] std::io::Error),
    #[error("the data is larger or more deeply nested than supported")]
    TooLarge,
    #[error("the file is not UTF-8 text")]
    NotText,
    #[error("the first line does not name an address column")]
    NoAddressColumn,
}

/// What another client contained, ready to be stored.
#[derive(Debug, Default)]
pub struct Import {
    pub groups: Vec<Group>,
    pub hosts: Vec<Host>,
    pub identities: Vec<Identity>,
    pub keys: Vec<SshKey>,
    pub known_hosts: Vec<KnownHost>,
    pub proxies: Vec<Proxy>,
    pub forwards: Vec<Forward>,
    pub snippets: Vec<Snippet>,
    pub skipped: Skipped,
}

/// Entries that were left out, so the user can be told.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Skipped {
    /// Damaged or incomplete.
    pub unreadable: usize,
    /// Hidden behind a hash, with wildcards, with a marker or revoked.
    pub known_hosts: usize,
    /// Sessions that use neither SSH, Telnet nor a serial line.
    pub other_protocols: usize,
    /// `Match` blocks of an OpenSSH config. Their settings are missing.
    pub match_blocks: usize,
    /// Hosts behind a proxy or jump host that cannot be imported. Without it they would be
    /// connected to directly.
    pub unsupported_proxies: usize,
}

/// How many records an import added. The others existed already and were not changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Added {
    pub groups: usize,
    pub hosts: usize,
    pub identities: usize,
    pub keys: usize,
    pub known_hosts: usize,
    pub proxies: usize,
    pub forwards: usize,
    pub snippets: usize,
}

impl Import {
    /// Stores everything at once. Importing again only adds what is new, because records
    /// keep the same ids.
    pub fn save(&self, vault: &Vault) -> Result<Added> {
        fn add<T: Record>(w: &Writer<'_>, records: &[T]) -> Result<usize> {
            let mut added = 0;
            for record in records {
                added += usize::from(w.add(record)?);
            }
            Ok(added)
        }
        vault.write(|w| {
            let mut known_hosts = 0;
            if !self.known_hosts.is_empty() {
                let known = w.known_endpoints()?;
                for host in &self.known_hosts {
                    if !known(host) && w.add(host)? {
                        known_hosts += 1;
                    }
                }
            }
            Ok(Added {
                groups: add(w, &self.groups)?,
                hosts: add(w, &self.hosts)?,
                identities: add(w, &self.identities)?,
                keys: add(w, &self.keys)?,
                known_hosts,
                proxies: add(w, &self.proxies)?,
                forwards: add(w, &self.forwards)?,
                snippets: add(w, &self.snippets)?,
            })
        })
    }
}
