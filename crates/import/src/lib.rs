//! Imports hosts and keys from other SSH clients.

pub mod termius;

use termirust_vault::{
    Forward, Group, Host, Identity, KnownHost, Proxy, Record, Result, Snippet, SshKey, Vault,
    Writer,
};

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
    /// Hosts that only use Telnet.
    pub telnet_hosts: usize,
    /// Hidden behind a hash, with wildcards or with a marker.
    pub known_hosts: usize,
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
            Ok(Added {
                groups: add(w, &self.groups)?,
                hosts: add(w, &self.hosts)?,
                identities: add(w, &self.identities)?,
                keys: add(w, &self.keys)?,
                known_hosts: add(w, &self.known_hosts)?,
                proxies: add(w, &self.proxies)?,
                forwards: add(w, &self.forwards)?,
                snippets: add(w, &self.snippets)?,
            })
        })
    }
}
