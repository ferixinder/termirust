//! Reads the hosts and keys of an installed Termius.
//!
//! How Termius stores its data was found out by the termius-export project
//! (<https://github.com/y01and3/termius-export>); see THIRD-PARTY-NOTICES.md.

mod convert;
mod crypto;
mod indexeddb;
mod leveldb;
mod v8;

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::Import;
use crypto::{Cipher, Field, classify};
use indexeddb::Tables;
use v8::Value;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Termius was not found on this computer")]
    NotInstalled,
    #[error("Termius data: {0}")]
    Database(#[from] leveldb::Error),
    #[error("the system keychain has no Termius key")]
    KeyMissing,
    #[error("no Termius key in the system keychain fits the data")]
    WrongKey,
    #[error("Termius uses an encryption this version does not know")]
    UnknownEncryption,
    #[error("a field could not be decrypted")]
    Unreadable,
    #[error(transparent)]
    Keychain(#[from] termirust_vault::Error),
}

/// Names the key can be stored under, depending on how Termius was installed.
const SERVICES: [&str; 5] = [
    "Termius",
    "termius-app",
    "Termius (MAS)",
    "termius",
    "com.termius-dmg.mac",
];
/// The name of the key within these services.
pub const ACCOUNT: &str = "localKey";

const TABLES: [&str; 14] = [
    "groups",
    "hosts",
    "keys",
    "known_hosts",
    "pf_rules",
    "proxies",
    "snippets",
    "snippets_packages",
    "ssh_config_identities",
    "ssh_configs",
    "ssh_identities",
    "tag_hosts",
    "tags",
    "telnet_configs",
];

/// The database of the Termius installed for this user.
pub fn find() -> Option<PathBuf> {
    let home = std::env::home_dir()?;
    let mut profiles = vec![
        home.join("AppData/Roaming/Termius"),
        home.join("Library/Application Support/Termius"),
        home.join("snap/termius-app/current/.config/Termius"),
        home.join(".config/Termius"),
    ];
    // The App Store version lives in a sandbox.
    profiles.extend(["com.termius.mac", "com.termius-dmg.mac"].map(|id| {
        home.join(format!(
            "Library/Containers/{id}/Data/Library/Application Support/Termius"
        ))
    }));
    profiles
        .into_iter()
        .map(|dir| dir.join("IndexedDB/file__0.indexeddb.leveldb"))
        .find(|dir| dir.join("CURRENT").is_file())
}

/// Reads everything that can be imported. Changes nothing, and Termius may keep running.
///
/// `keychain` returns the secret stored under a service name with the account [`ACCOUNT`].
pub fn read(
    dir: &Path,
    mut keychain: impl FnMut(&str) -> termirust_vault::Result<Option<Zeroizing<Vec<u8>>>>,
) -> Result<Import, Error> {
    let tables = indexeddb::read(dir, |name| TABLES.contains(&name))?;
    let sample = sample(&tables)?;

    // An old key can be left over from another installation, so try each one on the data.
    let mut found = false;
    for service in SERVICES {
        let Some(stored) = keychain(service)? else {
            continue;
        };
        found = true;
        if let Some(cipher) = Cipher::from_keychain(&stored)
            && sample.as_ref().is_none_or(|s| cipher.open(s).is_some())
        {
            return convert::convert(&tables, &cipher);
        }
    }
    Err(if found {
        Error::WrongKey
    } else {
        Error::KeyMissing
    })
}

/// Any encrypted field.
fn sample(tables: &Tables) -> Result<Option<Vec<u8>>, Error> {
    let mut unknown = false;
    let rows = tables.rows.values().flatten();
    for value in rows.flat_map(|row| row.fields.values()) {
        if let Value::Text(text) = value {
            match classify(text) {
                Field::Encrypted(sealed) => return Ok(Some(sealed)),
                Field::Unknown => unknown = true,
                Field::Plain => {}
            }
        }
    }
    if unknown {
        return Err(Error::UnknownEncryption);
    }
    Ok(None)
}

/// Table names, row counts and field types, without any content. For development.
#[doc(hidden)]
pub fn describe(dir: &Path) -> Result<String, Error> {
    use std::collections::{BTreeMap, BTreeSet};
    let tables = indexeddb::read(dir, |_| true)?;
    let mut out = format!("unreadable: {}\n", tables.unreadable);
    let sorted: BTreeMap<_, _> = tables.rows.iter().collect();
    for (name, rows) in sorted {
        let mut fields = BTreeSet::new();
        for (field, value) in rows.iter().flat_map(|r| &r.fields) {
            let kind = match value {
                Value::Nothing => "-".into(),
                Value::Bool(_) => "bool".into(),
                Value::Number(_) => "number".into(),
                Value::Text(text) => match classify(text) {
                    Field::Encrypted(_) => "encrypted".into(),
                    Field::Plain => "text".into(),
                    Field::Unknown => "base64".into(),
                },
                Value::List(l) => format!("list{}", if l.is_empty() { " empty" } else { "" }),
                Value::Object(o) => {
                    let keys: BTreeSet<_> = o.keys().map(String::as_str).collect();
                    format!("{{{}}}", keys.into_iter().collect::<Vec<_>>().join(","))
                }
            };
            fields.insert(format!("{field}:{kind}"));
        }
        let fields = fields.into_iter().collect::<Vec<_>>().join(" ");
        out += &format!("{name} ({}): {fields}\n", rows.len());
    }
    Ok(out)
}
