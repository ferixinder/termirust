//! Encrypted copies of all records in one file, which only need their password to be read.
//!
//! The file starts with [`MAGIC`], a version and the settings of the password derivation. One
//! encrypted and authenticated block with all records follows, so that a file that was cut off
//! or changed in any way does not open at all. Each record is its type (1 byte), its id
//! (16 bytes), the length of its data (4 bytes, big endian) and its data.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::Path;

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{Kdf, Key, SecretBuffer};
use crate::model::decode_id;
use crate::{Error, KnownHost, Record, Secret, Vault};

const MAGIC: &[u8] = b"termirust backup";
const VERSION: u8 = 1;
const HEADER: usize = MAGIC.len() + 1 + Kdf::LEN;
/// Type, id and length in front of a record.
const RECORD_HEADER: usize = 1 + 16 + 4;
/// Far more than any vault, and small enough to be kept in memory.
const MAX_SIZE: usize = 256 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("the password of a backup must not be empty")]
    EmptyPassword,
    #[error("the file is not a termirust backup")]
    NotABackup,
    #[error("wrong password, or the backup is damaged")]
    Unreadable,
    #[error("the backup was created by a newer version of termirust")]
    NewerFormat,
    #[error("the backup is too large")]
    TooLarge,
    #[error("backup file: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Vault(#[from] Error),
}

/// What an import did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Restored {
    pub added: usize,
    /// Were in the vault already and have not been changed.
    pub existing: usize,
}

impl Vault {
    /// Writes all records to a file that can be opened with `password` on any computer.
    /// Replaces an older file only once the new one is complete. Slow on purpose: call it off
    /// the UI thread.
    pub fn export(&self, password: &Secret, path: &Path) -> Result<(), BackupError> {
        if password.is_empty() {
            return Err(BackupError::EmptyPassword);
        }
        if self.is_stored_at(path) {
            return Err(std::io::Error::from(ErrorKind::AlreadyExists).into());
        }
        self.check_open()?;
        let kdf = Kdf::new()?;
        let key = kdf.derive(password)?;
        let records = self.collect(MAX_SIZE - HEADER - Key::OVERHEAD)?;
        let header = [MAGIC, &[VERSION], &kdf.to_bytes()].concat();
        let sealed = key.seal(&records, &header)?;
        Ok(write_private(path, &[&header, &sealed])?)
    }

    /// All records in the format of the file, if they need at most `limit` bytes.
    fn collect(&self, limit: usize) -> Result<Zeroizing<Vec<u8>>, BackupError> {
        let mut records = SecretBuffer::new();
        let mut too_large = false;
        let result = self.for_each_encoded(|kind, id, data| {
            if records.len() + RECORD_HEADER + data.len() > limit {
                too_large = true;
                // Any error stops the loop.
                return Err(Error::Damaged);
            }
            let len = u32::try_from(data.len()).map_err(|_| Error::Damaged)?;
            records.push(&[kind]);
            records.push(id.as_bytes());
            records.push(&len.to_be_bytes());
            records.push(data);
            Ok(())
        });
        if too_large {
            return Err(BackupError::TooLarge);
        }
        result?;
        Ok(records.into_inner())
    }

    /// Adds the records of a backup that the vault does not have. Records it has stay as they
    /// are, deleted ones come back. Either everything is added or nothing. Slow on purpose:
    /// call it off the UI thread.
    pub fn import(&self, password: &Secret, path: &Path) -> Result<Restored, BackupError> {
        // Checked before opening as well, because opening a pipe could wait forever.
        if !std::fs::metadata(path)?.is_file() {
            return Err(BackupError::NotABackup);
        }
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(BackupError::NotABackup);
        }
        if meta.len() > MAX_SIZE as u64 {
            return Err(BackupError::TooLarge);
        }
        let mut header = Vec::with_capacity(HEADER);
        (&mut file).take(HEADER as u64).read_to_end(&mut header)?;
        let rest = header.strip_prefix(MAGIC).ok_or(BackupError::NotABackup)?;
        let kdf = match rest.split_first() {
            Some((&VERSION, kdf)) => Kdf::from_bytes(kdf).ok_or(BackupError::Unreadable)?,
            Some((&version, _)) if version > VERSION => return Err(BackupError::NewerFormat),
            _ => return Err(BackupError::Unreadable),
        };
        self.check_open()?;
        // Refuses absurd settings, so this comes before reading the rest.
        let key = kdf.derive(password).map_err(|err| match err {
            Error::Damaged => BackupError::Unreadable,
            err => err.into(),
        })?;
        // Nothing is decrypted for a vault that was locked meanwhile.
        self.check_open()?;
        let limit = MAX_SIZE - HEADER;
        let mut sealed = Vec::new();
        // The file could have grown in the meantime.
        file.take(limit as u64 + 1).read_to_end(&mut sealed)?;
        if sealed.len() > limit {
            return Err(BackupError::TooLarge);
        }
        let records = key.open(&sealed, &header).ok_or(BackupError::Unreadable)?;
        // The data is authentic, so if it makes no sense, this version is too old for it.
        let records = split(&records).ok_or(BackupError::NewerFormat)?;

        Ok(self.write(|w| {
            let known = w.known_endpoints()?;
            let mut restored = Restored::default();
            for (kind, id, data) in &records {
                let trusted = *kind == KnownHost::KIND && known(&crate::crypto::decode(data)?);
                if !trusted && w.add_encoded(*kind, *id, data)? {
                    restored.added += 1;
                } else {
                    restored.existing += 1;
                }
            }
            Ok(restored)
        })?)
    }
}

/// Returns `None` if there is anything this version does not know.
fn split(mut records: &[u8]) -> Option<Vec<(u8, Uuid, &[u8])>> {
    let mut out = Vec::new();
    while let Some((&kind, rest)) = records.split_first() {
        let (id, rest) = rest.split_first_chunk::<16>()?;
        let (len, rest) = rest.split_first_chunk::<4>()?;
        let (data, rest) = rest.split_at_checked(u32::from_be_bytes(*len) as usize)?;
        let id = Uuid::from_bytes(*id);
        // An older version can have put these in.
        if crate::local_only(kind) {
            records = rest;
            continue;
        }
        if decode_id(kind, data)? != id {
            return None;
        }
        out.push((kind, id, data));
        records = rest;
    }
    Some(out)
}

/// Writes a file that only the user can read. `path` never contains half of it.
fn write_private(path: &Path, parts: &[&[u8]]) -> std::io::Result<()> {
    if path.file_name().is_none() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let folder = folder(path);
    let temporary = folder.join(format!(".{}.tmp", Uuid::now_v7().simple()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // On Windows the folder decides who can read the file.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary)?;
    let written = parts
        .iter()
        .try_for_each(|part| file.write_all(part))
        .and_then(|()| file.sync_all());
    // Windows cannot rename open files.
    drop(file);
    let renamed = written.and_then(|()| std::fs::rename(&temporary, path));
    if renamed.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    renamed?;
    // Makes the new name survive a power failure. The file is complete either way.
    #[cfg(unix)]
    if let Ok(dir) = File::open(folder) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// The folder of a file. Can be opened even if `path` is only a name.
fn folder(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::store::testing::{Fixture, host};
    use crate::{Host, Identity, IdentityId};

    const PASSWORD: &str = "yedek parolası";

    struct Backup {
        from: Fixture,
        path: PathBuf,
        host: Host,
        identity: Identity,
    }

    impl Backup {
        fn new() -> Self {
            let from = Fixture::new();
            let path = from.dir.path().join("backup");
            let (host, identity) = (
                host("a"),
                Identity {
                    id: IdentityId::new(),
                    label: String::new(),
                    username: "root-user".into(),
                    password: Some(Secret::new("hunter2")),
                    key: None,
                },
            );
            let vault = from.unlocked();
            vault.put(&host).expect("stored");
            vault.put(&identity).expect("stored");
            vault.export(&password(), &path).expect("exported");
            Self {
                from,
                path,
                host,
                identity,
            }
        }

        fn import(&self, to: &Vault) -> Result<Restored, BackupError> {
            to.import(&password(), &self.path)
        }
    }

    fn password() -> Secret {
        Secret::new(PASSWORD)
    }

    #[test]
    fn nothing_is_read_or_written_after_a_lock() {
        let backup = Backup::new();
        let to = Fixture::new();
        let vault = to.unlocked();
        vault.set_password(Some(&password())).expect("set");
        let locked = vault.lock().expect("locks").expect("has a password");
        let _unlocked = locked.unlock(&password()).expect("unlocks");
        let path = to.dir.path().join("late");
        let refused = |result| matches!(result, Err(BackupError::Vault(Error::Locked)));
        assert!(refused(vault.export(&password(), &path)));
        assert!(!path.exists());
        assert!(refused(backup.import(&vault).map(drop)));
    }

    /// Writes a backup with a cheap password derivation and any content.
    fn write(path: &Path, records: &[u8]) {
        let kdf = Kdf::testing();
        let header = [MAGIC, &[VERSION], &kdf.to_bytes()].concat();
        let key = kdf.derive(&password()).expect("key");
        let sealed = key.seal(records, &header).expect("sealed");
        std::fs::write(path, [header, sealed].concat()).expect("written");
    }

    #[test]
    fn backups_only_add_keys_for_new_endpoints() {
        let from = Fixture::new();
        let to = Fixture::new();
        let path = from.dir.path().join("backup");
        let source = from.unlocked();
        let vault = to.unlocked();
        let host = |address: &str, port, key: &str| KnownHost {
            id: crate::KnownHostId::new(),
            address: address.into(),
            port,
            key: key.into(),
        };
        vault.put(&host("WEB", 22, "pinned")).expect("pin");
        let deleted = host("web", 23, "obsolete");
        vault.put(&deleted).expect("old");
        vault.delete::<KnownHost>(deleted.uuid()).expect("delete");
        for (port, key) in [(22, "other"), (23, "a"), (23, "b")] {
            source.put(&host("web", port, key)).expect("key");
        }
        write(&path, &source.collect(MAX_SIZE).expect("records"));
        let restored = vault.import(&password(), &path).expect("import");
        assert_eq!((restored.added, restored.existing), (2, 1));
        let keys = vault.list::<KnownHost>().expect("keys");
        assert!(keys.iter().all(|h| h.port == 23 || h.key == "pinned"));
    }

    #[test]
    fn another_vault_gets_what_it_does_not_have() {
        let backup = Backup::new();
        // The keychain of the other computer knows nothing about this vault.
        let other = Fixture::new();
        let vault = other.unlocked();
        let mut changed = backup.host.clone();
        changed.label = "changed".into();
        vault.put(&changed).expect("stored");
        let restored = backup.import(&vault).expect("imports");
        assert_eq!((restored.added, restored.existing), (1, 1));
        assert_eq!(vault.list::<Host>().expect("hosts"), [changed]);
        let identities = vault.list::<Identity>().expect("identities");
        assert_eq!(identities, std::slice::from_ref(&backup.identity));
        let restored = backup.import(&vault).expect("imports");
        assert_eq!((restored.added, restored.existing), (0, 2));

        // Deleted records are not part of a new backup, but come back from an old one.
        vault.delete::<Host>(backup.host.id.uuid()).expect("gone");
        let newer = other.dir.path().join("newer");
        vault.export(&password(), &newer).expect("exported");
        let restored = vault.import(&password(), &newer).expect("imports");
        assert_eq!((restored.added, restored.existing), (0, 1));
        assert_eq!(backup.import(&vault).expect("imports").added, 1);
        assert_eq!(
            vault.list::<Host>().expect("hosts"),
            std::slice::from_ref(&backup.host)
        );
    }

    #[test]
    fn only_the_password_opens_it() {
        let backup = Backup::new();
        let file = std::fs::read(&backup.path).expect("file");
        for text in ["secret-host", "root-user", "hunter2"] {
            assert!(!file.windows(text.len()).any(|w| w == text.as_bytes()));
        }
        let vault = backup.from.unlocked();
        for wrong in ["", "wrong"] {
            let result = vault.import(&Secret::new(wrong), &backup.path);
            assert!(matches!(result, Err(BackupError::Unreadable)));
        }
        let result = vault.export(&Secret::new(""), &backup.path);
        assert!(matches!(result, Err(BackupError::EmptyPassword)));
    }

    #[test]
    fn changed_files_are_refused() {
        let f = Fixture::new();
        let path = f.dir.path().join("backup");
        write(&path, &[]);
        let vault = f.unlocked();
        let import = |file: &[u8]| {
            std::fs::write(&path, file).expect("written");
            vault.import(&password(), &path)
        };
        let file = std::fs::read(&path).expect("file");
        assert_eq!(import(&file).expect("imports"), Restored::default());
        for len in 0..file.len() {
            assert!(import(&file[..len]).is_err(), "{len}");
        }
        let longer = [&*file, b"x"].concat();
        assert!(matches!(import(&longer), Err(BackupError::Unreadable)));
        // The salt and everything encrypted. Other bytes could demand a slow derivation.
        let salt = MAGIC.len() + 1..MAGIC.len() + 17;
        for i in salt.chain(HEADER..file.len()) {
            let mut changed = file.clone();
            changed[i] ^= 1;
            assert!(matches!(import(&changed), Err(BackupError::Unreadable)));
        }
        let mut greedy = file.clone();
        greedy[HEADER - 12..HEADER].fill(0xff);
        assert!(matches!(import(&greedy), Err(BackupError::Unreadable)));
        let mut newer = file.clone();
        newer[MAGIC.len()] = VERSION + 1;
        assert!(matches!(import(&newer), Err(BackupError::NewerFormat)));
        assert!(matches!(
            import(b"SQLite format 3"),
            Err(BackupError::NotABackup)
        ));
        let mut older = file.clone();
        older[MAGIC.len()] = 0;
        assert!(matches!(import(&older), Err(BackupError::Unreadable)));
    }

    #[test]
    fn only_files_of_a_sane_size_are_read() {
        let f = Fixture::new();
        let vault = f.unlocked();
        let result = vault.import(&password(), f.dir.path());
        assert!(matches!(result, Err(BackupError::NotABackup)));
        let path = f.dir.path().join("backup");
        let file = File::create(&path).expect("created");
        file.set_len(MAX_SIZE as u64 + 1).expect("resized");
        let result = vault.import(&password(), &path);
        assert!(matches!(result, Err(BackupError::TooLarge)));
    }

    #[test]
    fn collecting_stops_at_the_limit() {
        let backup = Backup::new();
        let vault = backup.from.unlocked();
        let all = vault.collect(usize::MAX).expect("records");
        vault
            .put(&crate::HostUse {
                id: crate::UseId::new(),
                host: backup.host.id,
                written: 0,
                connected: 42,
            })
            .expect("usage");
        vault
            .put(&crate::HostSystem {
                id: crate::SystemId::new(),
                host: backup.host.id,
                system: crate::OperatingSystem::Ubuntu,
            })
            .expect("system");
        assert_eq!(vault.collect(all.len()).expect("fits"), all);
        let result = vault.collect(all.len() - 1);
        assert!(matches!(result, Err(BackupError::TooLarge)));
    }

    #[test]
    fn a_bare_name_is_in_the_current_folder() {
        assert_eq!(folder(Path::new("backup")), Path::new("."));
        assert_eq!(folder(Path::new("a/backup")), Path::new("a"));
        assert_eq!(folder(Path::new("/backup")), Path::new("/"));
    }

    #[test]
    fn unknown_records_are_an_error() {
        let f = Fixture::new();
        let path = f.dir.path().join("backup");
        let host = host("a");
        let data = crate::crypto::encode(&host).expect("encoded");
        let record = |kind: u8, id: Uuid| {
            let len = (data.len() as u32).to_be_bytes();
            [&[kind], id.as_bytes().as_slice(), &len, &data].concat()
        };
        let good = record(1, host.id.uuid());
        let vault = f.unlocked();
        for bad in [
            record(200, Uuid::now_v7()),
            // The id does not fit the data.
            record(1, Uuid::now_v7()),
            // Not a key.
            record(4, host.id.uuid()),
            good[..good.len() - 1].to_vec(),
        ] {
            write(&path, &[&*good, &bad].concat());
            let result = vault.import(&password(), &path);
            assert!(matches!(result, Err(BackupError::NewerFormat)));
            assert!(vault.list::<Host>().expect("hosts").is_empty());
        }
        write(&path, &good);
        assert_eq!(vault.import(&password(), &path).expect("imports").added, 1);
    }

    #[test]
    fn writing_leaves_no_other_files() {
        let backup = Backup::new();
        let vault = backup.from.unlocked();
        let dir = backup.from.dir.path();
        let count = || std::fs::read_dir(dir).expect("folder").count();
        let before = count();
        vault.export(&password(), &backup.path).expect("replaced");
        // A folder cannot be replaced.
        let folder = dir.join("folder");
        std::fs::create_dir(&folder).expect("folder");
        std::fs::write(folder.join("file"), "").expect("file");
        assert!(vault.export(&password(), &folder).is_err());
        assert_eq!(count(), before + 1);
        // Neither can the vault itself.
        assert!(vault.export(&password(), &backup.from.path()).is_err());
        assert_eq!(vault.list::<Host>().expect("hosts").len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_user_can_read_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let backup = Backup::new();
        let mode = std::fs::metadata(&backup.path)
            .expect("file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
