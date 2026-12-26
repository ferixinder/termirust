use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{Kdf, Key, random, to_json};
use crate::device::DeviceKeys;
use crate::model::Record;
use crate::{Error, Result, Secret};

const FORMAT: i64 = 1;
const DEVICE_CONTEXT: &[u8] = b"termirust vault key, device";
const PASSWORD_CONTEXT: &[u8] = b"termirust vault key, password";

/// The vault key wrapped by a key derived from the master password.
#[derive(Serialize, Deserialize)]
struct PasswordWrap {
    kdf: Kdf,
    key: Vec<u8>,
}

struct Inner {
    db: Mutex<Connection>,
    vault_id: [u8; 16],
    device_keys: Arc<dyn DeviceKeys>,
}

pub enum Opened {
    Unlocked(Vault),
    /// A master password is set.
    Locked(LockedVault),
}

pub struct LockedVault(Arc<Inner>);

/// An open vault. Cheap to clone; all clones share one database connection.
#[derive(Clone)]
pub struct Vault {
    inner: Arc<Inner>,
    key: Key,
}

impl Vault {
    /// Opens the vault at `path` and creates it if there is none.
    pub fn open(path: &Path, device_keys: Arc<dyn DeviceKeys>) -> Result<Opened> {
        if let Some(dir) = path.parent() {
            create_private_dir(dir)?;
        }
        let mut db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(3))?;
        // Overwrites deleted content, so old wrapped keys and records do not linger.
        db.pragma_update(None, "secure_delete", true)?;
        db.pragma_update(None, "synchronous", "FULL")?;

        let format: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if format > FORMAT {
            return Err(Error::NewerFormat);
        }
        if format == 0 {
            return create(db, device_keys).map(Opened::Unlocked);
        }

        let tx = db.transaction()?;
        let vault_id = get_meta(&tx, "vault_id")?
            .and_then(|id| id.try_into().ok())
            .ok_or(Error::Damaged)?;
        let wrapped = get_meta(&tx, "device_wrap")?;
        let has_password = get_meta(&tx, "password_wrap")?.is_some();
        tx.finish()?;

        let inner = Arc::new(Inner {
            db: Mutex::new(db),
            vault_id,
            device_keys,
        });
        match wrapped {
            _ if has_password => Ok(Opened::Locked(LockedVault(inner))),
            Some(wrapped) => {
                let device_key = inner
                    .device_keys
                    .load(&inner.name())?
                    .ok_or(Error::DeviceKeyMissing)?;
                let key = Key::from_slice(&device_key)
                    .and_then(|k| k.open(&wrapped, DEVICE_CONTEXT))
                    .and_then(|k| Key::from_slice(&k))
                    .ok_or(Error::Damaged)?;
                Ok(Opened::Unlocked(Self { inner, key }))
            }
            None => Err(Error::Damaged),
        }
    }

    pub fn has_password(&self) -> Result<bool> {
        let db = self.inner.db.lock();
        Ok(get_meta(&db, "password_wrap")?.is_some())
    }

    /// Checks a password without changing anything.
    pub fn verify_password(&self, password: &Secret) -> Result<bool> {
        match self.inner.unwrap_with(password) {
            Ok(_) => Ok(true),
            Err(Error::WrongPassword) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Sets, changes or removes the master password. Slow on purpose: call it off the
    /// UI thread.
    pub fn set_password(&self, password: Option<&Secret>) -> Result<()> {
        match password {
            Some(password) => {
                let kdf = Kdf::new()?;
                let key = kdf
                    .derive(password)?
                    .seal(self.key.as_bytes(), PASSWORD_CONTEXT)?;
                let wrap = to_json(&PasswordWrap { kdf, key })?;
                self.inner.replace_wrap("password_wrap", &wrap)?;
                // From here on the password is required. A leftover keychain entry is
                // useless, because what it unwrapped is gone.
                self.inner.device_keys.delete(&self.inner.name())
            }
            None => {
                let wrap =
                    save_device_key(&*self.inner.device_keys, &self.inner.name(), &self.key)?;
                self.inner.replace_wrap("device_wrap", &wrap)
            }
        }
    }

    /// Forgets the key. Returns `None` when there is no password to unlock it with.
    pub fn lock(self) -> Result<Option<LockedVault>> {
        Ok(self.has_password()?.then_some(LockedVault(self.inner)))
    }

    /// All records of one type, oldest first.
    pub fn list<T: Record>(&self) -> Result<Vec<T>> {
        let db = self.inner.db.lock();
        let mut query = db.prepare_cached(
            "SELECT id, revision, updated_at, data FROM records
             WHERE kind = ?1 AND data IS NOT NULL ORDER BY id",
        )?;
        let rows = query.query_map([T::KIND], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
        rows.map(|row| {
            let (id, revision, updated_at, data): (Vec<u8>, i64, i64, Vec<u8>) = row?;
            self.decrypt(&id, revision, updated_at, &data)
        })
        .collect()
    }

    pub fn get<T: Record>(&self, id: Uuid) -> Result<T> {
        let row: Option<(i64, i64, Vec<u8>)> = self
            .inner
            .db
            .lock()
            .query_row(
                "SELECT revision, updated_at, data FROM records
                 WHERE id = ?1 AND kind = ?2 AND data IS NOT NULL",
                params![id.as_bytes(), T::KIND],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let (revision, updated_at, data) = row.ok_or(Error::NotFound)?;
        self.decrypt(id.as_bytes(), revision, updated_at, &data)
    }

    /// Adds or replaces a record.
    pub fn put<T: Record>(&self, record: &T) -> Result<()> {
        self.write(|w| w.put(record))
    }

    pub fn delete<T: Record>(&self, id: Uuid) -> Result<()> {
        self.write(|w| w.delete::<T>(id))
    }

    /// Runs several changes as one: either all of them are stored or none.
    pub fn write<R>(&self, change: impl FnOnce(&Writer<'_>) -> Result<R>) -> Result<R> {
        let mut db = self.inner.db.lock();
        let tx = db.transaction()?;
        let result = change(&Writer {
            vault: self,
            tx: &tx,
        })?;
        tx.commit()?;
        Ok(result)
    }

    fn decrypt<T: Record>(
        &self,
        id: &[u8],
        revision: i64,
        updated_at: i64,
        data: &[u8],
    ) -> Result<T> {
        let context = self.context(T::KIND, id, revision, updated_at);
        let json = self.key.open(data, &context).ok_or(Error::Damaged)?;
        serde_json::from_slice(&json).map_err(|_| Error::Damaged)
    }

    /// Ties the encrypted data to its row, so rows cannot be swapped or relabelled.
    fn context(&self, kind: u8, id: &[u8], revision: i64, updated_at: i64) -> Vec<u8> {
        let mut context = b"termirust record 1".to_vec();
        context.extend_from_slice(&self.inner.vault_id);
        context.push(kind);
        context.extend_from_slice(id);
        context.extend_from_slice(&revision.to_be_bytes());
        context.extend_from_slice(&updated_at.to_be_bytes());
        context
    }
}

pub struct Writer<'a> {
    vault: &'a Vault,
    tx: &'a Transaction<'a>,
}

impl Writer<'_> {
    pub fn put<T: Record>(&self, record: &T) -> Result<()> {
        let id = record.uuid();
        let revision = self.next_revision(id)?;
        let now = now_millis();
        let context = self.vault.context(T::KIND, id.as_bytes(), revision, now);
        let data = self.vault.key.seal(&to_json(record)?, &context)?;
        self.store(id, T::KIND, revision, now, Some(data))
    }

    /// Adds a record unless one with its id exists. Returns whether it was added.
    pub fn add<T: Record>(&self, record: &T) -> Result<bool> {
        let exists = self
            .tx
            .prepare_cached("SELECT 1 FROM records WHERE id = ?1 AND data IS NOT NULL")?
            .exists([record.uuid().as_bytes()])?;
        if !exists {
            self.put(record)?;
        }
        Ok(!exists)
    }

    /// Keeps an empty row, so that syncing can tell other devices about the deletion.
    pub fn delete<T: Record>(&self, id: Uuid) -> Result<()> {
        let revision = self.next_revision(id)?;
        self.store(id, T::KIND, revision, now_millis(), None)
    }

    fn next_revision(&self, id: Uuid) -> Result<i64> {
        let current: Option<i64> = self
            .tx
            .prepare_cached("SELECT revision FROM records WHERE id = ?1")?
            .query_row([id.as_bytes()], |row| row.get(0))
            .optional()?;
        Ok(current.unwrap_or(0) + 1)
    }

    fn store(
        &self,
        id: Uuid,
        kind: u8,
        revision: i64,
        updated_at: i64,
        data: Option<Vec<u8>>,
    ) -> Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO records (id, kind, revision, updated_at, data)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (id) DO UPDATE SET
                   kind = excluded.kind, revision = excluded.revision,
                   updated_at = excluded.updated_at, data = excluded.data",
            )?
            .execute(params![id.as_bytes(), kind, revision, updated_at, data])?;
        Ok(())
    }
}

impl LockedVault {
    /// Slow on purpose: call it off the UI thread.
    pub fn unlock(&self, password: &Secret) -> Result<Vault> {
        Ok(Vault {
            key: self.0.unwrap_with(password)?,
            inner: self.0.clone(),
        })
    }
}

impl Inner {
    /// The name of the vault's keychain entry.
    fn name(&self) -> String {
        entry_name(&self.vault_id)
    }

    fn unwrap_with(&self, password: &Secret) -> Result<Key> {
        let wrap = get_meta(&self.db.lock(), "password_wrap")?.ok_or(Error::Damaged)?;
        let wrap: PasswordWrap = serde_json::from_slice(&wrap).map_err(|_| Error::Damaged)?;
        wrap.kdf
            .derive(password)?
            .open(&wrap.key, PASSWORD_CONTEXT)
            .and_then(|key| Key::from_slice(&key))
            .ok_or(Error::WrongPassword)
    }

    /// Stores one wrapped key and removes the other in a single step.
    fn replace_wrap(&self, name: &str, wrap: &[u8]) -> Result<()> {
        let mut db = self.db.lock();
        let tx = db.transaction()?;
        tx.execute(
            "DELETE FROM meta WHERE name IN ('device_wrap', 'password_wrap')",
            [],
        )?;
        set_meta(&tx, name, wrap)?;
        tx.commit()?;
        Ok(())
    }
}

fn create(mut db: Connection, device_keys: Arc<dyn DeviceKeys>) -> Result<Vault> {
    let vault_id = random()?;
    let key = Key::generate()?;
    let wrap = save_device_key(&*device_keys, &entry_name(&vault_id), &key)?;

    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE meta (name TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;
         CREATE TABLE records (
           id BLOB PRIMARY KEY,
           kind INTEGER NOT NULL,
           revision INTEGER NOT NULL,
           updated_at INTEGER NOT NULL,
           data BLOB
         ) WITHOUT ROWID;
         CREATE INDEX records_by_kind ON records (kind);",
    )?;
    set_meta(&tx, "vault_id", &vault_id)?;
    set_meta(&tx, "device_wrap", &wrap)?;
    tx.pragma_update(None, "user_version", FORMAT)?;
    tx.commit()?;

    Ok(Vault {
        inner: Arc::new(Inner {
            db: Mutex::new(db),
            vault_id,
            device_keys,
        }),
        key,
    })
}

/// Puts a new device key into the keychain and returns the vault key wrapped with it.
fn save_device_key(device_keys: &dyn DeviceKeys, name: &str, vault_key: &Key) -> Result<Vec<u8>> {
    let device_key = Key::generate()?;
    device_keys.save(name, device_key.as_bytes())?;
    // The vault would be lost if the keychain had not really kept the key.
    let stored = device_keys.load(name)?;
    if stored.as_ref().map(|k| k.as_slice()) != Some(device_key.as_bytes()) {
        return Err(Error::Keychain("the key was not stored".into()));
    }
    device_key.seal(vault_key.as_bytes(), DEVICE_CONTEXT)
}

fn entry_name(vault_id: &[u8; 16]) -> String {
    format!("vault {}", Uuid::from_bytes(*vault_id).simple())
}

fn get_meta(db: &Connection, name: &str) -> Result<Option<Vec<u8>>> {
    Ok(db
        .query_row("SELECT value FROM meta WHERE name = ?1", [name], |row| {
            row.get(0)
        })
        .optional()?)
}

fn set_meta(db: &Connection, name: &str, value: &[u8]) -> Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO meta (name, value) VALUES (?1, ?2)",
        params![name, value],
    )?;
    Ok(())
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_millis() as i64)
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    // On Windows the user's profile folder is already private.
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Host, HostId, Identity, IdentityId, Settings};
    use std::collections::HashMap;
    use zeroize::Zeroizing;

    #[derive(Default)]
    struct MemoryKeys(Mutex<HashMap<String, Vec<u8>>>);

    impl DeviceKeys for MemoryKeys {
        fn load(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
            Ok(self.0.lock().get(name).cloned().map(Zeroizing::new))
        }
        fn save(&self, name: &str, key: &[u8]) -> Result<()> {
            self.0.lock().insert(name.into(), key.into());
            Ok(())
        }
        fn delete(&self, name: &str) -> Result<()> {
            self.0.lock().remove(name);
            Ok(())
        }
    }

    struct Fixture {
        dir: tempfile::TempDir,
        keys: Arc<MemoryKeys>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().expect("temp dir"),
                keys: Arc::default(),
            }
        }

        fn path(&self) -> std::path::PathBuf {
            self.dir.path().join("vault.db")
        }

        fn open(&self) -> Result<Opened> {
            Vault::open(&self.path(), self.keys.clone())
        }

        fn unlocked(&self) -> Vault {
            match self.open().expect("opens") {
                Opened::Unlocked(vault) => vault,
                Opened::Locked(_) => panic!("locked"),
            }
        }
    }

    fn host(label: &str) -> Host {
        Host {
            id: HostId::new(),
            label: label.into(),
            address: "secret-host.example".into(),
            group: None,
            tags: vec!["db".into()],
            notes: String::new(),
            settings: Settings::default(),
        }
    }

    #[test]
    fn records_survive_reopening() {
        let f = Fixture::new();
        let mut a = host("a");
        let b = host("b");
        let vault = f.unlocked();
        vault
            .write(|w| {
                w.put(&a)?;
                w.put(&b)
            })
            .expect("stored");
        a.label = "changed".into();
        vault.put(&a).expect("stored");
        vault.delete::<Host>(b.id.uuid()).expect("deleted");
        drop(vault);

        let vault = f.unlocked();
        assert_eq!(vault.list::<Host>().expect("list"), [a]);
        assert!(matches!(
            vault.get::<Host>(b.id.uuid()),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn adding_does_not_replace_but_restores() {
        let f = Fixture::new();
        let vault = f.unlocked();
        let mut a = host("a");
        assert!(vault.write(|w| w.add(&a)).expect("stored"));
        a.label = "b".into();
        assert!(!vault.write(|w| w.add(&a)).expect("skipped"));
        assert_eq!(vault.list::<Host>().expect("list")[0].label, "a");
        vault.delete::<Host>(a.id.uuid()).expect("deleted");
        assert!(vault.write(|w| w.add(&a)).expect("stored"));
    }

    #[test]
    fn file_contains_no_plaintext() {
        let f = Fixture::new();
        let vault = f.unlocked();
        vault.put(&host("my-label")).expect("stored");
        vault
            .put(&Identity {
                id: IdentityId::new(),
                label: String::new(),
                username: "root-user".into(),
                password: Some(Secret::new("hunter2")),
                key: None,
            })
            .expect("stored");
        drop(vault);
        let file = std::fs::read(f.path()).expect("file");
        for text in ["secret-host", "my-label", "root-user", "hunter2"] {
            let found = file.windows(text.len()).any(|w| w == text.as_bytes());
            assert!(!found, "{text} is readable");
        }
    }

    #[test]
    fn failed_changes_leave_nothing_behind() {
        let f = Fixture::new();
        let vault = f.unlocked();
        let result: Result<()> = vault.write(|w| {
            w.put(&host("a"))?;
            Err(Error::NotFound)
        });
        assert!(result.is_err());
        assert!(vault.list::<Host>().expect("list").is_empty());
    }

    #[test]
    fn master_password_replaces_the_device_key() {
        let f = Fixture::new();
        let vault = f.unlocked();
        vault.put(&host("a")).expect("stored");
        let password = Secret::new("doğru parola");
        vault.set_password(Some(&password)).expect("set");
        assert!(f.keys.0.lock().is_empty());
        drop(vault);

        let Opened::Locked(locked) = f.open().expect("opens") else {
            panic!("not locked");
        };
        assert!(matches!(
            locked.unlock(&Secret::new("wrong")),
            Err(Error::WrongPassword)
        ));
        let vault = locked.unlock(&password).expect("unlocks");
        assert_eq!(vault.list::<Host>().expect("list").len(), 1);

        vault.set_password(None).expect("removed");
        drop((vault, locked));
        assert_eq!(f.unlocked().list::<Host>().expect("list").len(), 1);
    }

    #[test]
    fn missing_device_key_does_not_reset_the_vault() {
        let f = Fixture::new();
        f.unlocked().put(&host("a")).expect("stored");
        let keys = std::mem::take(&mut *f.keys.0.lock());
        assert!(matches!(f.open(), Err(Error::DeviceKeyMissing)));
        *f.keys.0.lock() = keys;
        assert_eq!(f.unlocked().list::<Host>().expect("list").len(), 1);
    }

    #[test]
    fn swapped_rows_are_detected() {
        let f = Fixture::new();
        let vault = f.unlocked();
        let (a, b) = (host("a"), host("b"));
        vault.put(&a).expect("stored");
        vault.put(&b).expect("stored");
        vault
            .inner
            .db
            .lock()
            .execute(
                "UPDATE records SET data = (SELECT data FROM records WHERE id = ?1) WHERE id = ?2",
                params![a.id.uuid().as_bytes(), b.id.uuid().as_bytes()],
            )
            .expect("tampered");
        assert!(matches!(
            vault.get::<Host>(b.id.uuid()),
            Err(Error::Damaged)
        ));
    }

    #[test]
    fn newer_vaults_are_not_touched() {
        let f = Fixture::new();
        drop(f.unlocked());
        Connection::open(f.path())
            .and_then(|db| db.pragma_update(None, "user_version", FORMAT + 1))
            .expect("changed");
        assert!(matches!(f.open(), Err(Error::NewerFormat)));
    }

    /// Uses the real keychain, which CI machines may not have:
    /// `cargo test -p termirust-vault -- --ignored`
    #[test]
    #[ignore = "writes a temporary entry to the system keychain"]
    fn system_keychain_round_trip() {
        let f = Fixture::new();
        let keys = Arc::new(crate::OsKeychain::new().expect("keychain"));
        let open = || match Vault::open(&f.path(), keys.clone()).expect("opens") {
            Opened::Unlocked(vault) => vault,
            Opened::Locked(_) => panic!("locked"),
        };
        open().put(&host("a")).expect("stored");
        let vault = open();
        assert_eq!(vault.list::<Host>().expect("list").len(), 1);
        keys.delete(&vault.inner.name()).expect("cleaned up");
    }
}
