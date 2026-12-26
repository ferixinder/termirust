use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{Kdf, Key, decode, encode, random};
use crate::device::DeviceKeys;
use crate::model::Record;
use crate::{Error, Result, Secret};

const FORMAT: i64 = 1;
const DEVICE_CONTEXT: &[u8] = b"termirust vault key, device";
const PASSWORD_CONTEXT: &[u8] = b"termirust vault key, password";

/// The vault key wrapped by a key in the system keychain.
#[derive(Serialize, Deserialize)]
struct DeviceWrap {
    /// Names the keychain entry. Every wrap gets an entry of its own, so that no crash can
    /// leave a wrap whose key was already replaced.
    entry: Uuid,
    key: Vec<u8>,
}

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
    /// Missing while the vault is locked.
    key: RwLock<Option<Key>>,
}

pub enum Opened {
    Unlocked(Vault),
    /// A master password is set.
    Locked(LockedVault),
}

pub struct LockedVault(Arc<Inner>);

/// An open vault. Cheap to clone; all clones share one database connection and are locked
/// together.
#[derive(Clone)]
pub struct Vault(Arc<Inner>);

impl Vault {
    /// Opens the vault at `path` and creates it if there is none.
    pub fn open(path: &Path, device_keys: Arc<dyn DeviceKeys>) -> Result<Opened> {
        prepare_file(path)?;
        let mut db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(3))?;
        // A rollback journal together with overwriting deleted content leaves no old
        // wrapped keys or records behind.
        db.pragma_update_and_check(None, "journal_mode", "DELETE", |_| Ok(()))?;
        db.pragma_update(None, "secure_delete", true)?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.pragma_update(None, "temp_store", "MEMORY")?;

        if format(&db)? == 0
            && let Some((vault_id, key)) = create(&mut db, &*device_keys)?
        {
            return Ok(Opened::Unlocked(Self(Arc::new(Inner {
                db: Mutex::new(db),
                vault_id,
                device_keys,
                key: RwLock::new(Some(key)),
            }))));
        }
        match format(&db)? {
            FORMAT => {}
            newer if newer > FORMAT => return Err(Error::NewerFormat),
            _ => return Err(Error::Damaged),
        }

        let tx = db.transaction()?;
        let vault_id = get_meta(&tx, "vault_id")?
            .and_then(|id| id.try_into().ok())
            .ok_or(Error::Damaged)?;
        let device_wrap = get_meta(&tx, "device_wrap")?;
        let has_password = get_meta(&tx, "password_wrap")?.is_some();
        tx.finish()?;

        let inner = Arc::new(Inner {
            db: Mutex::new(db),
            vault_id,
            device_keys,
            key: RwLock::new(None),
        });
        if has_password {
            return Ok(Opened::Locked(LockedVault(inner)));
        }
        let wrap: DeviceWrap = decode(&device_wrap.ok_or(Error::Damaged)?)?;
        let device_key = inner
            .device_keys
            .load(&entry_name(wrap.entry))?
            .ok_or(Error::DeviceKeyMissing)?;
        let key = Key::from_slice(&device_key)
            .and_then(|k| k.open(&wrap.key, DEVICE_CONTEXT))
            .and_then(|k| Key::from_slice(&k))
            .ok_or(Error::Damaged)?;
        *inner.key.write() = Some(key);
        Ok(Opened::Unlocked(Self(inner)))
    }

    pub fn has_password(&self) -> Result<bool> {
        let db = self.0.db.lock();
        Ok(get_meta(&db, "password_wrap")?.is_some())
    }

    /// Checks a password without changing anything.
    pub fn verify_password(&self, password: &Secret) -> Result<bool> {
        match self.0.unwrap_with(password) {
            Ok(_) => Ok(true),
            Err(Error::WrongPassword) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Sets, changes or removes the master password. Slow on purpose: call it off the
    /// UI thread.
    pub fn set_password(&self, password: Option<&Secret>) -> Result<()> {
        let key = self.key()?;
        let device_keys = &*self.0.device_keys;
        let old = self.0.device_entry()?;
        match (password, old) {
            (Some(password), old) => {
                let kdf = Kdf::new()?;
                let key = kdf
                    .derive(password)?
                    .seal(key.as_bytes(), PASSWORD_CONTEXT)?;
                self.0
                    .replace_wrap("password_wrap", &encode(&PasswordWrap { kdf, key })?)?;
                // The password is in force from here on. If this fails, the entry stays
                // behind, but what it could unwrap is gone.
                if let Some(old) = old {
                    let _ = device_keys.delete(&entry_name(old));
                }
                Ok(())
            }
            (None, Some(_)) => Ok(()),
            (None, None) => {
                let wrap = wrap_for_device(device_keys, &key)?;
                let stored = encode(&wrap).and_then(|w| self.0.replace_wrap("device_wrap", &w));
                if stored.is_err() {
                    let _ = device_keys.delete(&entry_name(wrap.entry));
                }
                stored
            }
        }
    }

    /// Forgets the key in all clones, whose use then fails with [`Error::Locked`]. Returns
    /// `None` and changes nothing when there is no password to unlock the vault with.
    pub fn lock(&self) -> Result<Option<LockedVault>> {
        if !self.has_password()? {
            return Ok(None);
        }
        *self.0.key.write() = None;
        Ok(Some(LockedVault(self.0.clone())))
    }

    fn key(&self) -> Result<Key> {
        self.0.key.read().clone().ok_or(Error::Locked)
    }

    /// All records of one type, oldest first.
    pub fn list<T: Record>(&self) -> Result<Vec<T>> {
        let key = self.key()?;
        let db = self.0.db.lock();
        let mut query = db.prepare_cached(
            "SELECT id, revision, updated_at, data FROM records
             WHERE kind = ?1 AND data IS NOT NULL ORDER BY id",
        )?;
        let rows = query.query_map([T::KIND], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
        rows.map(|row| {
            let (id, revision, updated_at, data): (Vec<u8>, i64, i64, Vec<u8>) = row?;
            self.decrypt(&key, &id, revision, updated_at, &data)
        })
        .collect()
    }

    pub fn get<T: Record>(&self, id: Uuid) -> Result<T> {
        let row: Option<(i64, i64, Vec<u8>)> = self
            .0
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
        self.decrypt(&self.key()?, id.as_bytes(), revision, updated_at, &data)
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
        let key = self.key()?;
        let mut db = self.0.db.lock();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = change(&Writer {
            vault: self,
            key,
            tx: &tx,
        })?;
        tx.commit()?;
        Ok(result)
    }

    fn decrypt<T: Record>(
        &self,
        key: &Key,
        id: &[u8],
        revision: i64,
        updated_at: i64,
        data: &[u8],
    ) -> Result<T> {
        let context = self.context(T::KIND, id, revision, updated_at);
        decode(&key.open(data, &context).ok_or(Error::Damaged)?)
    }

    /// Ties the encrypted data to its row, so rows cannot be swapped or relabelled.
    fn context(&self, kind: u8, id: &[u8], revision: i64, updated_at: i64) -> Vec<u8> {
        let mut context = b"termirust record 1".to_vec();
        context.extend_from_slice(&self.0.vault_id);
        context.push(kind);
        context.extend_from_slice(id);
        context.extend_from_slice(&revision.to_be_bytes());
        context.extend_from_slice(&updated_at.to_be_bytes());
        context
    }
}

pub struct Writer<'a> {
    vault: &'a Vault,
    key: Key,
    tx: &'a Transaction<'a>,
}

impl Writer<'_> {
    pub fn put<T: Record>(&self, record: &T) -> Result<()> {
        let id = record.uuid();
        let revision = self.next_revision(id)?;
        let now = now_millis();
        let context = self.vault.context(T::KIND, id.as_bytes(), revision, now);
        let data = self.key.seal(&encode(record)?, &context)?;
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
        current.unwrap_or(0).checked_add(1).ok_or(Error::Damaged)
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
        let key = self.0.unwrap_with(password)?;
        *self.0.key.write() = Some(key);
        Ok(Vault(self.0.clone()))
    }
}

impl Inner {
    /// The keychain entry in use, if there is no password.
    fn device_entry(&self) -> Result<Option<Uuid>> {
        let wrap = get_meta(&self.db.lock(), "device_wrap")?;
        wrap.map(|wrap| decode::<DeviceWrap>(&wrap).map(|wrap| wrap.entry))
            .transpose()
    }

    fn unwrap_with(&self, password: &Secret) -> Result<Key> {
        let wrap = get_meta(&self.db.lock(), "password_wrap")?.ok_or(Error::Damaged)?;
        let wrap: PasswordWrap = decode(&wrap)?;
        wrap.kdf
            .derive(password)?
            .open(&wrap.key, PASSWORD_CONTEXT)
            .and_then(|key| Key::from_slice(&key))
            .ok_or(Error::WrongPassword)
    }

    /// Stores one wrapped key and removes the other in a single step.
    fn replace_wrap(&self, name: &str, wrap: &[u8]) -> Result<()> {
        let mut db = self.db.lock();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM meta WHERE name IN ('device_wrap', 'password_wrap')",
            [],
        )?;
        set_meta(&tx, name, wrap)?;
        tx.commit()?;
        Ok(())
    }
}

fn format(db: &Connection) -> Result<i64> {
    Ok(db.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

/// Fills an empty database. Returns `None` if another process did that first.
fn create(db: &mut Connection, device_keys: &dyn DeviceKeys) -> Result<Option<([u8; 16], Key)>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if format(&tx)? != 0 {
        return Ok(None);
    }
    let vault_id = random()?;
    let key = Key::generate()?;
    let wrap = wrap_for_device(device_keys, &key)?;
    let stored = encode(&wrap).and_then(|encoded| {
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
        set_meta(&tx, "device_wrap", &encoded)?;
        tx.pragma_update(None, "user_version", FORMAT)?;
        tx.commit()?;
        Ok(())
    });
    if stored.is_err() {
        let _ = device_keys.delete(&entry_name(wrap.entry));
    }
    stored.map(|()| Some((vault_id, key)))
}

/// Puts a new device key into the keychain and wraps the vault key with it.
fn wrap_for_device(device_keys: &dyn DeviceKeys, vault_key: &Key) -> Result<DeviceWrap> {
    let entry = Uuid::from_bytes(random()?);
    let name = entry_name(entry);
    let device_key = Key::generate()?;
    device_keys.save(&name, device_key.as_bytes())?;
    // The vault would be lost if the keychain had not really kept the key.
    let stored = device_keys.load(&name)?;
    if stored.as_ref().map(|k| k.as_slice()) != Some(device_key.as_bytes()) {
        return Err(Error::Keychain("the key was not stored".into()));
    }
    let key = device_key.seal(vault_key.as_bytes(), DEVICE_CONTEXT)?;
    Ok(DeviceWrap { entry, key })
}

fn entry_name(entry: Uuid) -> String {
    format!("vault {}", entry.simple())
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

/// Creates the folder and the file so that only the user can read them.
fn prepare_file(path: &Path) -> std::io::Result<()> {
    let mut dir = std::fs::DirBuilder::new();
    dir.recursive(true);
    // On Windows the user's profile folder is already private.
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
    if let Some(parent) = path.parent() {
        dir.create(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut options = std::fs::OpenOptions::new();
        let file = options.append(true).create(true).mode(0o600).open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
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
    fn locking_affects_all_clones() {
        let f = Fixture::new();
        let vault = f.unlocked();
        assert!(vault.lock().expect("no password").is_none());
        let password = Secret::new("p");
        vault.set_password(Some(&password)).expect("set");
        let clone = vault.clone();
        let locked = vault.lock().expect("locks").expect("has a password");
        assert!(matches!(clone.list::<Host>(), Err(Error::Locked)));
        assert!(matches!(clone.put(&host("a")), Err(Error::Locked)));
        locked.unlock(&password).expect("unlocks");
        clone.put(&host("a")).expect("stored");
    }

    #[test]
    fn failed_password_changes_keep_the_vault_usable() {
        let f = Fixture::new();
        let vault = f.unlocked();
        let password = Secret::new("p");
        // Another process keeps the file busy.
        let other = Connection::open(f.path()).expect("opens");
        vault.0.db.lock().busy_timeout(Duration::ZERO).expect("set");
        other.execute_batch("BEGIN IMMEDIATE").expect("busy");
        assert!(vault.set_password(Some(&password)).is_err());
        assert_eq!(f.keys.0.lock().len(), 1);
        other.execute_batch("COMMIT").expect("free");
        vault.set_password(Some(&password)).expect("set");

        other.execute_batch("BEGIN IMMEDIATE").expect("busy");
        assert!(vault.set_password(None).is_err());
        assert!(f.keys.0.lock().is_empty());
        other.execute_batch("COMMIT").expect("free");
        assert!(matches!(f.open(), Ok(Opened::Locked(_))));
        vault.set_password(None).expect("removed");
        vault.set_password(None).expect("nothing to do");
        f.unlocked();
        assert_eq!(f.keys.0.lock().len(), 1);
    }

    #[test]
    fn several_processes_can_create_the_vault_at_once() {
        let f = Fixture::new();
        std::thread::scope(|scope| {
            for i in 0..8 {
                let f = &f;
                scope.spawn(move || f.unlocked().put(&host(&i.to_string())).expect("stored"));
            }
        });
        assert_eq!(f.unlocked().list::<Host>().expect("list").len(), 8);
        assert_eq!(f.keys.0.lock().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_user_can_read_the_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let f = Fixture::new();
        f.unlocked();
        let mode = std::fs::metadata(f.path())
            .expect("file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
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
            .0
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
        let entry = vault.0.device_entry().expect("read").expect("entry");
        keys.delete(&entry_name(entry)).expect("cleaned up");
    }
}
