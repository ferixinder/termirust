use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{Kdf, Key, decode, encode, random};
use crate::device::DeviceKeys;
use crate::model::Record;
use crate::{Error, KnownHost, Result, Secret};

const FORMAT: i64 = 1;
/// With a table for syncing, which version 1 would forget when the password changes.
const SYNC_FORMAT: i64 = 2;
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

/// The vault key and the id it is known by. Every password change replaces both, so an old
/// copy of the file together with its old keychain entry or password opens nothing newer.
#[derive(Clone)]
struct Session {
    key: Key,
    id: [u8; 16],
}

/// Lock order: `db` before `session`. All use of the vault key happens while `db` is locked,
/// so nothing uses it any more once [`Vault::lock`] returns.
struct Inner {
    db: Mutex<Connection>,
    /// How often the vault was locked. Only changed while `db` is locked.
    locks: AtomicU64,
    vault_id: [u8; 16],
    device_keys: Arc<dyn DeviceKeys>,
    /// Missing while the vault is locked.
    session: RwLock<Option<Session>>,
}

pub enum Opened {
    Unlocked(Vault),
    /// A master password is set.
    Locked(LockedVault),
}

pub struct LockedVault(Arc<Inner>);

/// An open vault. Cheap to clone; all clones share one database connection and are locked
/// together. They stay locked: only the vault returned by [`LockedVault::unlock`] works again,
/// so work from before cannot go on afterwards.
#[derive(Clone)]
pub struct Vault(Arc<Inner>, u64);

impl Vault {
    /// Opens the vault at `path` and creates it if there is none.
    pub fn open(path: &Path, device_keys: Arc<dyn DeviceKeys>) -> Result<Opened> {
        // An absolute path is never one of SQLite's special names.
        let path = &std::path::absolute(path)?;
        prepare_file(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut db = Connection::open_with_flags(path, flags)?;
        db.busy_timeout(Duration::from_secs(3))?;
        db.pragma_update(None, "trusted_schema", false)?;
        // Before anything that could change the file.
        if format(&db)? > SYNC_FORMAT {
            return Err(Error::NewerFormat);
        }
        // A rollback journal together with overwriting deleted content leaves no old
        // wrapped keys or records behind.
        let journal: String =
            db.pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))?;
        if !journal.eq_ignore_ascii_case("delete") {
            return Err(Error::Damaged);
        }
        db.pragma_update(None, "secure_delete", true)?;
        db.pragma_update(None, "synchronous", "EXTRA")?;
        db.pragma_update(None, "temp_store", "MEMORY")?;

        if format(&db)? == 0
            && let Some((vault_id, session)) = create(&mut db, &*device_keys)?
        {
            let inner = Inner {
                db: Mutex::new(db),
                locks: AtomicU64::new(0),
                vault_id,
                device_keys,
                session: RwLock::new(Some(session)),
            };
            return Ok(Opened::Unlocked(Self(Arc::new(inner), 0)));
        }
        if !(FORMAT..=SYNC_FORMAT).contains(&format(&db)?) {
            return Err(Error::Damaged);
        }

        let tx = db.transaction()?;
        check_schema(&tx)?;
        let vault_id = get_id(&tx, "vault_id")?;
        let id = get_id(&tx, "key_id")?;
        let device_wrap = get_meta(&tx, "device_wrap")?;
        let has_password = get_meta(&tx, "password_wrap")?.is_some();
        tx.finish()?;

        let inner = Arc::new(Inner {
            db: Mutex::new(db),
            locks: AtomicU64::new(0),
            vault_id,
            device_keys,
            session: RwLock::new(None),
        });
        match (device_wrap, has_password) {
            (None, true) => Ok(Opened::Locked(LockedVault(inner))),
            (Some(wrap), false) => {
                let wrap: DeviceWrap = decode(&wrap)?;
                let key = wrap
                    .open(&*inner.device_keys, &vault_id, &id)?
                    .ok_or(Error::DeviceKeyMissing)?;
                inner.start(&inner.db.lock(), Session { key, id });
                Ok(Opened::Unlocked(Self(inner, 0)))
            }
            _ => Err(Error::Damaged),
        }
    }

    /// The key for use with `db`, unless this vault was locked at any time.
    fn session(&self, db: &Connection) -> Result<Session> {
        self.check_locks()?;
        self.0.session(db)
    }

    /// Only meaningful while `db` is locked.
    fn check_locks(&self) -> Result<()> {
        if self.0.locks.load(Ordering::Relaxed) == self.1 {
            Ok(())
        } else {
            Err(Error::Locked)
        }
    }

    /// Fails with [`Error::Locked`] after a lock. Worth asking before slow work.
    pub fn check_open(&self) -> Result<()> {
        self.session(&self.0.db.lock()).map(drop)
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

    /// Sets, changes or removes the master password. This also replaces the vault key and
    /// encrypts everything again. Slow on purpose: call it off the UI thread.
    ///
    /// Other processes that have the vault open get [`Error::Locked`] afterwards. Copies of
    /// the file from before a password was set need the old keychain entry, which is deleted
    /// so that nobody can open them without the password. That includes the user.
    pub fn set_password(&self, password: Option<&Secret>) -> Result<()> {
        let inner = &*self.0;
        let old = self.session(&inner.db.lock())?.id;
        let new = Session {
            key: Key::generate()?,
            id: random()?,
        };
        if let Some(password) = password {
            if password.expose().is_empty() {
                return Err(Error::EmptyPassword);
            }
            let kdf = Kdf::new()?;
            let context = wrap_context(b"password", &inner.vault_id, &new.id, &[]);
            let key = kdf.derive(password)?.seal(new.key.as_bytes(), &context)?;
            let wrap = encode(&PasswordWrap { kdf, key })?;
            return self.replace_key(old, new, "password_wrap", &wrap, &mut false);
        }
        if !self.has_password()? {
            return Ok(());
        }
        let device_keys = &*inner.device_keys;
        let wrap = DeviceWrap::new(device_keys, &inner.vault_id, &new)?;
        let mut committing = false;
        let stored = encode(&wrap)
            .and_then(|w| self.replace_key(old, new, "device_wrap", &w, &mut committing));
        // A failed commit can still have reached the disk, and then the entry is needed.
        if stored.is_err() && !committing {
            let _ = device_keys.delete(&entry_name(wrap.entry));
        }
        stored
    }

    /// Encrypts everything with a new key, whose wrapped form replaces the old one.
    /// `committing` is set once the outcome of an error is uncertain.
    fn replace_key(
        &self,
        old: [u8; 16],
        new: Session,
        name: &str,
        wrap: &[u8],
        committing: &mut bool,
    ) -> Result<()> {
        let mut db = self.0.db.lock();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Locked or changed while the new key was being prepared.
        let old = self.session(&tx).and_then(|session| match session.id {
            id if id == old => Ok(session),
            _ => Err(Error::Locked),
        })?;
        check_schema(&tx)?;

        let mut retired = match get_meta(&tx, "retired")? {
            Some(sealed) => self.0.open_retired(&sealed, &old)?,
            None => Vec::new(),
        };
        if let Some(wrap) = get_meta(&tx, "device_wrap")? {
            let wrap: DeviceWrap = decode(&wrap)?;
            // Only an entry that really belongs to this vault may be deleted.
            let opened = wrap.open(&*self.0.device_keys, &self.0.vault_id, &old.id);
            if matches!(opened, Ok(Some(key)) if key.as_bytes() == old.key.as_bytes()) {
                retired.push(wrap.entry);
            }
        }

        type Row = (Vec<u8>, u8, i64, i64, Vec<u8>);
        let rows: Vec<Row> = tx
            .prepare(
                "SELECT id, kind, revision, updated_at, data FROM records
                 WHERE data IS NOT NULL",
            )?
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        for (id, kind, revision, updated_at, data) in rows {
            let context = self.0.context(kind, &id, revision, updated_at);
            let record = old.key.open(&data, &context).ok_or(Error::Damaged)?;
            tx.prepare_cached("UPDATE records SET data = ?2 WHERE id = ?1")?
                .execute(params![id, new.key.seal(&record, &context)?])?;
        }

        if format(&tx)? == SYNC_FORMAT {
            let parts: Vec<(String, i64, Vec<u8>)> = tx
                .prepare("SELECT name, revision, data FROM sync")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<Result<_, _>>()?;
            for (name, revision, data) in parts {
                let context = self.0.sync_context(&name, revision);
                let part = old.key.open(&data, &context).ok_or(Error::Damaged)?;
                tx.prepare_cached("UPDATE sync SET data = ?2 WHERE name = ?1")?
                    .execute(params![name, new.key.seal(&part, &context)?])?;
            }
        }

        tx.execute(
            "DELETE FROM meta WHERE name IN ('device_wrap', 'password_wrap', 'retired')",
            [],
        )?;
        set_meta(&tx, name, wrap)?;
        set_meta(&tx, "key_id", &new.id)?;
        if !retired.is_empty() {
            let context = wrap_context(b"retired", &self.0.vault_id, &new.id, &[]);
            let list = new.key.seal(&encode(&retired)?, &context)?;
            set_meta(&tx, "retired", &list)?;
        }
        *committing = true;
        tx.commit()?;
        *self.0.session.write() = Some(new);
        Ok(())
    }

    /// Forgets the key in all clones, whose use then fails with [`Error::Locked`]. Returns
    /// `None` and changes nothing when there is no password to unlock the vault with.
    pub fn lock(&self) -> Result<Option<LockedVault>> {
        let db = self.0.db.lock();
        // A late request must not lock what was unlocked since.
        self.check_locks()?;
        if get_meta(&db, "password_wrap")?.is_none() {
            return Ok(None);
        }
        *self.0.session.write() = None;
        self.0.locks.fetch_add(1, Ordering::Relaxed);
        Ok(Some(LockedVault(self.0.clone())))
    }

    /// All records of one type, oldest first.
    pub fn list<T: Record>(&self) -> Result<Vec<T>> {
        let mut db = self.0.db.lock();
        // Key and records have to come from the same state of the file.
        let tx = db.transaction()?;
        let Session { key, .. } = self.session(&tx)?;
        self.list_in(&tx, &key)
    }

    fn list_in<T: Record>(&self, tx: &Transaction<'_>, key: &Key) -> Result<Vec<T>> {
        let mut query = tx.prepare_cached(
            "SELECT id, revision, updated_at, data FROM records
             WHERE kind = ?1 AND data IS NOT NULL ORDER BY id",
        )?;
        let rows = query.query_map([T::KIND], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (id, revision, updated_at, data): (Vec<u8>, i64, i64, Vec<u8>) = row?;
            match self.decrypt(key, &id, revision, updated_at, &data) {
                Ok(record) => records.push(record),
                Err(_) if crate::local_only(T::KIND) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(records)
    }

    pub fn get<T: Record>(&self, id: Uuid) -> Result<T> {
        let mut db = self.0.db.lock();
        let tx = db.transaction()?;
        let Session { key, .. } = self.session(&tx)?;
        let row: Option<(i64, i64, Vec<u8>)> = tx
            .query_row(
                "SELECT revision, updated_at, data FROM records
                 WHERE id = ?1 AND kind = ?2 AND data IS NOT NULL",
                params![id.as_bytes(), T::KIND],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let (revision, updated_at, data) = row.ok_or(Error::NotFound)?;
        self.decrypt(&key, id.as_bytes(), revision, updated_at, &data)
    }

    /// Adds or replaces a record.
    pub fn put<T: Record>(&self, record: &T) -> Result<()> {
        self.write(|w| w.put(record))
    }

    pub fn delete<T: Record>(&self, id: Uuid) -> Result<()> {
        self.write(|w| w.delete::<T>(id))
    }

    /// Runs several changes as one: either all of them are stored or none. `change` must only
    /// use the writer; calling the vault itself in there would wait forever.
    pub fn write<R>(&self, change: impl FnOnce(&Writer<'_>) -> Result<R>) -> Result<R> {
        self.try_write(change)
    }

    /// The same for changes that can fail for other reasons too.
    pub fn try_write<R, E: From<Error>>(
        &self,
        change: impl FnOnce(&Writer<'_>) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut db = self.0.db.lock();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(Error::from)?;
        let Session { key, .. } = self.session(&tx)?;
        let result = change(&Writer {
            vault: self,
            key,
            tx: &tx,
        })?;
        tx.commit().map_err(Error::from)?;
        Ok(result)
    }

    /// Passes on every non-local record in its encoded form, also of kinds this version does not know.
    pub(crate) fn for_each_encoded(
        &self,
        mut each: impl FnMut(u8, Uuid, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut db = self.0.db.lock();
        let tx = db.transaction()?;
        let Session { key, .. } = self.session(&tx)?;
        let mut query = tx.prepare(
            "SELECT id, kind, revision, updated_at, data FROM records
             WHERE data IS NOT NULL ORDER BY id",
        )?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let (id, kind): (Vec<u8>, u8) = (row.get(0)?, row.get(1)?);
            if crate::local_only(kind) {
                continue;
            }
            let data: Vec<u8> = row.get(4)?;
            let context = self.0.context(kind, &id, row.get(2)?, row.get(3)?);
            let record = key.open(&data, &context).ok_or(Error::Damaged)?;
            let id = Uuid::from_slice(&id).map_err(|_| Error::Damaged)?;
            each(kind, id, &record)?;
        }
        Ok(())
    }

    /// Whether `path` is the file of this vault.
    pub(crate) fn is_stored_at(&self, path: &Path) -> bool {
        let db = self.0.db.lock();
        let own = db.path().and_then(|own| Path::new(own).canonicalize().ok());
        own.is_some() && own == path.canonicalize().ok()
    }

    fn decrypt<T: Record>(
        &self,
        key: &Key,
        id: &[u8],
        revision: i64,
        updated_at: i64,
        data: &[u8],
    ) -> Result<T> {
        let context = self.0.context(T::KIND, id, revision, updated_at);
        decode(&key.open(data, &context).ok_or(Error::Damaged)?)
    }
}

pub struct Writer<'a> {
    vault: &'a Vault,
    key: Key,
    tx: &'a Transaction<'a>,
}

impl Writer<'_> {
    /// Snapshot before adding any keys, so a new endpoint can have several keys.
    pub fn known_endpoints(&self) -> Result<impl Fn(&KnownHost) -> bool> {
        let endpoint = |host: &KnownHost| (host.address.to_ascii_lowercase(), host.port);
        let hosts = self.vault.list_in::<KnownHost>(self.tx, &self.key)?;
        let known: HashSet<_> = hosts.iter().map(endpoint).collect();
        Ok(move |host: &KnownHost| known.contains(&endpoint(host)))
    }

    pub fn list<T: Record>(&self) -> Result<Vec<T>> {
        self.vault.list_in(self.tx, &self.key)
    }

    pub fn put<T: Record>(&self, record: &T) -> Result<()> {
        self.put_encoded(T::KIND, record.uuid(), &encode(record)?)
    }

    /// A queued connection may finish after its host was removed.
    pub fn record_use(&self, usage: &crate::HostUse) -> Result<()> {
        if self
            .tx
            .prepare_cached(
                "SELECT 1 FROM records WHERE id = ?1 AND kind = ?2 AND data IS NOT NULL",
            )?
            .exists(params![usage.host.uuid().as_bytes(), crate::Host::KIND])?
        {
            self.put(usage)?;
        }
        Ok(())
    }

    /// What syncing keeps besides the records. It is not part of backups.
    pub fn sync_part<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        if format(self.tx)? < SYNC_FORMAT {
            return Ok(None);
        }
        let row: Option<(i64, Vec<u8>)> = self
            .tx
            .prepare_cached("SELECT revision, data FROM sync WHERE name = ?1")?
            .query_row([name], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        let Some((revision, data)) = row else {
            return Ok(None);
        };
        let context = self.vault.0.sync_context(name, revision);
        let part = self.key.open(&data, &context).ok_or(Error::Damaged)?;
        decode(&part).map(Some)
    }

    pub fn put_sync_part(&self, name: &str, part: &impl Serialize) -> Result<()> {
        self.check_transaction()?;
        if format(self.tx)? < SYNC_FORMAT {
            self.tx.execute_batch(
                "CREATE TABLE sync (
                   name TEXT PRIMARY KEY,
                   revision INTEGER NOT NULL,
                   data BLOB NOT NULL
                 ) WITHOUT ROWID;",
            )?;
            self.tx.pragma_update(None, "user_version", SYNC_FORMAT)?;
        }
        let revision: i64 = self
            .tx
            .prepare_cached("SELECT revision FROM sync WHERE name = ?1")?
            .query_row([name], |row| row.get(0))
            .optional()?
            .unwrap_or(0);
        let revision = revision.checked_add(1).ok_or(Error::Damaged)?;
        let context = self.vault.0.sync_context(name, revision);
        let data = self.key.seal(&encode(part)?, &context)?;
        self.tx
            .prepare_cached("INSERT OR REPLACE INTO sync VALUES (?1, ?2, ?3)")?
            .execute(params![name, revision, data])?;
        Ok(())
    }

    /// Forgets everything about syncing.
    pub fn delete_sync(&self) -> Result<()> {
        self.check_transaction()?;
        if format(self.tx)? == SYNC_FORMAT {
            self.tx.execute_batch("DROP TABLE sync;")?;
            self.tx.pragma_update(None, "user_version", FORMAT)?;
        }
        Ok(())
    }

    fn put_encoded(&self, kind: u8, id: Uuid, record: &[u8]) -> Result<()> {
        let revision = self.next_revision(id, kind)?;
        let now = now_millis();
        let context = self.vault.0.context(kind, id.as_bytes(), revision, now);
        let data = self.key.seal(record, &context)?;
        self.store(id, kind, revision, now, Some(data))
    }

    /// Adds a record unless one with its id exists. Returns whether it was added.
    pub fn add<T: Record>(&self, record: &T) -> Result<bool> {
        self.add_encoded(T::KIND, record.uuid(), &encode(record)?)
    }

    pub(crate) fn add_encoded(&self, kind: u8, id: Uuid, record: &[u8]) -> Result<bool> {
        let exists = self
            .tx
            .prepare_cached("SELECT 1 FROM records WHERE id = ?1 AND data IS NOT NULL")?
            .exists([id.as_bytes()])?;
        if !exists {
            self.put_encoded(kind, id, record)?;
        }
        Ok(!exists)
    }

    /// Keeps an empty row, so that syncing can tell other devices about the deletion.
    pub fn delete<T: Record>(&self, id: Uuid) -> Result<()> {
        if T::KIND == crate::Host::KIND {
            for record in self.list::<crate::HostUse>()? {
                if record.host.uuid() == id {
                    self.delete::<crate::HostUse>(record.id.uuid())?;
                }
            }
            for record in self.list::<crate::HostSystem>()? {
                if record.host.uuid() == id {
                    self.delete::<crate::HostSystem>(record.id.uuid())?;
                }
            }
        }
        let revision = self.next_revision(id, T::KIND)?;
        self.store(id, T::KIND, revision, now_millis(), None)
    }

    /// SQLite ends the transaction by itself on some errors. Whatever follows would be
    /// stored right away.
    fn check_transaction(&self) -> Result<()> {
        if self.tx.is_autocommit() {
            return Err(Error::Damaged);
        }
        Ok(())
    }

    fn next_revision(&self, id: Uuid, kind: u8) -> Result<i64> {
        self.check_transaction()?;
        let current: Option<(i64, u8)> = self
            .tx
            .prepare_cached("SELECT revision, kind FROM records WHERE id = ?1")?
            .query_row([id.as_bytes()], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        match current {
            None => Ok(1),
            Some((revision, old)) if old == kind => revision.checked_add(1).ok_or(Error::Damaged),
            Some(_) => Err(Error::Damaged),
        }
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
        loop {
            let session = self.0.unwrap_with(password)?;
            let db = self.0.db.lock();
            // Another process can change the password meanwhile.
            if get_id(&db, "key_id")? == session.id {
                self.0.start(&db, session);
                return Ok(Vault(self.0.clone(), self.0.locks.load(Ordering::Relaxed)));
            }
        }
    }
}

impl Inner {
    /// The key for use with `db`, which has to be the locked connection.
    fn session(&self, db: &Connection) -> Result<Session> {
        let session = self.session.read().clone().ok_or(Error::Locked)?;
        // Another process may have replaced the key.
        if get_id(db, "key_id")? != session.id {
            return Err(Error::Locked);
        }
        Ok(session)
    }

    /// Makes the vault usable and tidies up after earlier password changes.
    fn start(&self, db: &Connection, session: Session) {
        *self.session.write() = Some(session.clone());
        // Tried again next time if anything fails.
        let _ = self.delete_retired(db, &session);
    }

    /// Deletes keychain entries that are no longer needed. Not done right after the change:
    /// a power failure could bring back the old file, which still needs its entry.
    fn delete_retired(&self, db: &Connection, session: &Session) -> Result<()> {
        let Some(sealed) = get_meta(db, "retired")? else {
            return Ok(());
        };
        for entry in self.open_retired(&sealed, session)? {
            self.device_keys.delete(&entry_name(entry))?;
        }
        // Another process can have stored a longer list by now.
        db.execute(
            "DELETE FROM meta WHERE name = 'retired' AND value = ?1",
            [sealed],
        )?;
        Ok(())
    }

    /// The list is encrypted, so that nobody can have the entries of other vaults deleted.
    fn open_retired(&self, sealed: &[u8], session: &Session) -> Result<Vec<Uuid>> {
        let context = wrap_context(b"retired", &self.vault_id, &session.id, &[]);
        let list = session.key.open(sealed, &context).ok_or(Error::Damaged)?;
        decode(&list)
    }

    fn unwrap_with(&self, password: &Secret) -> Result<Session> {
        let (wrap, id) = {
            let mut db = self.db.lock();
            let tx = db.transaction()?;
            (get_meta(&tx, "password_wrap")?, get_id(&tx, "key_id")?)
        };
        let wrap: PasswordWrap = decode(&wrap.ok_or(Error::Damaged)?)?;
        if wrap.key.len() != Key::SEALED_LEN {
            return Err(Error::Damaged);
        }
        let context = wrap_context(b"password", &self.vault_id, &id, &[]);
        let key = wrap
            .kdf
            .derive(password)?
            .open(&wrap.key, &context)
            .and_then(|key| Key::from_slice(&key))
            .ok_or(Error::WrongPassword)?;
        Ok(Session { key, id })
    }

    /// Ties the encrypted data to its row, so rows cannot be swapped or relabelled.
    fn context(&self, kind: u8, id: &[u8], revision: i64, updated_at: i64) -> Vec<u8> {
        let mut context = b"termirust record 1".to_vec();
        context.extend_from_slice(&self.vault_id);
        context.push(kind);
        context.extend_from_slice(id);
        context.extend_from_slice(&revision.to_be_bytes());
        context.extend_from_slice(&updated_at.to_be_bytes());
        context
    }

    fn sync_context(&self, name: &str, revision: i64) -> Vec<u8> {
        let revision = revision.to_be_bytes();
        [
            b"termirust sync 1 ".as_slice(),
            &self.vault_id,
            &revision,
            name.as_bytes(),
        ]
        .concat()
    }
}

/// Ties a wrapped key to its vault, so that parts of other vaults are refused.
fn wrap_context(purpose: &[u8], vault_id: &[u8; 16], key_id: &[u8; 16], entry: &[u8]) -> Vec<u8> {
    [b"termirust vault 1 ", purpose, vault_id, key_id, entry].concat()
}

impl DeviceWrap {
    /// Puts a new device key into the keychain and wraps the vault key with it.
    fn new(device_keys: &dyn DeviceKeys, vault_id: &[u8; 16], session: &Session) -> Result<Self> {
        let entry = Uuid::from_bytes(random()?);
        let name = entry_name(entry);
        let device_key = Key::generate()?;
        let context = wrap_context(b"device", vault_id, &session.id, entry.as_bytes());
        let key = device_key.seal(session.key.as_bytes(), &context)?;
        // The vault would be lost if the keychain had not really kept the key.
        let kept = device_keys
            .save(&name, device_key.as_bytes())
            .and_then(|()| device_keys.load(&name))
            .and_then(|stored| match stored {
                Some(stored) if stored.as_slice() == device_key.as_bytes() => Ok(()),
                _ => Err(Error::Keychain("the key was not stored".into())),
            });
        if let Err(err) = kept {
            let _ = device_keys.delete(&name);
            return Err(err);
        }
        Ok(Self { entry, key })
    }

    /// Returns `None` when the keychain has no such entry.
    fn open(
        &self,
        device_keys: &dyn DeviceKeys,
        vault_id: &[u8; 16],
        key_id: &[u8; 16],
    ) -> Result<Option<Key>> {
        let Some(device_key) = device_keys.load(&entry_name(self.entry))? else {
            return Ok(None);
        };
        let context = wrap_context(b"device", vault_id, key_id, self.entry.as_bytes());
        Key::from_slice(&device_key)
            .and_then(|key| key.open(&self.key, &context))
            .and_then(|key| Key::from_slice(&key))
            .map(Some)
            .ok_or(Error::Damaged)
    }
}

fn format(db: &Connection) -> Result<i64> {
    Ok(db.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

/// Refuses files that were prepared to run code of their own on changes.
fn check_schema(db: &Connection) -> Result<()> {
    let foreign: i64 = db.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type NOT IN ('table', 'index')",
        [],
        |row| row.get(0),
    )?;
    if foreign == 0 {
        Ok(())
    } else {
        Err(Error::Damaged)
    }
}

/// Fills an empty database. Returns `None` if another process did that first.
fn create(
    db: &mut Connection,
    device_keys: &dyn DeviceKeys,
) -> Result<Option<([u8; 16], Session)>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if format(&tx)? != 0 {
        return Ok(None);
    }
    // Somebody else's database.
    let tables: i64 = tx.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
    if tables != 0 {
        return Err(Error::Damaged);
    }
    let vault_id = random()?;
    let session = Session {
        key: Key::generate()?,
        id: random()?,
    };
    let wrap = DeviceWrap::new(device_keys, &vault_id, &session)?;
    let filled = encode(&wrap).and_then(|encoded| {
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
        set_meta(&tx, "key_id", &session.id)?;
        set_meta(&tx, "device_wrap", &encoded)?;
        tx.pragma_update(None, "user_version", FORMAT)?;
        Ok(())
    });
    if let Err(err) = filled {
        let _ = device_keys.delete(&entry_name(wrap.entry));
        return Err(err);
    }
    // Even a failed commit can have reached the disk, so the entry stays then.
    tx.commit()?;
    Ok(Some((vault_id, session)))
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

fn get_id(db: &Connection, name: &str) -> Result<[u8; 16]> {
    get_meta(db, name)?
        .and_then(|id| id.try_into().ok())
        .ok_or(Error::Damaged)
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

/// Creates a folder that only the user can read.
pub(crate) fn private_dir(path: &Path) -> std::io::Result<()> {
    let mut dir = std::fs::DirBuilder::new();
    dir.recursive(true);
    // On Windows the user's profile folder is already private.
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
    dir.create(path)
}

fn prepare_file(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        private_dir(parent)?;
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
pub(crate) mod testing {
    use super::*;
    use crate::{Host, HostId, Settings};
    use std::collections::HashMap;
    use zeroize::Zeroizing;

    #[derive(Default)]
    pub struct MemoryKeys(pub Mutex<HashMap<String, Vec<u8>>>);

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

    pub struct Fixture {
        pub dir: tempfile::TempDir,
        pub keys: Arc<MemoryKeys>,
    }

    impl Fixture {
        pub fn new() -> Self {
            Self {
                dir: tempfile::tempdir().expect("temp dir"),
                keys: Arc::default(),
            }
        }

        pub fn path(&self) -> std::path::PathBuf {
            self.dir.path().join("vault.db")
        }

        pub fn open(&self) -> Result<Opened> {
            Vault::open(&self.path(), self.keys.clone())
        }

        pub fn unlocked(&self) -> Vault {
            match self.open().expect("opens") {
                Opened::Unlocked(vault) => vault,
                Opened::Locked(_) => panic!("locked"),
            }
        }
    }

    pub fn host(label: &str) -> Host {
        Host {
            id: HostId::new(),
            label: label.into(),
            address: "secret-host.example".into(),
            protocol: crate::Protocol::Ssh,
            group: None,
            tags: vec!["db".into()],
            notes: String::new(),
            settings: Settings::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::{Host, Identity, IdentityId};
    use zeroize::Zeroizing;

    #[test]
    fn local_system_follows_host() {
        let f = Fixture::new();
        let h = host("a");
        let vault = f.unlocked();
        vault.put(&h).expect("stored host");
        let mut usage = crate::HostUse {
            id: crate::UseId::new(),
            host: h.id,
            written: 0,
            connected: 1,
        };
        vault.write(|w| w.record_use(&usage)).expect("first use");
        usage.connected = 2;
        vault.write(|w| w.record_use(&usage)).expect("second use");
        let id = crate::SystemId::new();
        vault
            .put(&crate::HostSystem {
                id,
                host: h.id,
                system: crate::OperatingSystem::Ubuntu,
            })
            .expect("stored system");
        drop(vault);
        let vault = f.unlocked();
        assert_eq!(
            vault
                .get::<crate::HostSystem>(id.uuid())
                .expect("read system")
                .system,
            crate::OperatingSystem::Ubuntu
        );
        let uses = vault.list::<crate::HostUse>().expect("read usage");
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].connected, 2);
        vault.delete::<Host>(h.id.uuid()).expect("deleted host");
        vault.write(|w| w.record_use(&usage)).expect("late use");
        assert!(
            vault
                .list::<crate::HostUse>()
                .expect("listed usage")
                .is_empty()
        );
        assert!(
            vault
                .list::<crate::HostSystem>()
                .expect("listed systems")
                .is_empty()
        );
    }

    #[test]
    fn broken_local_records_do_not_hide_valid_ones() {
        let f = Fixture::new();
        let vault = f.unlocked();
        for connected in [1, 2] {
            let usage = crate::HostUse {
                id: crate::UseId::new(),
                host: crate::HostId::new(),
                written: 0,
                connected,
            };
            vault.put(&usage).expect("stored");
            if connected == 1 {
                vault
                    .0
                    .db
                    .lock()
                    .execute(
                        "UPDATE records SET data=zeroblob(length(data)) WHERE id=?1",
                        [usage.id.uuid().as_bytes()],
                    )
                    .expect("damaged");
            }
        }
        drop(vault);
        let records = f.unlocked().list::<crate::HostUse>().expect("read");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].connected, 2);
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
    fn sync_state_is_kept_apart_and_encrypted_again() {
        let f = Fixture::new();
        let vault = f.unlocked();
        let read = |vault: &Vault, name: &str| vault.write(|w| w.sync_part::<String>(name));
        let write = |vault: &Vault, name: &str, text: &str| {
            vault.write(|w| w.put_sync_part(name, &text.to_owned()))
        };
        assert_eq!(read(&vault, "a").expect("nothing"), None);
        assert_eq!(format(&vault.0.db.lock()).expect("format"), FORMAT);
        write(&vault, "a", "old-state").expect("stored");
        write(&vault, "a", "one-state").expect("stored");
        write(&vault, "b", "two").expect("stored");
        let password = Secret::new("password");
        vault.set_password(Some(&password)).expect("password");
        drop(vault);

        let file = std::fs::read(f.path()).expect("file");
        assert!(!file.windows(6).any(|part| part == b"-state"));
        let Opened::Locked(locked) = f.open().expect("opens") else {
            panic!("has a password");
        };
        let vault = locked.unlock(&password).expect("unlocked");
        assert_eq!(read(&vault, "a").expect("a").as_deref(), Some("one-state"));

        // Parts cannot take each other's place.
        let swap = "UPDATE sync SET data = (SELECT data FROM sync WHERE name = 'b')";
        vault.0.db.lock().execute(swap, []).expect("swapped");
        assert!(matches!(read(&vault, "a"), Err(Error::Damaged)));

        vault.write(|w| w.delete_sync()).expect("deleted");
        assert_eq!(read(&vault, "a").expect("nothing"), None);
        // Version 0.1.0 can open the vault again.
        assert_eq!(format(&vault.0.db.lock()).expect("format"), FORMAT);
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
        // The old entry stays until the change is safely on the disk.
        assert_eq!(f.keys.0.lock().len(), 1);
        drop(vault);

        let Opened::Locked(locked) = f.open().expect("opens") else {
            panic!("not locked");
        };
        assert!(matches!(
            locked.unlock(&Secret::new("wrong")),
            Err(Error::WrongPassword)
        ));
        let vault = locked.unlock(&password).expect("unlocks");
        assert!(f.keys.0.lock().is_empty());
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
        let unlocked = locked.unlock(&password).expect("unlocks");
        unlocked.put(&host("a")).expect("stored");
        // Work that started before the lock must not go on after unlocking.
        assert!(matches!(clone.check_open(), Err(Error::Locked)));
        assert!(matches!(clone.lock(), Err(Error::Locked)));
        assert!(matches!(clone.put(&host("b")), Err(Error::Locked)));
        assert!(matches!(clone.set_password(None), Err(Error::Locked)));
        assert_eq!(unlocked.list::<Host>().expect("list").len(), 1);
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
        assert_eq!(f.keys.0.lock().len(), 1);
        other.execute_batch("COMMIT").expect("free");
        assert!(matches!(f.open(), Ok(Opened::Locked(_))));
        vault.set_password(None).expect("removed");
        vault.set_password(None).expect("nothing to do");
        f.unlocked();
        assert_eq!(f.keys.0.lock().len(), 1);
    }

    #[test]
    fn old_copies_open_nothing_newer() {
        let f = Fixture::new();
        let vault = f.unlocked();
        let old: Vec<u8> = {
            let db = vault.0.db.lock();
            get_meta(&db, "device_wrap").expect("read").expect("wrap")
        };
        let old_id = vault.0.session.read().clone().expect("open").id;
        vault.set_password(Some(&Secret::new("p"))).expect("set");
        let host = host("new");
        vault.put(&host).expect("stored");
        // The entry is still in the keychain, and an old copy of the file has the wrap.
        let wrap: DeviceWrap = decode(&old).expect("wrap");
        let key = wrap.open(&*f.keys, &vault.0.vault_id, &old_id);
        let key = key.expect("opens").expect("entry");
        let id = host.id.uuid();
        let (updated_at, data): (i64, Vec<u8>) = vault
            .0
            .db
            .lock()
            .query_row("SELECT updated_at, data FROM records", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .expect("row");
        let context = vault.0.context(Host::KIND, id.as_bytes(), 1, updated_at);
        assert!(key.open(&data, &context).is_none());
        assert_eq!(vault.get::<Host>(id).expect("current key"), host);
    }

    #[test]
    fn other_processes_notice_a_password_change() {
        let f = Fixture::new();
        let (a, b) = (f.unlocked(), f.unlocked());
        a.set_password(Some(&Secret::new("p"))).expect("set");
        assert!(matches!(b.put(&host("lost")), Err(Error::Locked)));
        assert!(matches!(b.list::<Host>(), Err(Error::Locked)));
        assert!(matches!(b.set_password(None), Err(Error::Locked)));
        let empty = a.set_password(Some(&Secret::new("")));
        assert!(matches!(empty, Err(Error::EmptyPassword)));
    }

    #[test]
    fn parts_of_other_vaults_are_refused() {
        let f = Fixture::new();
        let (a, b) = (f.unlocked(), f.dir.path().join("b.db"));
        let Ok(Opened::Unlocked(b)) = Vault::open(&b, f.keys.clone()) else {
            panic!("opens");
        };
        let foreign = get_meta(&b.0.db.lock(), "device_wrap").expect("read");
        set_meta(&a.0.db.lock(), "device_wrap", &foreign.expect("wrap")).expect("tampered");
        assert!(matches!(f.open(), Err(Error::Damaged)));
        // The entry of the other vault must survive this.
        a.set_password(Some(&Secret::new("p"))).expect("set");
        let Ok(Opened::Locked(locked)) = f.open() else {
            panic!("locked");
        };
        locked.unlock(&Secret::new("p")).expect("unlocks");
        let entry: DeviceWrap = decode(
            &get_meta(&b.0.db.lock(), "device_wrap")
                .expect("read")
                .expect("wrap"),
        )
        .expect("wrap");
        assert!(f.keys.0.lock().contains_key(&entry_name(entry.entry)));
    }

    #[test]
    fn cleaning_up_spares_entries_retired_meanwhile() {
        /// Changes the vault while an entry is being deleted, like another process would.
        struct Meddling(MemoryKeys, std::path::PathBuf);
        impl DeviceKeys for Meddling {
            fn load(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
                self.0.load(name)
            }
            fn save(&self, name: &str, key: &[u8]) -> Result<()> {
                self.0.save(name, key)
            }
            fn delete(&self, name: &str) -> Result<()> {
                set_meta(&Connection::open(&self.1)?, "retired", b"newer")?;
                self.0.delete(name)
            }
        }
        let f = Fixture::new();
        let keys = Arc::new(Meddling(MemoryKeys::default(), f.path()));
        let Ok(Opened::Unlocked(vault)) = Vault::open(&f.path(), keys) else {
            panic!("opens");
        };
        let password = Secret::new("p");
        vault.set_password(Some(&password)).expect("set");
        let locked = vault.lock().expect("locks").expect("has a password");
        locked.unlock(&password).expect("unlocks");
        let list = get_meta(&vault.0.db.lock(), "retired").expect("read");
        assert_eq!(list.as_deref(), Some(b"newer".as_slice()));
    }

    #[test]
    fn other_databases_are_left_alone() {
        let f = Fixture::new();
        let other = Connection::open(f.path()).expect("opens");
        other.execute_batch("CREATE TABLE t (x)").expect("filled");
        assert!(matches!(f.open(), Err(Error::Damaged)));
        assert!(f.keys.0.lock().is_empty());
    }

    #[test]
    fn files_with_triggers_are_refused() {
        let f = Fixture::new();
        let vault = f.unlocked();
        vault
            .0
            .db
            .lock()
            .execute_batch("CREATE TRIGGER t BEFORE INSERT ON meta BEGIN SELECT RAISE(IGNORE); END")
            .expect("tampered");
        assert!(vault.set_password(Some(&Secret::new("p"))).is_err());
        assert!(matches!(f.open(), Err(Error::Damaged)));
    }

    #[test]
    fn ids_belong_to_one_type() {
        let f = Fixture::new();
        let vault = f.unlocked();
        let a = host("a");
        vault.put(&a).expect("stored");
        assert!(vault.delete::<Identity>(a.id.uuid()).is_err());
        assert_eq!(vault.get::<Host>(a.id.uuid()).expect("kept"), a);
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
            .and_then(|db| db.pragma_update(None, "user_version", SYNC_FORMAT + 1))
            .expect("changed");
        assert!(matches!(f.open(), Err(Error::NewerFormat)));
    }

    /// Uses the real keychain, which CI machines may not have:
    /// `cargo test -p termirust-vault -- --ignored`
    #[test]
    #[ignore = "writes a temporary entry to the system keychain"]
    fn system_keychain_round_trip() {
        let f = Fixture::new();
        let keys = Arc::new(crate::OsKeychain::default());
        let open = || match Vault::open(&f.path(), keys.clone()).expect("opens") {
            Opened::Unlocked(vault) => vault,
            Opened::Locked(_) => panic!("locked"),
        };
        open().put(&host("a")).expect("stored");
        let vault = open();
        assert_eq!(vault.list::<Host>().expect("list").len(), 1);
        let wrap = get_meta(&vault.0.db.lock(), "device_wrap");
        let wrap: DeviceWrap = decode(&wrap.expect("read").expect("wrap")).expect("wrap");
        keys.delete(&entry_name(wrap.entry)).expect("cleaned up");
    }
}
