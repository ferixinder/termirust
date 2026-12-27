//! Personal sync relay with synchronous storage and an HTTP/1 transport. All times are Unix seconds.
//! Use one connection per worker. The transport handles request and rate limits,
//! including rejecting nonempty GET bodies and decoding paths and bearer tokens.

mod auth;
mod history;
pub mod http;
mod pairs;
mod panel;
mod signin;

#[cfg(test)]
mod tests;

use std::{path::Path, time::Duration};

use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use termirust_sync_protocol::{
    self as protocol, Context, Endpoint, EndpointChange, Id, Keys, Pin, Secret,
};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[repr(u16)]
pub enum Error {
    #[error("invalid request")]
    Invalid = 400,
    #[error("unauthorized")]
    Unauthorized = 401,
    #[error("forbidden")]
    Forbidden = 403,
    #[error("not found")]
    Missing = 404,
    #[error("conflict")]
    Conflict = 409,
    #[error("gone")]
    Gone = 410,
    #[error("too large")]
    TooLarge = 413,
    #[error("invalid signed object")]
    InvalidObject = 422,
    #[error("rate limited")]
    Throttled = 429,
    #[error("unavailable")]
    Unavailable = 503,
    #[error("quota exceeded")]
    Quota = 507,
}

impl Error {
    pub fn status(self) -> u16 {
        self as u16
    }
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unavailable
    }
}

impl From<protocol::Error> for Error {
    fn from(error: protocol::Error) -> Self {
        match error {
            protocol::Error::Random => Self::Unavailable,
            protocol::Error::Framing | protocol::Error::UnsupportedVersion => Self::Invalid,
            _ => Self::InvalidObject,
        }
    }
}

fn stored<T>(value: protocol::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Unavailable)
}

fn limit(body: &[u8], max: usize) -> Result<()> {
    if body.len() > max {
        return Err(Error::TooLarge);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct Account {
    pub id: Id,
    pub disabled: bool,
    pub history: u32,
    pub snapshot: u32,
    pub journal: u32,
    /// May manage the others on the page of the server.
    pub is_admin: bool,
    /// The user name, if there is a password.
    pub name: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Commit {
    pub pin: Pin,
    pub created: bool,
}

pub struct Relay {
    db: Connection,
    dummy: [u8; 80],
    pub account_limit: u32,
    /// Something that was deleted is still in the log, see `scrub`.
    has_remains: bool,
}

fn config(db: &Connection) -> Result<EndpointChange> {
    let (instance, bytes): (_, Vec<u8>) =
        db.query_row("SELECT instance, endpoint FROM config", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    Ok(EndpointChange {
        instance: stored(Id::new(instance))?,
        endpoint: stored(Endpoint::decode(&bytes))?,
    })
}

fn context(db: &Connection, account: Id) -> Result<Context> {
    let (instance, vault) = db
        .query_row(
            "SELECT instance, vault FROM config, accounts WHERE id=? AND NOT disabled",
            [account.bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(Error::Missing)?;
    Ok(Context {
        account,
        instance: stored(Id::new(instance))?,
        vault: stored(Id::new(vault))?,
    })
}

fn clear_auth(db: &Connection, account: Id) -> Result<()> {
    db.execute("DELETE FROM sessions WHERE account=?", [account.bytes()])?;
    db.execute("DELETE FROM challenges WHERE account=?", [account.bytes()])?;
    Ok(())
}

fn disable(db: &Connection, account: Id) -> Result<()> {
    let sql = "UPDATE accounts SET disabled=1, logins=logins+1 WHERE id=?";
    if db.execute(sql, [account.bytes()])? == 0 {
        return Err(Error::Missing);
    }
    clear_auth(db, account)?;
    db.execute("DELETE FROM slots WHERE account=?", [account.bytes()])?;
    Ok(())
}

fn enable(db: &Connection, account: Id) -> Result<()> {
    let sql = "UPDATE accounts SET disabled=0 WHERE id=?";
    match db.execute(sql, [account.bytes()])? {
        0 => Err(Error::Missing),
        _ => Ok(()),
    }
}

/// How long to wait for another connection.
const BUSY: Duration = Duration::from_secs(5);

impl Relay {
    /// The supplied endpoint is used only when creating the database.
    pub fn open(path: impl AsRef<Path>, initial: Endpoint) -> Result<Self> {
        Self::connect(path.as_ref(), Some(initial))
    }

    pub fn reopen(path: impl AsRef<Path>) -> Result<Self> {
        Self::connect(path.as_ref(), None)
    }

    /// Whether nothing was ever stored in this file.
    pub fn is_empty(path: impl AsRef<Path>) -> Result<bool> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(path, flags)?;
        db.busy_timeout(BUSY)?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        Ok(version == 0)
    }

    fn connect(path: &Path, initial: Option<Endpoint>) -> Result<Self> {
        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if initial.is_some() {
            flags |= OpenFlags::SQLITE_OPEN_CREATE;
        }
        let mut db = Connection::open_with_flags(path, flags)?;
        db.busy_timeout(BUSY)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;
                          PRAGMA secure_delete=ON; PRAGMA temp_store=MEMORY;",
        )?;
        let mode: String = db.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
        if mode != "wal" {
            return Err(Error::Unavailable);
        }
        db.pragma_update(None, "synchronous", "FULL")?;
        db.pragma_update_and_check(None, "journal_size_limit", 4 * 1024 * 1024, |r| {
            r.get::<_, i64>(0)
        })?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        match version {
            0 => {
                let endpoint = initial.ok_or(Error::Unavailable)?;
                tx.execute_batch(include_str!("schema.sql"))?;
                tx.execute(
                    "INSERT INTO config VALUES(1,?,?)",
                    params![Id::generate()?.bytes(), endpoint.encode()?],
                )?;
            }
            1..=4 => {
                config(&tx)?;
            }
            _ => return Err(Error::Unavailable),
        }
        if version < 2 {
            tx.execute_batch(
                "CREATE INDEX IF NOT EXISTS slot_expiry ON slots(expires);
                 ALTER TABLE config ADD COLUMN challenge_bit INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
        if version < 3 {
            // The name stays free when the account goes or its password is turned off.
            tx.execute_batch(
                "CREATE TABLE signins (
                     account BLOB PRIMARY KEY REFERENCES accounts ON DELETE CASCADE,
                     name TEXT NOT NULL UNIQUE,
                     device BLOB NOT NULL,
                     record BLOB NOT NULL,
                     locker BLOB NOT NULL
                 ) STRICT;",
            )?;
        }
        if version < 4 {
            // Among several nobody can tell who runs the server, so that has to be said. Every
            // step of `logins` ends the sessions of the page.
            tx.execute_batch(
                "ALTER TABLE accounts ADD COLUMN admin INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE accounts ADD COLUMN logins INTEGER NOT NULL DEFAULT 0;
                 UPDATE accounts SET admin=1 WHERE (SELECT count(*) FROM accounts)=1;
                 CREATE TABLE computers (
                     account BLOB REFERENCES accounts ON DELETE CASCADE,
                     device BLOB,
                     name TEXT NOT NULL DEFAULT '',
                     seen INTEGER,
                     locked INTEGER NOT NULL DEFAULT 0,
                     PRIMARY KEY(account, device)
                 ) STRICT;",
            )?;
            tx.pragma_update(None, "user_version", 4)?;
        }
        tx.commit()?;
        let dummy = Keys::device(Id::generate()?, &Secret::generate()?, &Secret::generate()?)?
            .bundle()
            .encode();
        Ok(Self {
            db,
            dummy,
            account_limit: 8,
            has_remains: false,
        })
    }

    fn write(&mut self) -> Result<Transaction<'_>> {
        Ok(self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    pub fn config(&self) -> Result<EndpointChange> {
        config(&self.db)
    }

    pub fn change_endpoint(&mut self, endpoint: Endpoint) -> Result<EndpointChange> {
        let tx = self.write()?;
        tx.execute("UPDATE config SET endpoint=?", [endpoint.encode()?])?;
        tx.execute_batch("DELETE FROM challenges; DELETE FROM sessions; DELETE FROM slots; DELETE FROM enrollments;")?;
        let result = config(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    pub fn accounts(&self) -> Result<Vec<Account>> {
        let mut stmt = self.db.prepare(
            "SELECT id,disabled,history,snapshot,journal,admin,name FROM accounts
             LEFT JOIN signins ON account=id ORDER BY id",
        )?;
        let mut rows = stmt.query([])?;
        let mut accounts = Vec::new();
        while let Some(row) = rows.next()? {
            accounts.push(Account {
                id: stored(Id::new(row.get(0)?))?,
                disabled: row.get(1)?,
                history: row.get(2)?,
                snapshot: row.get(3)?,
                journal: row.get(4)?,
                is_admin: row.get(5)?,
                name: row.get(6)?,
            });
        }
        Ok(accounts)
    }

    /// Writes a consistent copy while others keep using the database. Nobody is logged in
    /// or halfway through anything there. Returns whether the copy has passwords.
    pub fn backup(&self, to: impl AsRef<Path>) -> Result<bool> {
        let to = to.as_ref();
        let name = to.to_str().ok_or(Error::Invalid)?;
        self.db.execute("VACUUM INTO ?", [name])?;
        let copy = Connection::open_with_flags(to, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        copy.execute_batch(
            "PRAGMA secure_delete=ON; BEGIN IMMEDIATE;
             DELETE FROM challenges; DELETE FROM sessions; DELETE FROM slots;
             DELETE FROM enrollments; COMMIT;",
        )?;
        signin::exist(&copy)
    }

    pub fn disable(&mut self, account: Id) -> Result<()> {
        let tx = self.write()?;
        disable(&tx, account)?;
        tx.commit()?;
        Ok(())
    }

    pub fn enable(&mut self, account: Id) -> Result<()> {
        enable(&self.db, account)
    }

    /// Whether an account may manage the others on the page of the server.
    pub fn set_admin(&mut self, account: Id, is_admin: bool) -> Result<()> {
        let sql = "UPDATE accounts SET admin=? WHERE id=?";
        match self.db.execute(sql, params![is_admin, account.bytes()])? {
            0 => Err(Error::Missing),
            _ => Ok(()),
        }
    }

    pub fn delete(&mut self, account: Id) -> Result<()> {
        if self
            .db
            .execute("DELETE FROM accounts WHERE id=?", [account.bytes()])?
            == 0
        {
            return Err(Error::Missing);
        }
        // This is the admin at a terminal, who can wait for those that still read.
        for _ in 0..50 {
            self.scrub();
            if !self.has_remains {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }
}
