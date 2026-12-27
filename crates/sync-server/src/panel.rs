//! What the page of the server shows and changes: the computers of an account and, for the
//! admin, the accounts. Nothing here can read what is synced.
use std::{collections::BTreeMap, time::Duration};

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use termirust_sync_protocol::{Bundle, Hash, Id, Secret, hash};

use crate::{
    Account, Error, Relay, Result,
    auth::authorize,
    clear_auth, limit,
    signin::{Owner, current},
    stored,
};

const MAX_NAME: usize = 64;

/// Notes that a computer has proven who it is. Returns whether it is locked.
pub(crate) fn arrive(db: &Connection, account: Id, device: &[u8; 16], now: i64) -> Result<bool> {
    // With the recovery key it is no computer.
    if *device == [0; 16] {
        return Ok(false);
    }
    Ok(db.query_row(
        "INSERT INTO computers(account,device,seen) VALUES(?,?,?)
         ON CONFLICT DO UPDATE SET seen=iif(locked,seen,excluded.seen) RETURNING locked",
        params![account.bytes(), device, now],
        |row| row.get(0),
    )?)
}

/// Forgets the computers that have left. Part of the change that took them out.
pub(crate) fn retire(db: &Connection, account: Id) -> Result<()> {
    db.execute(
        "DELETE FROM computers WHERE account=?1
         AND device NOT IN (SELECT device FROM members WHERE account=?1)",
        [account.bytes()],
    )?;
    Ok(())
}

fn text(id: Id) -> String {
    id.bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Serialize)]
struct Computer {
    id: String,
    /// Empty as long as it has not said it.
    name: String,
    /// Unix time.
    seen: Option<i64>,
    locked: bool,
}

#[derive(Serialize)]
struct Overview {
    id: String,
    name: Option<String>,
    disabled: bool,
    admin: bool,
    bytes: u64,
    computers: usize,
    seen: Option<i64>,
}

/// All that the page shows.
#[derive(Serialize)]
pub(crate) struct Panel {
    id: String,
    name: String,
    admin: bool,
    bytes: u64,
    computers: Vec<Computer>,
    /// Only for the admin.
    accounts: Option<Vec<Overview>>,
    limit: u32,
    version: &'static str,
}

fn size(account: &Account) -> u64 {
    let parts = [account.history, account.snapshot, account.journal];
    parts.map(u64::from).iter().sum()
}

fn computers(db: &Connection, account: Id) -> Result<Vec<Computer>> {
    let mut stmt = db.prepare(
        "SELECT m.bundle,m.device,c.name,c.seen,coalesce(c.locked,0) FROM members m
         LEFT JOIN computers c ON c.account=m.account AND c.device=m.device
         WHERE m.account=? AND m.device<>zeroblob(16) ORDER BY m.device",
    )?;
    let mut rows = stmt.query([account.bytes()])?;
    let mut computers = Vec::new();
    while let Some(row) = rows.next()? {
        // The one of the password is no computer.
        if stored(Bundle::decode(&row.get::<_, Vec<u8>>(0)?))?.is_signin() {
            continue;
        }
        computers.push(Computer {
            id: text(stored(Id::new(row.get(1)?))?),
            name: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
            seen: row.get(3)?,
            locked: row.get(4)?,
        });
    }
    Ok(computers)
}

/// Fails as soon as the password is another one or the account is locked. Returns the user
/// name and whether this is the admin.
fn check(db: &Connection, owner: Owner) -> Result<(String, bool)> {
    let admin: Option<bool> = db
        .query_row(
            "SELECT admin FROM accounts WHERE id=? AND NOT disabled",
            [owner.account.bytes()],
            |row| row.get(0),
        )
        .optional()?;
    match (admin, current(db, owner.account)?) {
        (Some(admin), Some((name, device))) if device == owner.device => {
            Ok((name.as_str().to_owned(), admin))
        }
        _ => Err(Error::Unauthorized),
    }
}

/// What somebody who has signed in can change.
pub(crate) enum Change {
    Lock { device: Id, locked: bool },
    Disable { account: Id, disabled: bool },
}

impl Relay {
    /// The computer says how it is called. Unlike the name in the vault, the server can read
    /// this one.
    pub fn name_computer(
        &mut self,
        account: Id,
        bearer: &[u8],
        body: &[u8],
        now: i64,
    ) -> Result<()> {
        limit(body, MAX_NAME * 4)?;
        let name = str::from_utf8(body).map_err(|_| Error::Invalid)?;
        if name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
            return Err(Error::Invalid);
        }
        let tx = self.write()?;
        let device = authorize(&tx, account, bearer, now)?.owner()?;
        tx.execute(
            "INSERT INTO computers(account,device,name,seen) VALUES(?,?,?,?)
             ON CONFLICT DO UPDATE SET name=excluded.name",
            params![account.bytes(), device.bytes(), name, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn panel(&mut self, owner: Owner) -> Result<Panel> {
        let (name, admin) = check(&self.db, owner)?;
        let accounts = self.accounts()?;
        let own = accounts.iter().find(|account| account.id == owner.account);
        let bytes = own.map(size).unwrap_or_default();
        let overview = accounts.into_iter().filter(|_| admin).map(|account| {
            let computers = computers(&self.db, account.id)?;
            Ok(Overview {
                id: text(account.id),
                bytes: size(&account),
                disabled: account.disabled,
                admin: account.is_admin,
                name: account.name,
                computers: computers.len(),
                seen: computers.iter().filter_map(|computer| computer.seen).max(),
            })
        });
        let accounts = overview.collect::<Result<Vec<_>>>()?;
        Ok(Panel {
            id: text(owner.account),
            name,
            admin,
            bytes,
            computers: computers(&self.db, owner.account)?,
            accounts: admin.then_some(accounts),
            limit: self.account_limit,
            version: env!("CARGO_PKG_VERSION"),
        })
    }

    pub(crate) fn panel_change(&mut self, owner: Owner, change: &Change) -> Result<()> {
        let tx = self.write()?;
        let (_, is_admin) = check(&tx, owner)?;
        match change {
            Change::Lock { device, locked } => {
                let own = owner.account.bytes();
                let bundle: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT bundle FROM members WHERE account=? AND device=?",
                        params![own, device.bytes()],
                        |row| row.get(0),
                    )
                    .optional()?;
                let bundle = stored(Bundle::decode(&bundle.ok_or(Error::Missing)?))?;
                if bundle.is_signin() {
                    return Err(Error::Missing);
                }
                tx.execute(
                    "INSERT INTO computers(account,device,locked) VALUES(?,?,?)
                     ON CONFLICT DO UPDATE SET locked=excluded.locked",
                    params![own, device.bytes(), locked],
                )?;
                tx.execute(
                    "DELETE FROM sessions WHERE account=? AND device=?",
                    params![own, device.bytes()],
                )?;
            }
            Change::Disable { account, disabled } => {
                // Nobody could undo here what locks them out.
                if !is_admin || *account == owner.account {
                    return Err(Error::Forbidden);
                }
                let sql = "UPDATE accounts SET disabled=? WHERE id=?";
                if tx.execute(sql, params![disabled, account.bytes()])? == 0 {
                    return Err(Error::Missing);
                }
                if *disabled {
                    clear_auth(&tx, *account)?;
                    tx.execute("DELETE FROM slots WHERE account=?", [account.bytes()])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// A setup code for another account.
    pub(crate) fn panel_enroll(&mut self, owner: Owner, now: i64) -> Result<String> {
        if !check(&self.db, owner)?.1 {
            return Err(Error::Forbidden);
        }
        Ok(self.create_enrollment(now)?.encode()?.as_str().to_owned())
    }
}

pub(crate) const SESSION: Duration = Duration::from_secs(60 * 60);
/// For one account. The oldest one ends when there are more.
const MAX_SESSIONS: usize = 8;

/// Of browsers. In memory only: when the server stops, everybody signs in again.
#[derive(Default)]
pub(crate) struct Sessions(BTreeMap<Hash, (Duration, Owner)>);

impl Sessions {
    pub fn start(&mut self, now: Duration, owner: Owner) -> Result<Secret> {
        let token = Secret::generate()?;
        self.0.retain(|_, (until, _)| *until > now);
        let same = self.0.iter();
        let same = same.filter(|(_, (_, other))| other.account == owner.account);
        let mut same: Vec<_> = same.map(|(token, (until, _))| (*until, *token)).collect();
        same.sort_unstable();
        for (_, token) in same.iter().rev().skip(MAX_SESSIONS - 1) {
            self.0.remove(token);
        }
        self.0
            .insert(hash(token.0.as_ref()), (now + SESSION, owner));
        Ok(token)
    }

    pub fn find(&self, now: Duration, token: &Secret) -> Result<Owner> {
        let found = self.0.get(&hash(token.0.as_ref()));
        let found = found.filter(|(until, _)| *until > now);
        found.map(|(_, owner)| *owner).ok_or(Error::Unauthorized)
    }

    pub fn end(&mut self, token: &Secret) {
        self.0.remove(&hash(token.0.as_ref()));
    }
}
