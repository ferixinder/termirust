//! Sign-in with a user name and a password: what is stored, and the logins that have begun.
use std::{collections::BTreeMap, net::IpAddr, time::Duration};

use rusqlite::{Connection, OptionalExtension, Row, params};
use termirust_sync_protocol::{
    self as protocol, Bundle, Hash, Id, Secret, hash,
    signin::{
        self, Pending, SEALED_LOCKER, Setup, UserName,
        messages::{Entry, LoginId},
    },
};

use crate::{BUSY, Error, Relay, Result, auth::authorize, config, stored};

/// What a login needs, as it was when it began.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Known {
    account: Id,
    device: Id,
    record: Vec<u8>,
    locker: Vec<u8>,
    logins: i64,
}

/// Who has signed in, and which logins still counted then.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owner {
    pub account: Id,
    pub device: Id,
    pub logins: i64,
}

fn known(db: &Connection, name: &UserName) -> Result<Option<Known>> {
    let read = |row: &Row<'_>| {
        let locker = (row.get(3)?, row.get(4)?);
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, locker))
    };
    let found = db
        .query_row(
            "SELECT s.account,s.device,s.record,s.locker,a.logins FROM signins s
             JOIN accounts a ON a.id=s.account WHERE s.name=? AND NOT a.disabled",
            [name.as_str()],
            read,
        )
        .optional()?;
    found
        .map(|(account, device, record, (locker, logins))| {
            Ok(Known {
                account: stored(Id::new(account))?,
                device: stored(Id::new(device))?,
                record,
                locker,
                logins,
            })
        })
        .transpose()
}

pub(crate) fn current(db: &Connection, account: Id) -> Result<Option<(UserName, Id)>> {
    let found: Option<(String, _)> = db
        .query_row(
            "SELECT name,device FROM signins WHERE account=?",
            [account.bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    found
        .map(|(name, device)| Ok((stored(UserName::new(&name))?, stored(Id::new(device))?)))
        .transpose()
}

pub(crate) fn exist(db: &Connection) -> Result<bool> {
    let sql = "SELECT EXISTS(SELECT 1 FROM signins)";
    Ok(db.query_row(sql, [], |row| row.get(0))?)
}

/// Forgets the password once its device has left. Part of the change that took it out.
pub(crate) fn retire(db: &Connection, account: Id) -> Result<()> {
    db.execute(
        "DELETE FROM signins WHERE account=?1
         AND device NOT IN (SELECT device FROM members WHERE account=?1)",
        [account.bytes()],
    )?;
    Ok(())
}

impl Relay {
    /// Overwrites what was deleted in the log of the database too. Somebody who reads can be
    /// in the way. Waiting would hold up everybody who writes, so it is tried again later.
    pub(crate) fn scrub(&mut self) {
        let wait = |time| self.db.busy_timeout(time);
        let sql = "PRAGMA wal_checkpoint(TRUNCATE)";
        let result = wait(Duration::ZERO).and_then(|()| {
            self.db
                .query_row(sql, [], |row| Ok(row.get::<_, i64>(0)? == 0))
        });
        let _ = wait(BUSY);
        self.has_remains = !result.unwrap_or(false);
    }

    /// The first half of setting a password.
    pub fn signin_register(
        &self,
        account: Id,
        bearer: &[u8],
        setup: &Setup,
        body: &[u8],
        now: i64,
    ) -> Result<Vec<u8>> {
        authorize(&self.db, account, bearer, now)?.owner()?;
        let (name, request) = signin::messages::decode_registration(body)?;
        let response = setup.register(&name, request)?;
        Ok(signin::messages::encode_registration_answer(&response)?)
    }

    /// Stores a password in place of the one that the device knows about.
    pub fn signin_set(&mut self, account: Id, bearer: &[u8], body: &[u8], now: i64) -> Result<()> {
        let tx = self.write()?;
        authorize(&tx, account, bearer, now)?.owner()?;
        let entry = Entry::decode(body)?;
        let is_same: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM signins
             WHERE account=? AND name=? AND device=? AND record=? AND locker=?)",
            params![
                account.bytes(),
                entry.name.as_str(),
                entry.device.bytes(),
                entry.record,
                entry.locker
            ],
            |row| row.get(0),
        )?;
        if is_same {
            return Ok(());
        }
        let member: Option<Vec<u8>> = tx
            .query_row(
                "SELECT bundle FROM members WHERE account=? AND device=?",
                params![account.bytes(), entry.device.bytes()],
                |row| row.get(0),
            )
            .optional()?;
        // Not a computer, which would lose the account when the password is turned off.
        let is_member = match member {
            Some(bundle) => stored(Bundle::decode(&bundle))?.is_signin(),
            None => false,
        };
        let is_taken: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM signins WHERE name=? AND account<>?)",
            params![entry.name.as_str(), account.bytes()],
            |row| row.get(0),
        )?;
        let before = current(&tx, account)?.map(|(_, device)| device);
        if !is_member || is_taken || before != entry.before {
            return Err(Error::Conflict);
        }
        tx.execute(
            "INSERT OR REPLACE INTO signins(account,name,device,record,locker) VALUES(?,?,?,?,?)",
            params![
                account.bytes(),
                entry.name.as_str(),
                entry.device.bytes(),
                entry.record,
                entry.locker
            ],
        )?;
        tx.execute(
            "UPDATE accounts SET logins=logins+1 WHERE id=?",
            [account.bytes()],
        )?;
        tx.commit()?;
        self.scrub();
        Ok(())
    }

    pub fn signin_current(&self, account: Id, bearer: &[u8], now: i64) -> Result<Vec<u8>> {
        authorize(&self.db, account, bearer, now)?.owner()?;
        let (name, device) = current(&self.db, account)?.ok_or(Error::Missing)?;
        Ok(signin::messages::encode_current(&name, device)?)
    }

    /// Whether anybody could sign in. Without the file of the setup they cannot any more.
    pub fn has_signins(&self) -> Result<bool> {
        exist(&self.db)
    }

    pub(crate) fn signin_start(
        &self,
        setup: &Setup,
        name: UserName,
        request: &[u8],
    ) -> Result<(Login, Vec<u8>)> {
        let known = known(&self.db, &name)?;
        let record = known.as_ref().map(|known| known.record.as_slice());
        let (pending, response) = setup.login(&name, record, request)?;
        let login = Login {
            name,
            pending,
            known,
            charged: Duration::ZERO,
        };
        Ok((login, response))
    }

    /// Returns the answer with the locker, and whose it is.
    pub(crate) fn signin_finish(&self, login: Login, proof: &[u8]) -> Result<(Vec<u8>, Owner)> {
        // The password can have changed in the meantime, or the account is locked by now.
        let known = known(&self.db, &login.name)?;
        let is_current = known.is_some() && known == login.known;
        let endpoint = config(&self.db)?.endpoint;
        let nothing = vec![0; SEALED_LOCKER];
        let owner = known.as_ref().map(|known| Owner {
            account: known.account,
            device: known.device,
            logins: known.logins,
        });
        let locker = known.map_or(nothing, |known| known.locker);
        // Also for those that cannot be right, so that all take the same time.
        let answer = login.pending.finish(proof, &endpoint, &locker);
        match (answer, owner) {
            (Ok(answer), Some(owner)) if is_current => Ok((answer, owner)),
            (Err(protocol::Error::Random), _) => Err(Error::Unavailable),
            _ => Err(Error::Unauthorized),
        }
    }
}

/// Between its two requests.
pub(crate) struct Login {
    name: UserName,
    pending: Pending,
    known: Option<Known>,
    /// From [`Failures::charge`].
    pub charged: Duration,
}

impl Login {
    pub fn name(&self) -> Hash {
        hash(self.name.as_str().as_bytes())
    }
}

const WAIT: Duration = Duration::from_secs(60);
const MAX_LOGINS: usize = 256;
const MAX_LOGINS_PER_IP: usize = 3;

/// In memory only: whoever has begun when the server stops begins again.
#[derive(Default)]
pub(crate) struct Logins(BTreeMap<LoginId, (Duration, IpAddr, Login)>);

impl Logins {
    /// To be asked before anything is computed.
    pub fn has_room(&mut self, now: Duration, ip: IpAddr) -> Result<()> {
        self.0.retain(|_, (until, ..)| *until > now);
        let same = self.0.values().filter(|(_, other, _)| *other == ip).count();
        if self.0.len() >= MAX_LOGINS || same >= MAX_LOGINS_PER_IP {
            return Err(Error::Throttled);
        }
        Ok(())
    }

    pub fn keep(&mut self, now: Duration, ip: IpAddr, login: Login) -> Result<LoginId> {
        // Others can have come first while this one was computed.
        self.has_room(now, ip)?;
        let mut id = [0; 16];
        id.copy_from_slice(&Secret::generate()?.0[..16]);
        self.0.insert(id, (now + WAIT, ip, login));
        Ok(id)
    }

    /// Works once.
    pub fn take(&mut self, now: Duration, id: LoginId) -> Result<Login> {
        let (until, _, login) = self.0.remove(&id).ok_or(Error::Unauthorized)?;
        match until > now {
            true => Ok(login),
            false => Err(Error::Unauthorized),
        }
    }
}

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_FAILED: u32 = 100;
const MAX_NAMES: usize = 4096;

/// Logins of one day that did not come to a good end, for each name. The client knows after
/// the first answer whether the password was wrong, so every login counts until it succeeds.
#[derive(Default)]
pub(crate) struct Failures(BTreeMap<Hash, (Duration, u32)>);

impl Failures {
    /// Returns the day that it counts for.
    pub fn charge(&mut self, now: Duration, name: Hash) -> Result<Duration> {
        if self.0.len() >= MAX_NAMES && !self.0.contains_key(&name) {
            self.0.retain(|_, (until, _)| *until > now);
            if self.0.len() >= MAX_NAMES {
                return Err(Error::Throttled);
            }
        }
        let (until, count) = self.0.entry(name).or_insert((now + DAY, 0));
        if *until <= now {
            (*until, *count) = (now + DAY, 0);
        }
        if *count >= MAX_FAILED {
            return Err(Error::Throttled);
        }
        *count += 1;
        Ok(*until)
    }

    pub fn forgive(&mut self, name: Hash, charged: Duration) {
        if let Some((until, count)) = self.0.get_mut(&name)
            && *until == charged
        {
            *count = count.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_login_is_only_forgiven_on_the_day_it_counted_for() {
        let mut failures = Failures::default();
        let name = [1; 32];
        let first = failures.charge(Duration::ZERO, name).expect("counted");
        for _ in 0..MAX_FAILED {
            failures.charge(DAY, name).expect("a new day");
        }
        failures.forgive(name, first);
        assert!(failures.charge(DAY, name).is_err());
        failures.forgive(name, DAY + DAY);
        failures.charge(DAY, name).expect("one is free again");
    }
}
