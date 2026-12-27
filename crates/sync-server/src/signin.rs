//! Sign-in with a user name and a password: what is stored, and the logins that have begun.
use std::{collections::BTreeMap, net::IpAddr, time::Duration};

use rusqlite::{Connection, OptionalExtension, Row, params};
use termirust_sync_protocol::{
    self as protocol, Hash, Id, Secret, hash,
    signin::{
        self, Pending, SEALED_LOCKER, Setup, UserName,
        messages::{Entry, LoginId},
    },
};

use crate::{Error, Relay, Result, auth::authorize, config, stored};

/// What a login needs, as it was when it began.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Known {
    account: Id,
    record: Vec<u8>,
    locker: Vec<u8>,
}

fn known(db: &Connection, name: &UserName) -> Result<Option<Known>> {
    let read = |row: &Row<'_>| Ok((row.get(0)?, row.get(1)?, row.get(2)?));
    let found = db
        .query_row(
            "SELECT s.account,s.record,s.locker FROM signins s
             JOIN accounts a ON a.id=s.account WHERE s.name=? AND NOT a.disabled",
            [name.as_str()],
            read,
        )
        .optional()?;
    found
        .map(|(account, record, locker)| {
            Ok(Known {
                account: stored(Id::new(account))?,
                record,
                locker,
            })
        })
        .transpose()
}

fn current(db: &Connection, account: Id) -> Result<Option<(UserName, Id)>> {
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
    /// Overwrites what was deleted in the log of the database too. It is no reason to fail:
    /// the next one does it as well.
    pub(crate) fn scrub(&self) {
        let _ = self
            .db
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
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
        let is_member: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM members WHERE account=? AND device=?)",
            params![account.bytes(), entry.device.bytes()],
            |row| row.get(0),
        )?;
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
        let sql = "SELECT EXISTS(SELECT 1 FROM signins)";
        Ok(self.db.query_row(sql, [], |row| row.get(0))?)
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
        };
        Ok((login, response))
    }

    pub(crate) fn signin_finish(&self, login: Login, proof: &[u8]) -> Result<Vec<u8>> {
        // The password can have changed in the meantime, or the account is locked by now.
        let known = known(&self.db, &login.name)?;
        let is_current = known.is_some() && known == login.known;
        let endpoint = config(&self.db)?.endpoint;
        let nothing = vec![0; SEALED_LOCKER];
        let locker = known.map_or(nothing, |known| known.locker);
        // Also for those that cannot be right, so that all take the same time.
        let answer = login.pending.finish(proof, &endpoint, &locker);
        match answer {
            Ok(answer) if is_current => Ok(answer),
            Err(protocol::Error::Random) => Err(Error::Unavailable),
            _ => Err(Error::Unauthorized),
        }
    }
}

/// Between its two requests.
pub(crate) struct Login {
    name: UserName,
    pending: Pending,
    known: Option<Known>,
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
    pub fn charge(&mut self, now: Duration, name: Hash) -> Result<()> {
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
        Ok(())
    }

    pub fn forgive(&mut self, name: Hash) {
        if let Some((_, count)) = self.0.get_mut(&name) {
            *count = count.saturating_sub(1);
        }
    }
}
