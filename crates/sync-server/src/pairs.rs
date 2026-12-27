use rusqlite::{Connection, params};
use termirust_sync_protocol::{
    Bundle, Hash, Id, Invitation, Slot,
    pairing::{self, Commitment, Reply},
    relay,
};

use crate::{Error, Relay, Result, auth::authorize, config, context, limit, stored};

const RETENTION: i64 = 24 * 60 * 60;

fn prune(db: &Connection, now: i64) -> Result<()> {
    db.execute(
        "DELETE FROM slots WHERE expires<=?",
        [now.saturating_sub(RETENTION)],
    )?;
    Ok(())
}

// Retain only the slot address so a delayed poll or replay still gets 410.
pub(crate) fn retire(db: &Connection, account: Id, now: i64) -> Result<()> {
    prune(db, now)?;
    db.execute(
        "UPDATE slots SET owner=NULL,commitment=NULL,reply=NULL,opening=NULL
                WHERE account=? AND owner IS NOT NULL",
        [account.bytes()],
    )?;
    Ok(())
}

struct Mailbox {
    owner: Id,
    digest: Hash,
    reply: Option<Reply>,
    opening: Option<Vec<u8>>,
}

fn mailbox(db: &Connection, account: Id, slot: Slot, now: i64) -> Result<Mailbox> {
    let mut stmt = db.prepare(
        "SELECT owner,expires,commitment,reply,opening FROM slots
                               WHERE account=? AND slot=?",
    )?;
    let mut rows = stmt.query(params![account.bytes(), slot])?;
    let row = rows.next()?.ok_or(Error::Missing)?;
    let expires: i64 = row.get(1)?;
    if expires <= now.saturating_sub(RETENTION) {
        return Err(Error::Missing);
    }
    let owner = row.get::<_, Option<[u8; 16]>>(0)?.ok_or(Error::Gone)?;
    if expires <= now {
        return Err(Error::Gone);
    }
    Ok(Mailbox {
        owner: stored(Id::new(owner))?,
        digest: row.get(2)?,
        reply: row.get(3)?,
        opening: row.get(4)?,
    })
}

impl Relay {
    pub fn pairs(&mut self, account: Id, bearer: &[u8], body: &[u8], now: i64) -> Result<()> {
        let tx = self.write()?;
        let owner = authorize(&tx, account, bearer, now)?.owner()?;
        limit(body, relay::MAX_CONTROL)?;
        let commitment = Commitment::decode(body)?;
        prune(&tx, now)?;
        match mailbox(&tx, account, commitment.slot, now) {
            Ok(_) => return Err(Error::Conflict),
            Err(Error::Missing) => (),
            Err(e) => return Err(e),
        }
        tx.execute(
            "UPDATE slots SET owner=NULL,commitment=NULL,reply=NULL,opening=NULL
                    WHERE account=? AND owner IS NOT NULL AND expires<=?",
            params![account.bytes(), now],
        )?;
        let active: u32 = tx.query_row(
            "SELECT count(*) FROM slots WHERE account=? AND owner IS NOT NULL",
            [account.bytes()],
            |r| r.get(0),
        )?;
        if active >= 3 {
            return Err(Error::Throttled);
        }
        tx.execute(
            "INSERT INTO slots(account,slot,expires,owner,commitment) VALUES(?,?,?,?,?)",
            params![
                account.bytes(),
                commitment.slot,
                now.saturating_add(300),
                owner.bytes(),
                commitment.digest
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn commitment(&self, account: Id, slot: Slot, now: i64) -> Result<Hash> {
        Ok(mailbox(&self.db, account, slot, now)?.digest)
    }

    pub fn post_reply(&mut self, account: Id, slot: Slot, body: &[u8], now: i64) -> Result<()> {
        let tx = self.write()?;
        let entry = mailbox(&tx, account, slot, now)?;
        if entry.reply.is_some() {
            return Err(Error::Conflict);
        }
        limit(body, relay::MAX_CONTROL)?;
        pairing::verify_reply(
            context(&tx, account)?,
            Commitment {
                slot,
                digest: entry.digest,
            },
            body,
        )?;
        tx.execute(
            "UPDATE slots SET reply=? WHERE account=? AND slot=?",
            params![body, account.bytes(), slot],
        )?;
        prune(&tx, now)?;
        tx.commit()?;
        Ok(())
    }

    pub fn reply(&mut self, account: Id, bearer: &[u8], slot: Slot, now: i64) -> Result<Reply> {
        let tx = self.db.transaction()?;
        let owner = authorize(&tx, account, bearer, now)?.owner()?;
        let entry = mailbox(&tx, account, slot, now)?;
        if owner != entry.owner {
            return Err(Error::Forbidden);
        }
        entry.reply.ok_or(Error::Missing)
    }

    pub fn post_open(
        &mut self,
        account: Id,
        bearer: &[u8],
        slot: Slot,
        body: &[u8],
        now: i64,
    ) -> Result<()> {
        let tx = self.write()?;
        let access = authorize(&tx, account, bearer, now)?;
        let owner = access.owner()?;
        let entry = mailbox(&tx, account, slot, now)?;
        if owner != entry.owner {
            return Err(Error::Forbidden);
        }
        if entry.opening.is_some() {
            return Err(Error::Conflict);
        }
        limit(body, relay::MAX_CONTROL)?;
        let invite = Invitation {
            context: context(&tx, account)?,
            endpoint: config(&tx)?.endpoint,
            slot,
        };
        let anchor = pairing::verify_opening(
            &invite,
            entry.digest,
            &entry.reply.ok_or(Error::Missing)?,
            body,
        )?;
        let (genesis,bundle):(Hash,Vec<u8>) = tx.query_row(
            "SELECT genesis,bundle FROM accounts JOIN members ON id=account WHERE id=? AND device=?",
            params![account.bytes(),owner.bytes()],|r|Ok((r.get(0)?,r.get(1)?))
        )?;
        if anchor.pin != access.pin
            || anchor.genesis != genesis
            || anchor.trusted != stored(Bundle::decode(&bundle))?
        {
            return Err(Error::InvalidObject);
        }
        tx.execute(
            "UPDATE slots SET opening=? WHERE account=? AND slot=?",
            params![body, account.bytes(), slot],
        )?;
        prune(&tx, now)?;
        tx.commit()?;
        Ok(())
    }

    pub fn opening(&self, account: Id, slot: Slot, now: i64) -> Result<Vec<u8>> {
        mailbox(&self.db, account, slot, now)?
            .opening
            .ok_or(Error::Missing)
    }
}
