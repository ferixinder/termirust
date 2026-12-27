use rusqlite::{Connection, OptionalExtension, Transaction, params};
use termirust_sync_protocol::{
    Action, Bundle, Chain, Context, Decoder, Hash, Id, Login, MAX_HEADER, Pin, Roster, hash,
    listed_devices,
    relay::{self, Object, Upload},
};

use crate::{
    Commit, Error, Relay, Result, auth::authorize, clear_auth, config, context, limit, pairs,
    panel, signin, stored,
};

const HISTORY: u32 = 128 * 1024 * 1024;
const RESERVED: u32 = 64 * 1024;
const JOURNAL: u32 = 32 * 1024 * 1024;

impl Relay {
    pub fn enroll(&mut self, body: &[u8], now: i64) -> Result<Commit> {
        let max = self.account_limit;
        let tx = self.write()?;
        limit(body, relay::MAX_ACCOUNT_BODY)?;
        let (token, upload) = Upload::decode_account(body)?;
        let key = hash(token.0.as_ref());
        let used: Option<Hash> = tx
            .query_row(
                "SELECT request_hash FROM enrollments WHERE hash=? AND expires>?",
                params![key, now],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::Unauthorized)?;
        let request = hash(body);
        if let Some(previous) = used {
            if previous != request {
                return Err(Error::Unauthorized);
            }
            let bytes: Vec<u8> = tx
                .query_row(
                    "SELECT o.pin FROM enrollments e JOIN accounts a ON a.id=e.account
                 JOIN objects o ON o.account=a.id AND o.signed_id=a.genesis
                 WHERE e.hash=? AND NOT a.disabled",
                    [key],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Error::Unauthorized)?;
            return Ok(Commit {
                pin: stored(Pin::decode(&bytes))?,
                created: false,
            });
        }
        let ctx = Context::read(&mut Decoder::new(upload.header, MAX_HEADER)?)?;
        if ctx.instance != config(&tx)?.instance {
            return Err(Error::InvalidObject);
        }
        let mut chain = Chain::new(ctx);
        let genesis = chain.verify_manifest(upload.header)?;
        genesis.check_blob(upload.blob)?;
        let pin = genesis.pin();
        let count: u32 = tx.query_row("SELECT count(*) FROM accounts", [], |r| r.get(0))?;
        if count >= max {
            return Err(Error::Quota);
        }
        if tx.execute(
            "INSERT INTO accounts(id,vault,genesis,pin,admin) VALUES(?,?,?,?,?)
             ON CONFLICT(id) DO NOTHING",
            params![
                ctx.account.bytes(),
                ctx.vault.bytes(),
                pin.head,
                pin.encode()?,
                count == 0
            ],
        )? == 0
        {
            return Err(Error::Conflict);
        }
        tx.execute(
            "UPDATE enrollments SET account=?,request_hash=? WHERE hash=?",
            params![ctx.account.bytes(), request, key],
        )?;
        append(
            tx,
            &chain,
            upload,
            genesis.author(),
            genesis.digest(),
            Some(Action::Create),
            now,
        )
    }

    pub fn head(&self, account: Id, bearer: &[u8], now: i64) -> Result<Pin> {
        Ok(authorize(&self.db, account, bearer, now)?.pin)
    }

    pub fn after(
        &mut self,
        account: Id,
        bearer: &[u8],
        head: Hash,
        target: Hash,
        now: i64,
    ) -> Result<Vec<u8>> {
        let tx = self.db.transaction()?;
        authorize(&tx, account, bearer, now)?;
        let position = |id: Hash| -> Result<i64> {
            tx.query_row(
                "SELECT position FROM objects WHERE account=? AND signed_id=?",
                params![account.bytes(), id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::Conflict)
        };
        let start = if head == [0; 32] { 0 } else { position(head)? };
        let end = position(target)?;
        if start >= end {
            return Err(Error::Conflict);
        }
        let mut stmt = tx.prepare(
            "SELECT sequence=0,header FROM objects
            WHERE account=? AND position>? AND position<=? ORDER BY position LIMIT 64",
        )?;
        let page = stmt
            .query_map(params![account.bytes(), start, end], |r| {
                Ok((r.get::<_, bool>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        encode_page(&page)
    }

    /// The signed history after the head that a device knows, up to the change that took it
    /// off the list. It cannot log in any more, but only this proves to it that another device
    /// wanted that, and not the server.
    pub fn removal(&mut self, account: Id, body: &[u8]) -> Result<Vec<u8>> {
        // Always check a signature, also for unknown accounts, heads and devices.
        let mut padded = [0; 112];
        let len = body.len().min(padded.len());
        padded[..len].copy_from_slice(&body[..len]);
        let request = Login::decode(&padded)?;
        let head = request.challenge();
        let dummy = stored(Bundle::decode(&self.dummy))?;
        let tx = self.db.transaction()?;
        let cfg = config(&tx)?;
        let known: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT o.position, m.header FROM objects o
                 JOIN accounts a ON a.id=o.account AND NOT a.disabled
                 JOIN objects m ON m.account=o.account AND m.epoch=o.epoch AND m.sequence=0
                 WHERE o.account=? AND o.signed_id=?",
                params![account.bytes(), head],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let mut found = None;
        if let Some((position, manifest)) = known {
            let devices = stored(listed_devices(&manifest))?;
            let device = devices.into_iter().find(|b| b.id() == request.device());
            found = device.map(|device| (position, device));
        }
        let ctx = match found {
            Some(_) => context(&tx, account)?,
            None => Context {
                instance: cfg.instance,
                account,
                vault: account,
            },
        };
        let bundle = found.map_or(dummy, |(_, device)| device);
        let verified = request.verify_leave(ctx, &cfg.endpoint, bundle);
        let (Some((start, _)), Ok(()), true) = (found, verified, body.len() == padded.len()) else {
            return Err(Error::Unauthorized);
        };
        // Whoever is still on the list can log in and ask for all of it.
        let is_member: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM members WHERE account=? AND device=?)",
            params![account.bytes(), relay::challenge_request(bundle.id())],
            |r| r.get(0),
        )?;
        if is_member {
            return Err(Error::Conflict);
        }
        let mut stmt = tx.prepare(
            "SELECT sequence=0,header FROM objects
            WHERE account=? AND position>? ORDER BY position LIMIT 64",
        )?;
        let mut rows = stmt.query(params![account.bytes(), start])?;
        let mut page: Vec<(bool, Vec<u8>)> = Vec::new();
        while let Some(row) = rows.next()? {
            let (is_epoch, header) = (row.get(0)?, row.get::<_, Vec<u8>>(1)?);
            let is_last = is_epoch && !stored(listed_devices(&header))?.contains(&bundle);
            page.push((is_epoch, header));
            // What came later is none of its business.
            if is_last {
                break;
            }
        }
        encode_page(&page)
    }

    pub fn blob(&mut self, account: Id, bearer: &[u8], digest: Hash, now: i64) -> Result<Vec<u8>> {
        let tx = self.db.transaction()?;
        let pin = authorize(&tx, account, bearer, now)?.pin;
        tx.query_row(
            "SELECT CASE WHEN epoch=? THEN blob END FROM objects
                      WHERE account=? AND digest=? ORDER BY position DESC LIMIT 1",
            params![pin.epoch as i64, account.bytes(), digest],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .ok_or(Error::Missing)?
        .ok_or(Error::Gone)
    }

    pub fn batches(&mut self, account: Id, bearer: &[u8], body: &[u8], now: i64) -> Result<Commit> {
        self.submit(account, bearer, body, now, false)
    }

    pub fn epochs(&mut self, account: Id, bearer: &[u8], body: &[u8], now: i64) -> Result<Commit> {
        self.submit(account, bearer, body, now, true)
    }

    fn submit(
        &mut self,
        account: Id,
        bearer: &[u8],
        body: &[u8],
        now: i64,
        epoch: bool,
    ) -> Result<Commit> {
        let tx = self.write()?;
        let access = authorize(&tx, account, bearer, now)?;
        let upload = if epoch {
            limit(body, relay::MAX_EPOCH_BODY)?;
            Upload::decode_epoch(body)?
        } else {
            access.owner()?;
            limit(body, relay::MAX_BATCH_BODY)?;
            Upload::decode_batch(body)?
        };
        let mut lookup = tx.prepare(
            "SELECT header,digest,author,pin FROM objects WHERE account=? AND signed_id=? AND (sequence=0)=?"
        )?;
        let mut rows = lookup.query(params![account.bytes(), hash(upload.header), epoch])?;
        if let Some(row) = rows.next()? {
            if row.get::<_, Vec<u8>>(0)? != upload.header
                || row.get::<_, Hash>(1)? != hash(upload.blob)
            {
                return Err(Error::InvalidObject);
            }
            if row.get::<_, [u8; 16]>(2)? != relay::challenge_request(access.device) {
                return Err(Error::Forbidden);
            }
            return Ok(Commit {
                pin: stored(Pin::decode(&row.get::<_, Vec<u8>>(3)?))?,
                created: false,
            });
        }
        drop(rows);
        drop(lookup);
        let mut chain = resume(&tx, account, access.pin)?;
        let (author, digest, action) = if epoch {
            let mut retired = tx.prepare("SELECT 1 FROM retired WHERE account=? AND value=?")?;
            let m = chain
                .verify_manifest_at_head(upload.header, |value| -> Result<bool> {
                    Ok(retired.exists(params![account.bytes(), value])?)
                })?
                .ok_or(Error::Conflict)?;
            m.check_blob(upload.blob)?;
            (m.author(), m.digest(), Some(m.action()))
        } else {
            let t = chain
                .verify_batch_at_head(upload.header)?
                .ok_or(Error::Conflict)?;
            t.check_blob(upload.blob)?;
            (t.author(), t.digest(), None)
        };
        if access.device != author.id()
            || (access.device.is_none() && action != Some(Action::Recover))
        {
            return Err(Error::Forbidden);
        }
        let commit = append(tx, &chain, upload, author, digest, action, now)?;
        if epoch {
            self.scrub();
        }
        Ok(commit)
    }
}

fn encode_page(page: &[(bool, Vec<u8>)]) -> Result<Vec<u8>> {
    let objects = page.iter().map(|(is_epoch, bytes)| match is_epoch {
        true => Object::Manifest(bytes),
        false => Object::Batch(bytes),
    });
    stored(relay::encode_after(&objects.collect::<Vec<_>>()))
}

fn resume(db: &Connection, account: Id, pin: Pin) -> Result<Chain> {
    let mut devices = Vec::new();
    let mut recovery = None;
    let mut members = db.prepare("SELECT bundle FROM members WHERE account=? ORDER BY device")?;
    let mut rows = members.query([account.bytes()])?;
    while let Some(row) = rows.next()? {
        let bundle = stored(Bundle::decode(&row.get::<_, Vec<u8>>(0)?))?;
        if bundle.id().is_some() {
            devices.push(bundle);
        } else {
            recovery = Some(bundle);
        }
    }
    let roster = Roster {
        recovery: recovery.ok_or(Error::Unavailable)?,
        devices,
        // The index is queried during manifest verification. Install collects only new retirements.
        retired_ids: Default::default(),
        retired_keys: Default::default(),
    };
    stored(Chain::resume(context(db, account)?, pin, roster))
}

// Only append advances the checkpoint. The pin, roster (including retirements),
// usage, object and invalidation of old capabilities commit together.
fn append(
    tx: Transaction<'_>,
    chain: &Chain,
    upload: Upload<'_>,
    author: Bundle,
    digest: Hash,
    action: Option<Action>,
    now: i64,
) -> Result<Commit> {
    let account = chain.context().account;
    let pin = chain.pin();
    let epoch = action.is_some();
    let history_limit = match action {
        Some(Action::Remove | Action::Recover) => HISTORY,
        _ => HISTORY - RESERVED,
    };
    if tx.execute(
        "UPDATE accounts SET pin=?1, history=history+?2,
         snapshot=CASE WHEN ?3 THEN ?4 ELSE snapshot END,
         journal=CASE WHEN ?3 THEN 0 ELSE journal+?4 END
         WHERE id=?5 AND history+?2<=?6 AND (?3 OR journal+?4<=?7)",
        params![
            pin.encode()?,
            upload.header.len() as i64,
            epoch,
            upload.blob.len() as i64,
            account.bytes(),
            history_limit,
            JOURNAL
        ],
    )? == 0
    {
        return Err(Error::Quota);
    }
    tx.execute(
        "INSERT INTO objects(account,epoch,sequence,signed_id,pin,author,header,digest,blob)
                VALUES(?,?,?,?,?,?,?,?,?)",
        params![
            account.bytes(),
            pin.epoch as i64,
            pin.sequence as i64,
            pin.head,
            pin.encode()?,
            relay::challenge_request(author.id()),
            upload.header,
            digest,
            upload.blob
        ],
    )?;
    pairs::retire(&tx, account, now)?;
    if let Some(action) = action {
        tx.execute(
            "UPDATE objects SET blob=NULL WHERE account=? AND blob IS NOT NULL AND epoch<?",
            params![account.bytes(), pin.epoch as i64],
        )?;
        clear_auth(&tx, account)?;
        let roster = chain.roster().ok_or(Error::Unavailable)?;
        tx.execute("DELETE FROM members WHERE account=?", [account.bytes()])?;
        for bundle in std::iter::once(&roster.recovery).chain(&roster.devices) {
            tx.execute(
                "INSERT INTO members VALUES(?,?,?)",
                params![
                    account.bytes(),
                    relay::challenge_request(bundle.id()),
                    bundle.encode()
                ],
            )?;
        }
        signin::retire(&tx, account)?;
        panel::retire(&tx, account)?;
        if matches!(action, Action::Remove | Action::Recover) {
            let mut insert = tx.prepare("INSERT INTO retired VALUES(?,?)")?;
            for id in &roster.retired_ids {
                insert.execute(params![account.bytes(), id.bytes()])?;
            }
            for key in &roster.retired_keys {
                insert.execute(params![account.bytes(), key])?;
            }
        }
    }
    tx.commit()?;
    Ok(Commit { pin, created: true })
}
