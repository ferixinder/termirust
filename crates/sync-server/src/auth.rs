use rusqlite::{Connection, OptionalExtension, params};
use termirust_sync_protocol::{
    Bundle, Context, Hash, Id, Login, Pin, Secret, SetupCode, hash, relay,
};

use crate::{Error, Relay, Result, config, limit, panel, stored};

pub(crate) struct Access {
    pub device: Option<Id>,
    pub pin: Pin,
}

impl Access {
    pub fn owner(&self) -> Result<Id> {
        self.device.ok_or(Error::Forbidden)
    }
}

pub(crate) fn authorize(db: &Connection, account: Id, bearer: &[u8], now: i64) -> Result<Access> {
    let token = Secret::decode(bearer).map_err(|_| Error::Unauthorized)?;
    let (device, manifest, pin): ([u8; 16], Hash, Vec<u8>) = db
        .query_row(
            "SELECT s.device,s.manifest,a.pin FROM sessions s
         JOIN accounts a ON a.id=s.account
         JOIN members m ON m.account=s.account AND m.device=s.device
         LEFT JOIN computers c ON c.account=s.account AND c.device=s.device
         WHERE s.account=? AND s.hash=? AND s.expires>? AND NOT a.disabled
         AND NOT coalesce(c.locked,0)",
            params![account.bytes(), hash(token.0.as_ref()), now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(Error::Unauthorized)?;
    let pin = stored(Pin::decode(&pin))?;
    if pin.manifest != manifest {
        return Err(Error::Unauthorized);
    }
    Ok(Access {
        device: stored(relay::read_challenge_request(&device))?,
        pin,
    })
}

/// Takes as long as a real write, so that the time does not show which accounts exist.
fn write_nothing(db: &Connection) -> Result<()> {
    match db.execute("UPDATE config SET challenge_bit=1-challenge_bit", [])? {
        1 => Ok(()),
        _ => Err(Error::Unavailable),
    }
}

impl Relay {
    pub fn create_enrollment(&mut self, now: i64) -> Result<SetupCode> {
        let tx = self.write()?;
        let cfg = config(&tx)?;
        let token = Secret::generate()?;
        tx.execute("DELETE FROM enrollments WHERE expires<=?", [now])?;
        tx.execute(
            "INSERT INTO enrollments(hash,expires) VALUES(?,?)",
            params![hash(token.0.as_ref()), now.saturating_add(900)],
        )?;
        tx.commit()?;
        Ok(SetupCode {
            instance: cfg.instance,
            endpoint: cfg.endpoint,
            token,
        })
    }

    pub fn challenge(&mut self, account: Id, body: &[u8], now: i64) -> Result<Hash> {
        limit(body, relay::MAX_CONTROL)?;
        let device = relay::read_challenge_request(body)?;
        let challenge = *Secret::generate()?.0;
        let tx = self.write()?;
        tx.execute("DELETE FROM challenges WHERE expires<=?", [now])?;
        let pin: Option<Vec<u8>> = tx
            .query_row(
                "SELECT pin FROM accounts JOIN members ON account=id
             WHERE id=? AND device=? AND NOT disabled",
                params![account.bytes(), relay::challenge_request(device)],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(bytes) = pin {
            tx.execute(
                "INSERT INTO challenges VALUES(?,?,?,?,?)",
                params![
                    challenge,
                    account.bytes(),
                    body,
                    stored(Pin::decode(&bytes))?.manifest,
                    now.saturating_add(60)
                ],
            )?;
        } else {
            write_nothing(&tx)?;
        }
        tx.commit()?;
        Ok(challenge)
    }

    pub fn session(&mut self, account: Id, body: &[u8], now: i64) -> Result<Secret> {
        // Always run Login::verify, including for unknown principals and malformed requests.
        let mut padded = [0; 112];
        let len = body.len().min(padded.len());
        padded[..len].copy_from_slice(&body[..len]);
        let login = Login::decode(&padded)?;
        let device = relay::challenge_request(login.device());
        let dummy = self.dummy;
        let tx = self.write()?;
        let cfg = config(&tx)?;
        let row = tx
            .query_row(
                "SELECT vault,bundle,pin FROM accounts JOIN members ON account=id
             WHERE id=? AND device=? AND NOT disabled",
                params![account.bytes(), device],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get::<_, [u8; 80]>(1)?,
                        r.get::<_, [u8; 80]>(2)?,
                    ))
                },
            )
            .optional()?;
        let listed = row.is_some();
        let (vault, bundle, pin) = row.unwrap_or((account.bytes(), dummy, [0; 80]));
        let ctx = Context {
            instance: cfg.instance,
            account,
            vault: stored(Id::new(vault))?,
        };
        let manifest = stored(Pin::decode(&pin))?.manifest;
        let valid: Option<bool> = tx
            .query_row(
                "DELETE FROM challenges WHERE challenge=?
             RETURNING account=? AND device=? AND manifest=? AND expires>?",
                params![login.challenge(), account.bytes(), device, manifest, now],
                |r| r.get(0),
            )
            .optional()?;
        if valid.is_none() {
            write_nothing(&tx)?;
        }
        let verified = login.verify(
            ctx,
            &cfg.endpoint,
            stored(Bundle::decode(&bundle))?,
            login.challenge(),
        );
        if verified.is_err() || !listed || valid != Some(true) || body.len() != padded.len() {
            tx.commit()?;
            return Err(Error::Unauthorized);
        }
        if panel::arrive(&tx, account, &device, now)? {
            tx.commit()?;
            // It has proven who it is, so it may know. Otherwise it would look for its removal.
            return Err(Error::Forbidden);
        }
        let token = Secret::generate()?;
        tx.execute("DELETE FROM sessions WHERE expires<=?", [now])?;
        tx.execute(
            "INSERT INTO sessions VALUES(?,?,?,?,?)",
            params![
                hash(token.0.as_ref()),
                account.bytes(),
                device,
                manifest,
                now.saturating_add(900)
            ],
        )?;
        tx.commit()?;
        Ok(token)
    }
}
