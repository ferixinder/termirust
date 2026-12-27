use std::{fs, sync::Barrier, thread};

use tempfile::TempDir;
use termirust_sync_protocol::{
    Action, Bundle, Chain, EpochKey, Hash, Login, Proposal, hash,
    pairing::{Commitment, NewDevice, Trusted},
    relay::{self, AccountBody, Object, Upload},
};

use super::*;

type Test = std::result::Result<(), Box<dyn std::error::Error>>;
const CANARY: &[u8] = b"private canary: vault password and host";

fn database() -> (TempDir, Relay) {
    let dir = tempfile::tempdir().expect("temporary directory");
    let endpoint = Endpoint::new("https://relay.example", [7; 32]).expect("endpoint");
    let relay = Relay::open(dir.path().join("sync.db"), endpoint).expect("create relay");
    (dir, relay)
}

fn device() -> Result<Keys> {
    Ok(Keys::device(
        Id::generate()?,
        &Secret::generate()?,
        &Secret::generate()?,
    )?)
}

fn upload(p: &Proposal) -> Upload<'_> {
    Upload {
        header: &p.header,
        blob: &p.blob,
    }
}

struct Client {
    a: Id,
    owner: Keys,
    recovery: Keys,
    chain: Chain,
    key: EpochKey,
    body: AccountBody,
    genesis: Pin,
}

impl Client {
    fn pending(db: &mut Relay) -> Result<Self> {
        let code = db.create_enrollment(0)?;
        let a = Id::generate()?;
        let ctx = Context {
            instance: code.instance,
            account: a,
            vault: Id::generate()?,
        };
        let mut chain = Chain::new(ctx);
        let recovery = Keys::recovery(ctx, &Secret::generate()?)?;
        let owner = device()?;
        let p = chain.propose_manifest(
            Action::Create,
            &owner,
            recovery.bundle(),
            &[owner.bundle()],
            CANARY,
        )?;
        let m = chain.verify_manifest(&p.header)?;
        let (key, _) = m.open(&owner, &p.blob)?;
        Ok(Self {
            a,
            owner,
            recovery,
            chain,
            key,
            body: upload(&p).encode_account(&code.token)?,
            genesis: m.pin(),
        })
    }

    fn new(db: &mut Relay) -> Result<Self> {
        let c = Self::pending(db)?;
        assert_eq!(
            db.enroll(c.body.as_ref(), 0)?,
            Commit {
                pin: c.genesis,
                created: true
            }
        );
        Ok(c)
    }

    fn proof(&self, db: &mut Relay, keys: &Keys, now: i64) -> Result<[u8; 112]> {
        let d = relay::challenge_request(keys.bundle().id());
        let h = db.challenge(self.a, &d, now)?;
        Ok(Login::sign(self.chain.context(), &db.config()?.endpoint, keys, h)?.encode())
    }

    fn login(&self, db: &mut Relay, keys: &Keys) -> Result<Hash> {
        let proof = self.proof(db, keys, 1)?;
        Ok(*db.session(self.a, &proof, 1)?.0)
    }

    fn batch(&self) -> Result<Proposal> {
        Ok(self.chain.propose_batch(&self.owner, &self.key, CANARY)?)
    }

    fn epoch(&self, action: Action, mut members: Vec<Bundle>) -> Result<Proposal> {
        members.sort_by_key(Bundle::id);
        let signer = if action == Action::Recover {
            &self.recovery
        } else {
            &self.owner
        };
        Ok(self
            .chain
            .propose_manifest(action, signer, self.recovery.bundle(), &members, CANARY)?)
    }

    fn advance(&mut self, db: &mut Relay, token: &Hash, p: &Proposal) -> Result<Pin> {
        let commit = db.epochs(self.a, token, &upload(p).encode_epoch()?, 2)?;
        let manifest = self.chain.verify_manifest(&p.header)?;
        assert_eq!(
            commit,
            Commit {
                pin: manifest.pin(),
                created: true
            }
        );
        self.key = manifest.open(&self.recovery, &p.blob)?.0;
        Ok(commit.pin)
    }
}

#[test]
fn pair_remove_and_recover() -> Test {
    let (_dir, mut db) = database();
    let mut c = Client::new(&mut db)?;
    let a = c.a;
    let owner = c.login(&mut db, &c.owner)?;
    let second = device()?;
    let (trusted, invite, commitment) =
        Trusted::commit(&c.chain, &db.config()?.endpoint, c.genesis.head, &c.owner)?;
    let q = invite.slot;
    let body = commitment.encode();
    db.pairs(a, &owner, &body, 2)?;
    assert_eq!(db.pairs(a, &owner, &body, 2), Err(Error::Conflict));
    assert_eq!(db.reply(a, &owner, q, 2), Err(Error::Missing));
    assert_eq!(db.opening(a, q, 2), Err(Error::Missing));
    let (joined, b2) = NewDevice::fix(invite, db.commitment(a, q, 2)?).join(&second)?;
    let mut bad = b2;
    bad[223] ^= 1;
    assert_eq!(db.post_reply(a, q, &bad, 2), Err(Error::InvalidObject));
    db.post_reply(a, q, &b2, 2)?;
    assert_eq!(db.post_reply(a, q, &b2, 2), Err(Error::Conflict));
    let (opening, compare) = trusted.accept(&db.reply(a, &owner, q, 2)?)?.open()?;
    let mut bad = opening.clone();
    *bad.last_mut().expect("signature") ^= 1;
    assert_eq!(
        db.post_open(a, &owner, q, &bad, 2),
        Err(Error::InvalidObject)
    );
    db.post_open(a, &owner, q, &opening, 2)?;
    assert_eq!(
        db.post_open(a, &owner, q, &opening, 2),
        Err(Error::Conflict)
    );
    let (digits, confirm) = compare.digits();
    let (other, accept) = joined.verify(&db.opening(a, q, 2)?)?.digits();
    assert_eq!(digits, other);
    let bundle = confirm.confirm(true, c.chain.pin())?;
    let add = c.epoch(Action::Add, vec![c.owner.bundle(), bundle])?;
    let next = c.advance(&mut db, &owner, &add)?;
    assert_eq!(db.opening(a, q, 2), Err(Error::Gone));
    assert_eq!(db.head(a, &owner, 2), Err(Error::Unauthorized));
    let guest = c.login(&mut db, &second)?;
    let page = db.after(a, &guest, [0; 32], next.head, 2)?;
    let objects = relay::decode_after(&page)?;
    let history = accept.confirm(true)?.advance(objects[0])?;
    let Object::Manifest(m) = objects[1] else {
        panic!("missing add")
    };
    let (chain, verified) = history.verify_add(m)?;
    verified.open(&second, &db.blob(a, &guest, verified.digest(), 2)?)?;
    assert_eq!(chain, c.chain);

    let owner = c.login(&mut db, &c.owner)?;
    db.pairs(a, &owner, &slot(2), 2)?;
    assert_eq!(db.reply(a, &guest, [2; 16], 2), Err(Error::Forbidden));
    assert_eq!(
        db.post_open(a, &guest, [2; 16], &opening, 2),
        Err(Error::Forbidden)
    );
    let pending = c.proof(&mut db, &second, 2)?;
    let remove = c.epoch(Action::Remove, vec![c.owner.bundle()])?;
    assert_eq!(
        db.epochs(a, &guest, &upload(&remove).encode_epoch()?, 2),
        Err(Error::Forbidden)
    );
    c.advance(&mut db, &owner, &remove)?;
    assert_eq!(db.head(a, &guest, 2), Err(Error::Unauthorized));
    assert_eq!(db.session(a, &pending, 2).err(), Some(Error::Unauthorized));
    assert_eq!(c.login(&mut db, &second), Err(Error::Unauthorized));

    let recovery = c.login(&mut db, &c.recovery)?;
    assert_eq!(db.head(a, &recovery, 2)?, c.chain.pin());
    assert_eq!(db.pairs(a, &recovery, &slot(3), 2), Err(Error::Forbidden));
    assert_eq!(
        db.batches(a, &recovery, &upload(&c.batch()?).encode_batch()?, 2),
        Err(Error::Forbidden)
    );
    assert_eq!(
        db.epochs(a, &recovery, &upload(&remove).encode_epoch()?, 2),
        Err(Error::Forbidden)
    );
    let fresh = device()?;
    let recover = c.epoch(Action::Recover, vec![fresh.bundle()])?;
    let pin = c.advance(&mut db, &recovery, &recover)?;
    assert_eq!(db.head(a, &recovery, 2), Err(Error::Unauthorized));
    assert_eq!(c.login(&mut db, &c.owner), Err(Error::Unauthorized));
    let replacement = c.login(&mut db, &fresh)?;
    assert_eq!(db.head(a, &replacement, 2)?, pin);
    let again = c.login(&mut db, &c.recovery)?;
    assert!(
        !db.epochs(a, &again, &upload(&recover).encode_epoch()?, 2)?
            .created
    );
    Ok(())
}

#[test]
fn removed_devices_get_the_way_to_their_removal_and_nobody_else_does() -> Test {
    let (_dir, mut db) = database();
    let mut c = Client::new(&mut db)?;
    let (a, second) = (c.a, device()?);
    let owner = c.login(&mut db, &c.owner)?;
    let add = c.epoch(Action::Add, vec![c.owner.bundle(), second.bundle()])?;
    let head = c.advance(&mut db, &owner, &add)?.head;
    let endpoint = db.config()?.endpoint;
    let ctx = c.chain.context();
    let ask = |keys: &Keys, head| Login::sign_leave(ctx, &endpoint, keys, head).map(|l| l.encode());

    // Still on the list.
    assert_eq!(db.removal(a, &ask(&second, head)?), Err(Error::Conflict));
    let owner = c.login(&mut db, &c.owner)?;
    let remove = c.epoch(Action::Remove, vec![c.owner.bundle()])?;
    c.advance(&mut db, &owner, &remove)?;
    let owner = c.login(&mut db, &c.owner)?;
    let batch = c.batch()?;
    db.batches(a, &owner, &upload(&batch).encode_batch()?, 2)?;

    // Only up to the removal.
    let page = db.removal(a, &ask(&second, head)?)?;
    assert_eq!(
        relay::decode_after(&page)?,
        [Object::Manifest(&remove.header)]
    );

    let refused = Err(Error::Unauthorized);
    // From before it was there, from nowhere, and in another account.
    assert_eq!(db.removal(a, &ask(&second, c.genesis.head)?), refused);
    assert_eq!(db.removal(a, &ask(&second, [9; 32])?), refused);
    assert_eq!(db.removal(Id::generate()?, &ask(&second, head)?), refused);
    // Another key, the recovery code, a login, and a broken request.
    assert_eq!(db.removal(a, &ask(&device()?, head)?), refused);
    assert_eq!(db.removal(a, &ask(&c.recovery, head)?), refused);
    let login = Login::sign(ctx, &endpoint, &second, head)?.encode();
    assert_eq!(db.removal(a, &login), refused);
    let mut proof = ask(&second, head)?;
    proof[111] ^= 1;
    assert_eq!(db.removal(a, &proof), refused);
    assert_eq!(db.removal(a, &ask(&second, head)?[..111]), refused);
    db.disable(a)?;
    assert_eq!(db.removal(a, &ask(&second, head)?), refused);
    Ok(())
}

fn slot(n: u8) -> [u8; 48] {
    Commitment {
        slot: [n; 16],
        digest: [n; 32],
    }
    .encode()
}

#[test]
fn retries_and_compaction_survive_reopen() -> Test {
    let (dir, mut db) = database();
    let mut c = Client::new(&mut db)?;
    let a = c.a;
    let t = c.login(&mut db, &c.owner)?;
    db.pairs(a, &t, &slot(1), 2)?;
    let p = c.batch()?;
    let body = upload(&p).encode_batch()?;
    let first = db.batches(a, &t, &body, 2)?;
    assert_eq!(first.pin, c.chain.verify_batch(&p.header)?.pin());
    assert_eq!(db.commitment(a, [1; 16], 2), Err(Error::Gone));
    let p2 = c.batch()?;
    db.batches(a, &t, &upload(&p2).encode_batch()?, 2)?;
    c.chain.verify_batch(&p2.header)?;
    assert!(!db.batches(a, &t, &body, 2)?.created);
    let compact = c.epoch(Action::Compact, vec![c.owner.bundle()])?;
    let pin = c.advance(&mut db, &t, &compact)?;
    let proof = c.proof(&mut db, &c.owner, 3)?;
    drop(db);
    let mut db = Relay::reopen(dir.path().join("sync.db"))?;
    let token = *db.session(a, &proof, 4)?.0;
    let next = c.epoch(Action::Compact, vec![c.owner.bundle()])?;
    let latest = c.advance(&mut db, &token, &next)?;
    let t = c.login(&mut db, &c.owner)?;
    assert_eq!(
        db.enroll(c.body.as_ref(), 5)?,
        Commit {
            pin: c.genesis,
            created: false
        }
    );
    assert_eq!(
        db.batches(a, &t, &body, 5)?,
        Commit {
            pin: first.pin,
            created: false
        }
    );
    assert_eq!(
        db.epochs(a, &t, &upload(&compact).encode_epoch()?, 5)?,
        Commit {
            pin,
            created: false
        }
    );
    assert_eq!(db.head(a, &t, 5)?, latest);
    for blob in [&p.blob, &compact.blob] {
        assert_eq!(db.blob(a, &t, hash(blob), 5), Err(Error::Gone));
    }
    let mut bad = body;
    *bad.last_mut().expect("blob") ^= 1;
    assert_eq!(db.batches(a, &t, &bad, 5), Err(Error::InvalidObject));
    assert_eq!(db.enroll(c.body.as_ref(), 900), Err(Error::Unauthorized));
    Ok(())
}

#[test]
fn two_connections_race_one_head() -> Test {
    let (dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let token = c.login(&mut db, &c.owner)?;
    let other = Relay::reopen(dir.path().join("sync.db"))?;
    let barrier = Barrier::new(2);
    let first = upload(&c.batch()?).encode_batch()?;
    let second = upload(&c.batch()?).encode_batch()?;
    let run = |mut r: Relay, body: Vec<u8>| {
        barrier.wait();
        r.batches(c.a, &token, &body, 2)
    };
    let results = thread::scope(|s| {
        let a = s.spawn(|| run(db, first));
        let b = s.spawn(|| run(other, second));
        [a.join().expect("first"), b.join().expect("second")]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.contains(&Err(Error::Conflict)));
    let db = Relay::reopen(dir.path().join("sync.db"))?;
    assert_eq!(db.head(c.a, &token, 3)?.sequence, 1);
    Ok(())
}

#[test]
fn unlisted_devices_cost_the_same_writes_but_store_nothing() -> Test {
    let (dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let observer = Connection::open(dir.path().join("sync.db"))?;
    let version = || observer.pragma_query_value(None, "data_version", |r| r.get::<_, i64>(0));
    let d = relay::challenge_request(c.owner.bundle().id());
    for (account, device) in [
        (c.a, d),
        (c.a, Id::generate()?.bytes()),
        (Id::generate()?, d),
    ] {
        let before = version()?;
        let challenge = db.challenge(account, &device, 1)?;
        let after = version()?;
        assert_ne!(after, before);
        let stored = "SELECT count(*) FROM challenges";
        let rows: u32 = observer.query_row(stored, [], |r| r.get(0))?;
        assert_eq!(rows, u32::from((account, device) == (c.a, d)));

        let login = [device.as_slice(), &challenge, &[7; 64]].concat();
        assert_eq!(
            db.session(account, &login, 1).err(),
            Some(Error::Unauthorized)
        );
        assert_ne!(version()?, after);
    }
    assert_eq!(db.accounts()?.len(), 1);
    Ok(())
}

#[test]
fn failed_expired_and_foreign_credentials() -> Test {
    let (_dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let d = Client::new(&mut db)?;
    let t = c.login(&mut db, &c.owner)?;
    let other = d.login(&mut db, &d.owner)?;
    let a = c.a;
    assert_eq!(db.head(a, &other, 2), Err(Error::Unauthorized));
    assert_eq!(db.head(a, &[0; 32], 2), Err(Error::Unauthorized));
    assert_eq!(db.head(a, &t[..31], 2), Err(Error::Unauthorized));
    let body = upload(&c.batch()?).encode_batch()?;
    assert_eq!(db.batches(d.a, &t, &body, 2), Err(Error::Unauthorized));
    assert_eq!(db.batches(d.a, &other, &body, 2), Err(Error::InvalidObject));
    assert_eq!(
        db.after(a, &t, [0; 32], d.genesis.head, 2),
        Err(Error::Conflict)
    );
    assert_eq!(
        db.blob(
            a,
            &t,
            hash(Upload::decode_account(d.body.as_ref())?.1.blob),
            2
        ),
        Err(Error::Missing)
    );
    let proof = c.proof(&mut db, &c.owner, 2)?;
    let mut bad = proof;
    bad[111] ^= 1;
    assert_eq!(db.session(a, &bad, 2).err(), Some(Error::Unauthorized));
    assert_eq!(db.session(a, &proof, 2).err(), Some(Error::Unauthorized));
    let proof = c.proof(&mut db, &c.owner, 2)?;
    let valid = db.session(a, &proof, 2)?;
    assert_eq!(db.session(a, &proof, 2).err(), Some(Error::Unauthorized));
    let unknown = Id::generate()?;
    let h = db.challenge(unknown, &[0; 16], 2)?;
    let fake = Login::sign(c.chain.context(), &db.config()?.endpoint, &c.recovery, h)?;
    assert_eq!(
        db.session(unknown, &fake.encode(), 2).err(),
        Some(Error::Unauthorized)
    );
    assert_eq!(
        db.session(unknown, b"bad", 2).err(),
        Some(Error::Unauthorized)
    );
    assert_eq!(c.login(&mut db, &d.owner), Err(Error::Unauthorized));
    let proof = c.proof(&mut db, &c.owner, 2)?;
    assert_eq!(db.session(a, &proof, 62).err(), Some(Error::Unauthorized));
    assert_eq!(db.head(a, valid.0.as_ref(), 901)?, c.genesis);
    assert_eq!(db.head(a, valid.0.as_ref(), 902), Err(Error::Unauthorized));
    Ok(())
}

#[test]
fn admin_and_endpoint_invalidate_capabilities() -> Test {
    let (dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let a = c.a;
    let t = c.login(&mut db, &c.owner)?;
    let proof = c.proof(&mut db, &c.owner, 1)?;
    db.pairs(a, &t, &slot(1), 1)?;
    db.disable(a)?;
    assert!(db.accounts()?[0].disabled);
    assert_eq!(db.commitment(a, [1; 16], 2), Err(Error::Missing));
    assert_eq!(db.enroll(c.body.as_ref(), 2), Err(Error::Unauthorized));
    assert_eq!(c.login(&mut db, &c.owner), Err(Error::Unauthorized));
    db.enable(a)?;
    assert_eq!(db.head(a, &t, 2), Err(Error::Unauthorized));
    assert_eq!(db.session(a, &proof, 2).err(), Some(Error::Unauthorized));
    let t = c.login(&mut db, &c.owner)?;
    let pending = Client::pending(&mut db)?;
    let proof = c.proof(&mut db, &c.owner, 2)?;
    let endpoint = Endpoint::new("https://new.example", [8; 32])?;
    let change = db.change_endpoint(endpoint.clone())?;
    assert_eq!(change.instance, c.chain.context().instance);
    drop(db);
    let mut db = Relay::reopen(dir.path().join("sync.db"))?;
    assert_eq!(db.config()?.endpoint, endpoint);
    assert_eq!(db.head(a, &t, 2), Err(Error::Unauthorized));
    assert_eq!(db.session(a, &proof, 2).err(), Some(Error::Unauthorized));
    assert_eq!(
        db.enroll(pending.body.as_ref(), 2),
        Err(Error::Unauthorized)
    );
    let t = c.login(&mut db, &c.owner)?;
    db.delete(a)?;
    assert!(db.accounts()?.is_empty());
    assert_eq!(db.head(a, &t, 2), Err(Error::Unauthorized));
    assert_eq!(db.delete(a), Err(Error::Missing));
    Ok(())
}

#[test]
fn enrollment_is_atomic_and_bound_to_exact_request() -> Test {
    let (dir, mut db) = database();
    let c = Client::pending(&mut db)?;
    assert_eq!(db.account_limit, 8);
    db.db.execute_batch(
        "CREATE TRIGGER fail BEFORE INSERT ON objects BEGIN SELECT RAISE(ABORT,'stop'); END;",
    )?;
    assert_eq!(db.enroll(c.body.as_ref(), 1), Err(Error::Unavailable));
    drop(db);
    let mut db = Relay::reopen(dir.path().join("sync.db"))?;
    assert!(db.accounts()?.is_empty());
    db.db.execute_batch("DROP TRIGGER fail")?;
    assert!(db.enroll(c.body.as_ref(), 1)?.created);
    let mut bad = c.body.as_ref().to_vec();
    *bad.last_mut().expect("ciphertext") ^= 1;
    assert_eq!(db.enroll(&bad, 1), Err(Error::Unauthorized));
    let second = Client::pending(&mut db)?;
    db.account_limit = 1;
    assert_eq!(db.enroll(second.body.as_ref(), 1), Err(Error::Quota));
    assert!(!db.enroll(c.body.as_ref(), 1)?.created);
    db.delete(c.a)?;
    assert_eq!(db.enroll(c.body.as_ref(), 1), Err(Error::Unauthorized));
    assert!(db.enroll(second.body.as_ref(), 899)?.created);
    Ok(())
}

#[test]
fn failed_rotation_keeps_checkpoint_and_old_blob() -> Test {
    let (dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let t = c.login(&mut db, &c.owner)?;
    let p = c.epoch(Action::Compact, vec![c.owner.bundle()])?;
    let body = upload(&p).encode_epoch()?;
    db.db.execute_batch(
        "CREATE TRIGGER fail BEFORE INSERT ON members BEGIN SELECT RAISE(ABORT,'stop'); END;",
    )?;
    assert_eq!(db.epochs(c.a, &t, &body, 2), Err(Error::Unavailable));
    drop(db);
    let mut db = Relay::reopen(dir.path().join("sync.db"))?;
    assert_eq!(db.head(c.a, &t, 2)?, c.genesis);
    let (_, original) = Upload::decode_account(c.body.as_ref())?;
    assert_eq!(db.blob(c.a, &t, hash(original.blob), 2)?, original.blob);
    db.db.execute_batch("DROP TRIGGER fail")?;
    assert!(db.epochs(c.a, &t, &body, 3)?.created);
    Ok(())
}

#[test]
fn slots_are_scoped_single_use_and_expire_at_five_minutes() -> Test {
    let (_dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let d = Client::new(&mut db)?;
    let t = c.login(&mut db, &c.owner)?;
    for n in 1..=3 {
        db.pairs(c.a, &t, &slot(n), 1)?;
    }
    assert_eq!(db.pairs(c.a, &t, &slot(4), 2), Err(Error::Throttled));
    assert_eq!(db.commitment(d.a, [1; 16], 2), Err(Error::Missing));
    assert_eq!(db.post_reply(d.a, [1; 16], b"", 2), Err(Error::Missing));
    assert_eq!(db.commitment(c.a, [1; 16], 300)?, [1; 32]);
    assert_eq!(db.commitment(c.a, [1; 16], 301), Err(Error::Gone));
    assert_eq!(db.post_reply(c.a, [1; 16], b"", 301), Err(Error::Gone));
    db.pairs(c.a, &t, &slot(4), 301)?;
    assert_eq!(db.pairs(c.a, &t, &slot(1), 301), Err(Error::Gone));
    Ok(())
}

#[test]
fn retired_slots_survive_until_a_day_after_scheduled_expiry() -> Test {
    let (_dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let t = c.login(&mut db, &c.owner)?;
    db.pairs(c.a, &t, &slot(1), 1)?;
    db.batches(c.a, &t, &upload(&c.batch()?).encode_batch()?, 2)?;
    db.pairs(c.a, &t, &slot(2), 2)?;

    let cutoff = 301 + 86400;
    let proof = c.proof(&mut db, &c.owner, cutoff - 1)?;
    let t = *db.session(c.a, &proof, cutoff - 1)?.0;
    db.pairs(c.a, &t, &slot(3), cutoff - 1)?;
    assert_eq!(db.commitment(c.a, [1; 16], cutoff - 1), Err(Error::Gone));
    db.pairs(c.a, &t, &slot(4), cutoff)?;
    assert_eq!(db.commitment(c.a, [1; 16], cutoff), Err(Error::Missing));
    assert_eq!(db.commitment(c.a, [2; 16], cutoff), Err(Error::Gone));
    let count: u32 = db
        .db
        .query_row("SELECT count(*) FROM slots", [], |r| r.get(0))?;
    assert_eq!(count, 3);
    Ok(())
}

#[test]
fn signed_history_reserve_and_independent_journal_limit() -> Test {
    let (_dir, mut db) = database();
    let mut c = Client::new(&mut db)?;
    let t = c.login(&mut db, &c.owner)?;
    let a = c.a;
    let p = c.batch()?;
    let body = upload(&p).encode_batch()?;
    // Seed usage at the boundary instead of signing half a million headers.
    db.db.execute("UPDATE accounts SET journal=33554432", [])?;
    assert_eq!(db.batches(a, &t, &body, 2), Err(Error::Quota));
    let guest = device()?;
    let add = c.epoch(Action::Add, vec![c.owner.bundle(), guest.bundle()])?;
    c.advance(&mut db, &t, &add)?;
    assert_eq!(db.accounts()?[0].journal, 0);
    let t = c.login(&mut db, &c.owner)?;
    db.db
        .execute("UPDATE accounts SET history=134217728-65536", [])?;
    let compact = c.epoch(Action::Compact, vec![c.owner.bundle(), guest.bundle()])?;
    assert_eq!(
        db.epochs(a, &t, &upload(&compact).encode_epoch()?, 2),
        Err(Error::Quota)
    );
    assert_eq!(
        db.batches(a, &t, &upload(&c.batch()?).encode_batch()?, 2),
        Err(Error::Quota)
    );
    let remove = c.epoch(Action::Remove, vec![c.owner.bundle()])?;
    c.advance(&mut db, &t, &remove)?;
    let r = c.login(&mut db, &c.recovery)?;
    let recover = c.epoch(Action::Recover, vec![device()?.bundle()])?;
    db.db.execute("UPDATE accounts SET history=134217728", [])?;
    assert_eq!(
        db.epochs(a, &r, &upload(&recover).encode_epoch()?, 2),
        Err(Error::Quota)
    );
    db.db.execute(
        "UPDATE accounts SET history=134217728-?",
        [recover.header.len() as i64],
    )?;
    c.advance(&mut db, &r, &recover)?;
    assert_eq!(db.accounts()?[0].history, 134217728);
    Ok(())
}

#[test]
fn forward_pages_and_plaintext_canaries() -> Test {
    let (dir, mut db) = database();
    let mut c = Client::new(&mut db)?;
    let t = c.login(&mut db, &c.owner)?;
    let a = c.a;
    let mut pins = vec![c.genesis];
    for _ in 0..66 {
        let p = c.batch()?;
        let pin = db.batches(a, &t, &upload(&p).encode_batch()?, 2)?.pin;
        pins.push(pin);
        assert_eq!(c.chain.verify_batch(&p.header)?.pin(), pin);
    }
    let first = db.after(a, &t, [0; 32], pins[65].head, 3)?;
    let page = relay::decode_after(&first)?;
    assert_eq!(page.len(), 64);
    let Object::Batch(last) = page[63] else {
        panic!("expected batch")
    };
    let next = db.after(a, &t, hash(last), pins[65].head, 3)?;
    assert_eq!(relay::decode_after(&next)?.len(), 2);
    for head in [pins[65].head, pins[66].head, [99; 32]] {
        assert_eq!(
            db.after(a, &t, head, pins[65].head, 3),
            Err(Error::Conflict)
        );
    }
    let scan = || -> std::io::Result<()> {
        for file in fs::read_dir(dir.path())? {
            let bytes = fs::read(file?.path())?;
            for canary in [CANARY, &t, &c.body.as_ref()[..32]] {
                assert!(!bytes.windows(canary.len()).any(|w| w == canary));
            }
        }
        Ok(())
    };
    scan()?;
    drop(db);
    scan()?;
    Ok(())
}

#[test]
fn malformed_blob_lengths_fail_before_commit_or_retry() -> Test {
    let (_dir, mut db) = database();
    let c = Client::pending(&mut db)?;
    let (code, genesis) = Upload::decode_account(c.body.as_ref())?;
    let empty = Upload {
        blob: &[],
        ..genesis
    }
    .encode_account(&code)?;
    assert_eq!(db.enroll(empty.as_ref(), 0), Err(Error::Invalid));
    db.enroll(c.body.as_ref(), 0)?;
    let t = c.login(&mut db, &c.owner)?;
    let batch = c.batch()?;
    for len in [0, 40, 4135, 4137, 8231] {
        let blob = &vec![0; len];
        let y = Upload {
            header: &batch.header,
            blob,
        }
        .encode_batch()?;
        let z = Upload { blob, ..genesis }.encode_epoch()?;
        assert_eq!(db.batches(c.a, &t, &y, 2), Err(Error::Invalid));
        assert_eq!(db.epochs(c.a, &t, &z, 2), Err(Error::Invalid));
    }
    assert_eq!(db.head(c.a, &t, 2)?, c.genesis);
    assert_eq!(db.accounts()?[0].journal, 0);
    Ok(())
}

#[test]
fn bad_object_never_advances_head() -> Test {
    let (_dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let a = c.a;
    let t = c.login(&mut db, &c.owner)?;
    let mut p = c.batch()?;
    p.blob[0] ^= 1;
    assert_eq!(
        db.batches(a, &t, &upload(&p).encode_batch()?, 2),
        Err(Error::InvalidObject)
    );
    p.blob[0] ^= 1;
    *p.header.last_mut().expect("signature") ^= 1;
    assert_eq!(
        db.batches(a, &t, &upload(&p).encode_batch()?, 2),
        Err(Error::InvalidObject)
    );
    assert_eq!(db.batches(a, &t, &[0; 7], 2), Err(Error::Invalid));
    assert_eq!(
        db.batches(a, &t, &vec![0; relay::MAX_BATCH_BODY + 1], 2),
        Err(Error::TooLarge)
    );
    assert_eq!(db.head(a, &t, 3)?, c.genesis);
    Ok(())
}

#[test]
fn corrupt_stored_values_are_unavailable() -> Test {
    let (_dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let t = c.login(&mut db, &c.owner)?;
    let proof = c.proof(&mut db, &c.owner, 1)?;
    let body = upload(&c.batch()?).encode_batch()?;
    db.db.execute("UPDATE objects SET pin=x''", [])?;
    assert_eq!(db.enroll(c.body.as_ref(), 2), Err(Error::Unavailable));
    db.db
        .execute("UPDATE accounts SET vault=zeroblob(16)", [])?;
    assert_eq!(db.batches(c.a, &t, &body, 2), Err(Error::Unavailable));
    db.db.execute(
        "UPDATE accounts SET vault=?",
        [c.chain.context().vault.bytes()],
    )?;
    db.db
        .execute("UPDATE members SET bundle=zeroblob(80)", [])?;
    assert_eq!(db.session(c.a, &proof, 2).err(), Some(Error::Unavailable));
    assert_eq!(db.batches(c.a, &t, &body, 2), Err(Error::Unavailable));
    db.db.execute("UPDATE accounts SET pin=x''", [])?;
    assert_eq!(db.challenge(c.a, &[0; 16], 2), Err(Error::Unavailable));
    assert_eq!(db.challenge(c.a, &[0; 15], 2), Err(Error::Invalid));
    Ok(())
}

#[test]
fn full_database_rolls_back_the_entire_write() -> Test {
    let (dir, mut db) = database();
    let c = Client::new(&mut db)?;
    let t = c.login(&mut db, &c.owner)?;
    let initial = db.accounts()?;
    let p = c
        .chain
        .propose_batch(&c.owner, &c.key, &vec![5; 128 * 1024])?;
    let body = upload(&p).encode_batch()?;
    let pages: u32 = db.db.pragma_query_value(None, "page_count", |r| r.get(0))?;
    let cap: u32 = db
        .db
        .pragma_update_and_check(None, "max_page_count", pages, |r| r.get(0))?;
    assert_eq!(pages, cap);
    assert_eq!(db.batches(c.a, &t, &body, 2), Err(Error::Unavailable));
    drop(db);
    let mut db = Relay::reopen(dir.path().join("sync.db"))?;
    assert_eq!(db.accounts()?, initial);
    assert_eq!(db.head(c.a, &t, 3)?, c.genesis);
    assert!(db.batches(c.a, &t, &body, 3)?.created);
    Ok(())
}

#[test]
fn batches_skip_retirements_and_epochs_probe_individual_credentials() -> Test {
    let (_dir, mut db) = database();
    let mut c = Client::new(&mut db)?;
    let t = c.login(&mut db, &c.owner)?;
    db.db
        .execute_batch("ALTER TABLE retired RENAME TO hidden")?;
    let batch = c.batch()?;
    db.batches(c.a, &t, &upload(&batch).encode_batch()?, 2)?;
    c.chain.verify_batch(&batch.header)?;
    db.db
        .execute_batch("ALTER TABLE hidden RENAME TO retired")?;

    let fresh = device()?.bundle();
    let recover = c.epoch(Action::Recover, vec![fresh])?;
    let body = upload(&recover).encode_epoch()?;
    let r = c.login(&mut db, &c.recovery)?;
    let bytes = fresh.encode();
    for value in [&bytes[..16], &bytes[16..48], &bytes[48..]] {
        db.db.execute(
            "INSERT INTO retired VALUES(?,?)",
            params![c.a.bytes(), value],
        )?;
        assert_eq!(db.epochs(c.a, &r, &body, 2), Err(Error::InvalidObject));
        db.db.execute("DELETE FROM retired", [])?;
    }
    db.db.execute_batch(
        "INSERT INTO retired SELECT id, randomblob(16) FROM accounts;
         INSERT INTO retired SELECT id, randomblob(32) FROM accounts;
         INSERT INTO retired SELECT id, randomblob(32) FROM accounts;
         CREATE TRIGGER no_reinsert BEFORE INSERT ON retired
         WHEN EXISTS(SELECT 1 FROM retired WHERE account=NEW.account AND value=NEW.value)
         BEGIN SELECT RAISE(ABORT,'duplicate retirement'); END;",
    )?;
    c.advance(&mut db, &r, &recover)?;
    let count: u32 = db
        .db
        .query_row("SELECT count(*) FROM retired", [], |r| r.get(0))?;
    assert_eq!(count, 6);
    Ok(())
}

#[test]
fn cannot_reinstate_retired_credentials_after_reopen() -> Test {
    let (dir, mut db) = database();
    let mut c = Client::new(&mut db)?;
    let retired = device()?;
    let t = c.login(&mut db, &c.owner)?;
    let add = c.epoch(Action::Add, vec![c.owner.bundle(), retired.bundle()])?;
    c.advance(&mut db, &t, &add)?;
    let t = c.login(&mut db, &c.owner)?;
    let remove = c.epoch(Action::Remove, vec![c.owner.bundle()])?;
    c.advance(&mut db, &t, &remove)?;
    drop(db);
    let mut db = Relay::reopen(dir.path().join("sync.db"))?;
    let mut roster = c.chain.roster().expect("roster").clone();
    roster.retired_ids.clear();
    roster.retired_keys.clear();
    c.chain = Chain::resume(c.chain.context(), c.chain.pin(), roster)?;
    let t = c.login(&mut db, &c.owner)?;
    let malicious = c.epoch(Action::Add, vec![c.owner.bundle(), retired.bundle()])?;
    assert_eq!(
        db.epochs(c.a, &t, &upload(&malicious).encode_epoch()?, 3),
        Err(Error::InvalidObject)
    );
    assert_eq!(db.head(c.a, &t, 3)?, c.chain.pin());
    Ok(())
}

mod transport;

#[test]
fn an_older_database_gets_an_admin_only_when_it_is_clear_who() -> Test {
    let (dir, mut db) = database();
    let first = Client::new(&mut db)?;
    let reopen = |db: Relay| -> Result<Relay> {
        db.db.execute_batch(
            "DROP TABLE computers; ALTER TABLE accounts DROP COLUMN admin;
             ALTER TABLE accounts DROP COLUMN logins; PRAGMA user_version=3;",
        )?;
        drop(db);
        Relay::reopen(dir.path().join("sync.db"))
    };
    let mut db = reopen(db)?;
    assert!(db.accounts()?[0].is_admin);
    first.login(&mut db, &first.owner)?;
    // Among several it could be anybody.
    let second = Client::new(&mut db)?;
    let mut db = reopen(db)?;
    assert!(db.accounts()?.iter().all(|account| !account.is_admin));
    db.set_admin(first.a, true)?;
    let accounts = db.accounts()?;
    let admins = accounts.iter().filter(|account| account.is_admin);
    assert_eq!(
        admins.map(|account| account.id).collect::<Vec<_>>(),
        [first.a]
    );
    second.login(&mut db, &second.owner)?;
    Ok(())
}
