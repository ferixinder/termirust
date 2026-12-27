use super::*;
use crate::{pairing::*, relay::Object};

// SHA-256, Ed25519 and X25519 computed independently with Python cryptography.
const COMMIT: &str = concat!(
    "06060606060606060606060606060606d14b02fda74816a8b522a9904f00015013c2c5a528bdcbfe007d28c1",
    "8dafaf7a",
);
const JOIN: &str = concat!(
    "06060606060606060606060606060606d14b02fda74816a8b522a9904f00015013c2c5a528bdcbfe007d28c1",
    "8dafaf7a05050505050505050505050505050505d9bf2148748a85c89da5aad8ee0b0fc2d105fd39d41a4c79",
    "6536354f0ae2900c973ac258850f1ca00630b7aaa5cd9ab76ef29265eb81061618b7874cfa2ba15605050505",
    "0505050505050505050505050505050505050505050505050505050599695053e4d547e9b2e9039cd8cebefe",
    "73254c4182c84d4901087456e00fb607421e4d3f6d74cc81a4e27ba6c2c26f65998e813769083b26619001aa",
    "b885db0a",
);
const OPEN: &str = concat!(
    "060606060606060606060606060606060000001268747470733a2f2f5b3a3a315d3a38343433171717171717",
    "17171717171717171717171717171717171717171717171717170c45e6658439c86c1283a677db81f1910645",
    "e8fe4e46c09ba8f34a55e75fe86300000000000000010c45e6658439c86c1283a677db81f1910645e8fe4e46",
    "c09ba8f34a55e75fe86300000000000000015a9c6213ac7fe566f8290860d2874ab1c0e96d86a377d28688fa",
    "984d79af099b040404040404040404040404040404040beef5a9e679e6a3e134fe27837bff32c7cb5f5d44ea",
    "09bcb0e542bad6a4c0cc72caf0575187341305b0350744395862aebe978b3b2cd7963575251a0ee4e4660909",
    "090909090909090909090909090909090909090909090909090909090909cab60256e5c3fe7d35f1f25f852c",
    "35faa6b77abfa16b7d8322cef9d632ecd700f79dedb9bcf874ad5c7fef9deb4e5aab0dba9c42f179778abe8f",
    "aaa048967806",
);
const DIGITS: &str = "0af78b";

fn cut() -> Result<(Chain, Proposal)> {
    let (mut chain, key) = start();
    let t = chain.batch_with_rng(&device(4), &key, b"changes", &mut Stream(120))?;
    chain.verify_batch(&t.header)?;
    Ok((chain, t))
}

fn add(chain: &Chain, signer: u8, new: Bundle) -> Result<Proposal> {
    let mut devices = chain.roster().expect("started").devices.clone();
    devices.push(new);
    devices.sort_by_key(Bundle::id);
    chain.propose_manifest(
        Action::Add,
        &device(signer),
        recovery().bundle(),
        &devices,
        b"snapshot",
    )
}

fn fixed<'a>(chain: &Chain, signer: &'a Keys) -> Result<(Trusted<'a>, Invitation, Commitment)> {
    Trusted::start(
        chain,
        &endpoint(),
        hash(&genesis().header),
        signer,
        [6; 16],
        secret(9),
    )
}

#[test]
fn transcript() -> Result<()> {
    let (chain, batch) = cut()?;
    let signer = device(4);
    let new = device(5);
    let (trusted, invite, c) = fixed(&chain, &signer)?;
    assert_eq!(hex::encode(c.encode()), COMMIT);
    assert_eq!(Commitment::decode(&c.encode())?, c);
    let (joined, reply) = NewDevice::fix(invite.clone(), c.digest).join_with(&new, secret(5))?;
    assert_eq!(hex::encode(reply), JOIN);
    assert_eq!(verify_reply(context(), c, &reply)?, new.bundle());
    let (opening, owner) = trusted.accept(&reply)?.open()?;
    assert_eq!(hex::encode(&opening), OPEN);
    assert_eq!(
        verify_opening(&invite, c.digest, &reply, &opening)?,
        Anchor {
            genesis: hash(&genesis().header),
            pin: chain.pin(),
            trusted: signer.bundle()
        }
    );
    let (left, owner) = owner.digits();
    let (right, other) = joined.verify(&opening)?.digits();
    assert_eq!(left, DIGITS);
    assert_eq!(right, DIGITS);
    let bundle = owner.confirm(true, chain.pin())?;
    assert_eq!(bundle, new.bundle());
    let proposal = add(&chain, 4, bundle)?;
    let history = other
        .confirm(true)?
        .advance(Object::Manifest(&genesis().header))?;
    assert!(!history.at_cut());
    let history = history.advance(Object::Batch(&batch.header))?;
    assert!(history.at_cut());
    let (verified, manifest) = history.verify_add(&proposal.header)?;
    assert_eq!(verified.pin(), manifest.pin());
    assert_eq!(manifest.open(&new, &proposal.blob)?.1.as_ref(), b"snapshot");
    Ok(())
}

#[test]
fn replay_and_binding() -> Result<()> {
    let (chain, _) = cut()?;
    let signer = device(4);
    let (trusted, invite, c) = fixed(&chain, &signer)?;
    let new = device(5);
    let (joined, first) = NewDevice::fix(invite.clone(), c.digest).join_with(&new, secret(1))?;
    let (_, second) = NewDevice::fix(invite.clone(), c.digest).join_with(&new, secret(2))?;
    let (opening, _) = trusted.accept(&second)?.open()?;
    verify_opening(&invite, c.digest, &second, &opening)?;
    assert!(joined.verify(&opening).is_err());
    assert!(verify_opening(&invite, c.digest, &first, &opening).is_err());
    let mut wrong = invite.clone();
    wrong.endpoint.fingerprint[0] ^= 1;
    assert!(verify_opening(&wrong, c.digest, &second, &opening).is_err());
    wrong = invite.clone();
    wrong.context.account = id(9);
    assert!(verify_reply(wrong.context, c, &second).is_err());
    assert!(verify_opening(&wrong, c.digest, &second, &opening).is_err());
    wrong = invite.clone();
    wrong.slot[0] ^= 1;
    assert!(verify_opening(&wrong, c.digest, &second, &opening).is_err());
    let mut changed = c;
    changed.digest[0] ^= 1;
    assert!(verify_reply(context(), changed, &second).is_err());
    let (bad, bad_reply) = NewDevice::fix(invite.clone(), changed.digest).join(&new)?;
    assert!(fixed(&chain, &signer)?.0.accept(&bad_reply).is_err());
    let x = &opening[..opening.len() - 64];
    let signature = signer.sign(context(), "open", &[x, &bad_reply].concat())?;
    let resigned = [x, &signature].concat();
    verify_reply(context(), changed, &bad_reply)?;
    assert!(bad.verify(&resigned).is_err());
    assert!(verify_opening(&invite, changed.digest, &bad_reply, &resigned).is_err());
    for index in [0, 16, 70, 110, 190, opening.len() - 65, opening.len() - 1] {
        let mut bytes = opening.clone();
        bytes[index] ^= 1;
        assert!(verify_opening(&invite, c.digest, &second, &bytes).is_err());
    }
    Ok(())
}

#[test]
fn domains_and_roles() -> Result<()> {
    let (chain, _) = cut()?;
    let signer = device(4);
    let (trusted, invite, c) = fixed(&chain, &signer)?;
    assert!(
        NewDevice::fix(invite.clone(), c.digest)
            .join(&recovery())
            .is_err()
    );
    assert!(fixed(&chain, &recovery()).is_err());
    let (_, same) = NewDevice::fix(invite.clone(), c.digest).join(&signer)?;
    assert!(trusted.accept(&same).is_err());
    let new = device(5);
    let (_, reply) = NewDevice::fix(invite.clone(), c.digest).join(&new)?;
    let (opening, _) = fixed(&chain, &signer)?.0.accept(&reply)?.open()?;
    for (tag, key) in [("open", &new), ("join", &signer)] {
        let mut wrong = reply;
        wrong[160..].copy_from_slice(&key.sign(context(), tag, &reply[..160])?);
        assert!(verify_reply(context(), c, &wrong).is_err());
    }
    let n = opening.len() - 64;
    for (tag, key) in [("join", &signer), ("open", &new)] {
        let mut wrong = opening.clone();
        wrong[n..].copy_from_slice(&key.sign(context(), tag, &[&opening[..n], &reply].concat())?);
        assert!(verify_opening(&invite, c.digest, &reply, &wrong).is_err());
    }
    assert!(verify_reply(context(), c, &reply[..223]).is_err());
    assert!(verify_reply(context(), c, &[&reply[..], &[0]].concat()).is_err());
    assert!(verify_opening(&invite, c.digest, &reply, &opening[..opening.len() - 1]).is_err());
    assert!(verify_opening(&invite, c.digest, &reply, &[&opening[..], &[0]].concat()).is_err());
    assert!(verify_opening(&invite, c.digest, &reply, &[0; 2049]).is_err());
    assert!(Commitment::decode(&[0; 47]).is_err());
    assert!(Commitment::decode(&[0; 49]).is_err());
    Ok(())
}

fn compare(
    chain: &Chain,
    genesis: Hash,
) -> Result<(Confirmation<PendingAdd>, Confirmation<History>)> {
    let signer = device(4);
    let (trusted, invite, c) = Trusted::commit(chain, &endpoint(), genesis, &signer)?;
    let (joined, reply) = NewDevice::fix(invite, c.digest).join(&device(5))?;
    let (opening, owner) = trusted.accept(&reply)?.open()?;
    let (left, owner) = owner.digits();
    let (right, new) = joined.verify(&opening)?.digits();
    assert_eq!(left, right);
    Ok((owner, new))
}

#[test]
fn mismatch_changed_cut_and_fork() -> Result<()> {
    let (chain, batch) = cut()?;
    let m = genesis();
    let g = hash(&m.header);
    let (owner, new) = compare(&chain, g)?;
    assert!(owner.confirm(false, chain.pin()).is_err());
    assert!(new.confirm(false).is_err());
    let (owner, new) = compare(&chain, g)?;
    let (prior, key) = start();
    assert!(owner.confirm(true, prior.pin()).is_err());
    let fork = prior.propose_batch(&device(4), &key, b"fork")?;
    let begin = |n: Confirmation<History>| n.confirm(true)?.advance(Object::Manifest(&m.header));
    assert!(begin(new)?.advance(Object::Batch(&fork.header)).is_err());
    let early = add(&prior, 4, device(5).bundle())?;
    assert!(
        begin(compare(&chain, g)?.1)?
            .verify_add(&early.header)
            .is_err()
    );
    let extra = add(&chain, 4, device(5).bundle())?;
    assert!(
        begin(compare(&chain, g)?.1)?
            .advance(Object::Batch(&batch.header))?
            .advance(Object::Manifest(&extra.header))
            .is_err()
    );
    Ok(())
}

#[test]
fn exact_add_after_authenticated_history() -> Result<()> {
    let (mut chain, _) = start();
    let m = genesis();
    let second = add(&chain, 4, device(6).bundle())?;
    chain.verify_manifest(&second.header)?;
    let g = hash(&m.header);
    let history = || {
        compare(&chain, g)?
            .1
            .confirm(true)?
            .advance(Object::Manifest(&m.header))?
            .advance(Object::Manifest(&second.header))
    };
    assert!(
        compare(&chain, [0; 32])?
            .1
            .confirm(true)?
            .advance(Object::Manifest(&m.header))
            .is_err()
    );
    let new = device(5).bundle();
    let impostor = Keys::device(id(5), &secret(45), &secret(46))?.bundle();
    for proposal in [
        add(&chain, 6, new)?,
        add(&chain, 4, device(7).bundle())?,
        add(&chain, 4, impostor)?,
        chain.propose_manifest(
            Action::Compact,
            &device(4),
            recovery().bundle(),
            &[device(4).bundle(), device(6).bundle()],
            b"compact",
        )?,
    ] {
        chain.clone().verify_manifest(&proposal.header)?;
        assert!(history()?.verify_add(&proposal.header).is_err());
    }
    history()?.verify_add(&add(&chain, 4, new)?.header)?;
    Ok(())
}

#[test]
fn compared_trusted_keys_must_be_on_the_path() -> Result<()> {
    let (chain, _) = start();
    let fake = Keys::device(id(4), &secret(34), &secret(35))?;
    let mut roster = chain.roster().expect("genesis").clone();
    roster.devices[0] = fake.bundle();
    let claimed = Chain::resume(context(), chain.pin(), roster)?;
    let (owner, invite, c) = fixed(&claimed, &fake)?;
    let (joined, reply) = NewDevice::fix(invite, c.digest).join(&device(5))?;
    let (opening, _) = owner.accept(&reply)?.open()?;
    let (_, confirmation) = joined.verify(&opening)?.digits();
    let history = confirmation
        .confirm(true)?
        .advance(Object::Manifest(&genesis().header))?;
    let valid = add(&chain, 4, device(5).bundle())?;
    assert!(history.verify_add(&valid.header).is_err());
    Ok(())
}
