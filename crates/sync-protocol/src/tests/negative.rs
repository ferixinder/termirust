use super::*;

#[test]
fn correctly_signed_and_authenticated_bad_padding() -> Result<()> {
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead, KeyInit, Payload},
    };

    let (chain, key) = start();
    let a = device(4);
    let p = context();
    let secret = Secret(Zeroizing::new(std::array::from_fn(|n| n as u8)));
    let derived = secret.derive(p, "batch", &1u64.to_be_bytes())?;
    let cipher = XChaCha20Poly1305::new((&*derived.0).into());
    for (i, size) in [4096, 8192, 4096, 4096].into_iter().enumerate() {
        let mut t = chain.propose_batch(&a, &key, b"")?;
        let mut padded = vec![0; size];
        match i {
            0 => padded[4095] = 1,
            2 => padded[..4].fill(0xff),
            _ => (),
        }
        let nonce = XNonce::from([i as u8; 24]);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &padded,
                    aad: &p.message("batch", &t.header[..160])?,
                },
            )
            .expect("valid tag");
        t.blob = [nonce.as_slice(), &ciphertext].concat();
        t.header[160..192].copy_from_slice(&hash(&t.blob));
        resign(&mut t.header, "batch", &a)?;
        let batch = chain.clone().verify_batch(&t.header)?;
        if i == 3 {
            assert!(batch.open(&key, &t.blob)?.as_ref().is_empty());
        } else {
            fails(batch.open(&key, &t.blob), Error::Unusable);
        }
    }
    Ok(())
}

#[test]
fn caps_include_nonce_tag_and_minimal_padding() -> Result<()> {
    let (chain, key) = start();
    let a = device(4);
    let data = vec![7; MAX_SNAPSHOT + 1];
    let batch = |len| chain.propose_batch(&a, &key, &data[..len]);
    let snapshot = |len| {
        Chain::new(context()).propose_manifest(
            Action::Create,
            &a,
            recovery().bundle(),
            &[a.bundle()],
            &data[..len],
        )
    };
    let y = MAX_BATCH - 4096 - 4;
    let z = MAX_SNAPSHOT - 4096 - 4;
    fails(batch(y + 1), Error::Framing);
    fails(snapshot(z + 1), Error::Framing);
    let t = batch(y)?;
    assert_eq!(t.blob.len(), y + 44);
    let verified = chain.clone().verify_batch(&t.header)?;
    fails(verified.check_blob(&data[..MAX_BATCH + 1]), Error::Framing);
    assert_eq!(verified.open(&key, &t.blob)?.as_ref(), &data[..y]);
    let m = snapshot(z)?;
    assert_eq!(m.blob.len(), z + 44);
    let verified = Chain::new(context()).verify_manifest(&m.header)?;
    fails(verified.check_blob(&data), Error::Framing);
    assert_eq!(verified.open(&a, &m.blob)?.1.as_ref(), &data[..z]);
    Ok(())
}

fn fails<T>(result: Result<T>, error: Error) {
    assert_eq!(result.err(), Some(error));
}

fn resign(bytes: &mut [u8], tag: &str, signer: &Keys) -> Result<()> {
    let (input, sig) = bytes.split_at_mut(bytes.len() - 64);
    sig.copy_from_slice(&signer.sign(context(), tag, input)?);
    Ok(())
}

fn rotate(chain: &mut Chain, action: Action, signer: &Keys, devices: &[Bundle]) -> Result<()> {
    let m = chain.propose_manifest(action, signer, recovery().bundle(), devices, b"state")?;
    let verified = chain.verify_manifest(&m.header)?;
    assert_eq!(verified.action(), action);
    assert_eq!(verified.author(), signer.bundle());
    assert_eq!(verified.open(&recovery(), &m.blob)?.1.as_ref(), b"state");
    Ok(())
}

#[test]
fn rotations_and_retirement_survive_resume() -> Result<()> {
    use Action::*;
    let a = device(4);
    let b = device(5);
    let c = device(6);
    let r = recovery();
    let ab = [a.bundle(), b.bundle()];
    let abc = [a.bundle(), b.bundle(), c.bundle()];
    let (mut chain, key) = start();
    let t = chain.propose_batch(&a, &key, b"x")?;
    chain.verify_batch(&t.header)?;
    for (action, signer, list) in [
        (Create, &a, &ab[..1]),
        (Add, &b, &ab[..]),
        (Add, &a, &abc[..]),
        (Add, &a, &ab[..1]),
        (Remove, &a, &ab[..1]),
        (Compact, &a, &ab[..]),
        (ChangePreference, &a, &ab[..]),
        (Recover, &a, &ab[1..]),
        (Recover, &r, &ab[..1]),
        (Recover, &r, &abc[1..]),
    ] {
        fails(rotate(&mut chain, action, signer, list), Error::Forbidden);
    }
    rotate(&mut chain, Add, &a, &ab)?;
    fails(chain.propose_batch(&a, &key, b"x"), Error::InvalidChain);
    fails(rotate(&mut chain, Remove, &b, &ab[..1]), Error::Forbidden);
    rotate(&mut chain, Add, &b, &abc)?;
    rotate(&mut chain, Compact, &b, &abc)?;
    rotate(&mut chain, ChangePreference, &c, &abc)?;
    rotate(&mut chain, Remove, &a, &ab[..1])?;
    let roster = chain.roster().expect("roster").clone();
    assert_eq!(roster.retired_ids.len(), 2);
    let mut resumed = Chain::resume(context(), chain.pin(), roster)?;
    for bad in [
        b.bundle(),
        Keys::device(id(5), &secret(50), &secret(51))?.bundle(),
        Keys::device(id(7), &secret(15), &secret(52))?.bundle(),
        Keys::device(id(7), &secret(52), &secret(26))?.bundle(),
        Keys::device(id(7), &secret(14), &secret(52))?.bundle(),
        Keys::device(id(7), &secret(52), &secret(24))?.bundle(),
    ] {
        fails(
            rotate(&mut resumed, Add, &a, &[a.bundle(), bad]),
            Error::Forbidden,
        );
    }
    fails(
        rotate(&mut resumed, Add, &a, &[device(7).bundle(), a.bundle()]),
        Error::Framing,
    );
    fails(
        rotate(&mut resumed, Add, &a, &[a.bundle(), a.bundle()]),
        Error::Forbidden,
    );
    fails(
        rotate(&mut resumed, Recover, &r, &[b.bundle()]),
        Error::Forbidden,
    );
    rotate(&mut resumed, Recover, &r, &[device(7).bundle()])?;
    fails(
        rotate(&mut resumed, Recover, &r, &[a.bundle()]),
        Error::Forbidden,
    );
    assert_eq!(resumed.pin().epoch, 7);
    Ok(())
}

#[test]
fn signed_illegal_transitions() -> Result<()> {
    let (mut chain, _) = start();
    let a = device(4);
    let b = device(5);
    let m = chain.propose_manifest(
        Action::Add,
        &a,
        recovery().bundle(),
        &[a.bundle(), b.bundle()],
        b"",
    )?;
    let saved = chain.clone();
    for action in [0, 2, 3, 4, 5, 6] {
        let mut bad = m.header.clone();
        bad[152] = action;
        resign(&mut bad, "manifest", &a)?;
        fails(chain.verify_manifest(&bad), Error::Forbidden);
    }
    for offset in [72, 80, 112, 120] {
        let mut bad = m.header.clone();
        bad[offset] ^= 1;
        resign(&mut bad, "manifest", &a)?;
        fails(chain.verify_manifest(&bad), Error::InvalidChain);
    }
    let mut bad = m.header.clone();
    bad[153..169].copy_from_slice(&id(5).bytes());
    resign(&mut bad, "manifest", &b)?;
    fails(chain.verify_manifest(&bad), Error::Forbidden);
    let mut bad = m.header.clone();
    bad[169..249].copy_from_slice(&Keys::recovery(context(), &secret(99))?.bundle().encode());
    resign(&mut bad, "manifest", &a)?;
    fails(chain.verify_manifest(&bad), Error::Forbidden);
    let mut bad = m.header.clone();
    bad[253..333].copy_from_slice(
        &Keys::device(id(4), &secret(99), &secret(23))?
            .bundle()
            .encode(),
    );
    resign(&mut bad, "manifest", &a)?;
    fails(chain.verify_manifest(&bad), Error::Forbidden);
    assert_eq!(chain, saved);
    Ok(())
}

#[test]
fn wrong_domains_and_spliced_history() -> Result<()> {
    let a = device(4);
    let (mut chain, key) = start();
    let t = chain.propose_batch(&a, &key, b"x")?;
    let saved = chain.clone();
    for domain in ["batch", "manifest", "join", "open", "login"] {
        if domain != "batch" {
            let mut bad = t.header.clone();
            resign(&mut bad, domain, &a)?;
            fails(chain.verify_batch(&bad), Error::InvalidChain);
        }
        if domain != "manifest" {
            let mut bad = genesis().header;
            resign(&mut bad, domain, &a)?;
            fails(
                Chain::new(context()).verify_manifest(&bad),
                Error::InvalidChain,
            );
        }
    }
    let mut bad = t.header.clone();
    bad[144..160].copy_from_slice(&id(5).bytes());
    resign(&mut bad, "batch", &device(5))?;
    fails(chain.verify_batch(&bad), Error::Forbidden);
    for offset in [16, 32, 48, 71, 72, 104, 112] {
        let mut bad = t.header.clone();
        bad[offset] ^= 1;
        resign(&mut bad, "batch", &a)?;
        fails(chain.verify_batch(&bad), Error::InvalidChain);
    }
    assert_eq!(saved, chain);
    chain.verify_batch(&t.header)?;
    fails(chain.verify_batch(&t.header), Error::InvalidChain);
    let next = chain.propose_batch(&a, &key, b"y")?;
    fails(
        saved.clone().verify_batch(&next.header),
        Error::InvalidChain,
    );
    Ok(())
}

#[test]
fn envelope_coverage_and_unusable_content() -> Result<()> {
    let a = device(4);
    let m = genesis();
    let mut chain = Chain::new(context());
    let mut swapped = m.header.clone();
    swapped[337..529].rotate_left(96);
    resign(&mut swapped, "manifest", &a)?;
    fails(chain.verify_manifest(&swapped), Error::Framing);
    let mut missing = m.header.clone();
    missing[336] = 1;
    missing.drain(433..529);
    resign(&mut missing, "manifest", &a)?;
    fails(chain.verify_manifest(&missing), Error::Framing);
    let mut bad = m.header.clone();
    bad[449..481].fill(0);
    resign(&mut bad, "manifest", &a)?;
    let manifest = chain.verify_manifest(&bad)?;
    fails(manifest.open(&a, &m.blob), Error::Unusable);
    let (mut chain, key) = start();
    let mut t = chain.propose_batch(&a, &key, b"x")?;
    t.blob[4135] ^= 1;
    let mut copy = chain.clone();
    let original = copy.verify_batch(&t.header)?;
    fails(original.open(&key, &t.blob), Error::InvalidChain);
    t.header[160..192].copy_from_slice(&hash(&t.blob));
    resign(&mut t.header, "batch", &a)?;
    let verified = chain.verify_batch(&t.header)?;
    verified.check_blob(&t.blob)?;
    fails(verified.open(&key, &t.blob), Error::Unusable);
    let next = chain.propose_batch(&a, &key, b"y")?;
    assert_eq!(chain.verify_batch(&next.header)?.pin().sequence, 2);
    Ok(())
}

#[test]
fn hostile_framing_and_keys() -> Result<()> {
    let mut chain = Chain::new(context());
    let m = genesis();
    for offset in [249, 333] {
        let mut bad = m.header.clone();
        bad[offset..offset + 4].fill(0xff);
        fails(chain.verify_manifest(&bad), Error::Framing);
    }
    let mut bad = m.header.clone();
    bad[15] = 2;
    fails(chain.verify_manifest(&bad), Error::UnsupportedVersion);
    let mut bad = m.header.clone();
    bad.push(0);
    fails(chain.verify_manifest(&bad), Error::Framing);
    fails(chain.verify_manifest(&[0; MAX_HEADER + 1]), Error::Framing);
    fails(chain.verify_batch(&[0; MAX_HEADER + 1]), Error::Framing);
    fails(Endpoint::decode(&[0xff; 4]), Error::Framing);
    fails(Id::new([0; 16]), Error::Framing);
    fails(Pin::decode(&[0xff; 80]), Error::Framing);
    fails(Encoder::new(3).bytes(b""), Error::Framing);
    fails(Encoder::new(8).counter(u64::MAX), Error::Framing);
    for origin in [
        "http://a",
        "https://EXAMPLE",
        "https://a:443",
        "https://a:01",
        "https://a/",
        "https://a?b",
        "https://a#b",
        "https://a@b",
        "https://a.",
        "https://[0::1]",
        "https://127.1",
        "https://[::1]:0",
        "https://0x7f000001",
        "https://xn--",
        "https://127.00.0.1",
    ] {
        fails(Endpoint::new(origin, [0; 32]), Error::Framing);
    }
    for origin in [
        "https://a",
        "https://example.com:8443",
        "https://127.0.0.1",
        "https://[::1]",
        "https://xn--bcher-kva.de",
    ] {
        let e = Endpoint::new(origin, [0; 32])?;
        assert_eq!(Endpoint::decode(&e.encode()?)?, e);
    }
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    let mut one = [0; 32];
    one[0] = 1;
    for offset in [16, 48] {
        for invalid in [[0; 32], one, p, [0xff; 32]] {
            let mut bad = device(4).bundle().encode();
            bad[offset..offset + 32].copy_from_slice(&invalid);
            fails(Bundle::decode(&bad), Error::Framing);
        }
    }
    let mut bad = device(4).bundle().encode();
    bad[79] |= 0x80;
    fails(Bundle::decode(&bad), Error::Framing);
    Ok(())
}

#[test]
fn mutation_never_advances_a_pin_or_opens_modified_content() -> Result<()> {
    let m = genesis();
    let (chain, key) = start();
    let a = device(4);
    let t = chain.propose_batch(&a, &key, b"changes")?;
    let empty = Chain::new(context());
    let mut after = chain.clone();
    let manifest = empty.clone().verify_manifest(&m.header)?;
    let batch = after.verify_batch(&t.header)?;
    let mut random = [0; 1024];
    getrandom::fill(&mut random).map_err(|_| Error::Random)?;
    for bytes in random.as_chunks::<4>().0 {
        let n = u32::from_le_bytes(*bytes) as usize;
        let mutate = |input: &[u8]| {
            let mut bad = input.to_vec();
            bad[n % input.len()] ^= 1 << ((n >> 16) % 8);
            bad
        };
        let mut first = empty.clone();
        let mut second = chain.clone();
        assert!(first.verify_manifest(&mutate(&m.header)).is_err());
        assert!(second.verify_batch(&mutate(&t.header)).is_err());
        assert!(manifest.open(&a, &mutate(&m.blob)).is_err());
        assert!(batch.open(&key, &mutate(&t.blob)).is_err());
        assert_eq!(first, empty);
        assert_eq!(second, chain);
    }
    for end in 0..m.header.len() {
        assert!(empty.clone().verify_manifest(&m.header[..end]).is_err());
    }
    for end in 0..t.header.len() {
        assert!(chain.clone().verify_batch(&t.header[..end]).is_err());
    }
    let mut trailing = t.header;
    trailing.push(0);
    fails(chain.clone().verify_batch(&trailing), Error::Framing);
    Ok(())
}

#[test]
fn only_the_listed_keys_open_a_manifest() -> Result<()> {
    let m = genesis();
    let mut chain = Chain::new(context());
    let manifest = chain.verify_manifest(&m.header)?;
    let elsewhere = Context {
        vault: id(9),
        ..context()
    };
    for keys in [
        Keys::recovery(context(), &secret(43))?,
        Keys::recovery(elsewhere, &secret(42))?,
        Keys::device(id(4), &secret(14), &secret(99))?,
        Keys::device(id(4), &secret(99), &secret(24))?,
        device(5),
    ] {
        fails(manifest.open(&keys, &m.blob), Error::Forbidden);
    }
    Ok(())
}

#[test]
fn sealed_parts_do_not_work_in_another_place() -> Result<()> {
    let a = device(4);
    let m = genesis();
    // The envelope of recovery, given to the device.
    let mut bad = m.header.clone();
    bad.copy_within(353..433, 449);
    resign(&mut bad, "manifest", &a)?;
    let mut chain = Chain::new(context());
    let manifest = chain.verify_manifest(&bad)?;
    fails(manifest.open(&a, &m.blob), Error::Unusable);

    // An envelope of the previous epoch.
    let (mut chain, old_key) = start();
    let r = recovery().bundle();
    let mut next = chain.propose_manifest(Action::Compact, &a, r, &[a.bundle()], b"")?;
    next.header[449..529].copy_from_slice(&m.header[449..529]);
    resign(&mut next.header, "manifest", &a)?;
    let manifest = chain
        .clone()
        .verify_manifest(&next.header)?
        .open(&a, &next.blob)
        .err();
    assert_eq!(manifest, Some(Error::Unusable));

    // A snapshot as a batch.
    let mut t = chain.propose_batch(&a, &old_key, b"x")?;
    t.header[160..192].copy_from_slice(&hash(&m.blob));
    resign(&mut t.header, "batch", &a)?;
    let mut copy = chain.clone();
    let batch = copy.verify_batch(&t.header)?;
    fails(batch.open(&old_key, &m.blob), Error::Unusable);

    // The key of the previous epoch.
    let next = chain.propose_manifest(Action::Compact, &a, r, &[a.bundle()], b"")?;
    let (key, _) = chain.verify_manifest(&next.header)?.open(&a, &next.blob)?;
    let t = chain.propose_batch(&a, &key, b"x")?;
    let batch = chain.verify_batch(&t.header)?;
    fails(batch.open(&old_key, &t.blob), Error::InvalidChain);
    Ok(())
}

#[test]
fn signed_blobs_of_a_wrong_size() -> Result<()> {
    let a = device(4);
    let m = genesis();
    for size in [0, 39, 40, 4096, 4135, 4137, 8231] {
        let blob = vec![7; size];
        let mut header = m.header.clone();
        let at = header.len() - 96;
        header[at..at + 32].copy_from_slice(&hash(&blob));
        resign(&mut header, "manifest", &a)?;
        let mut chain = Chain::new(context());
        let manifest = chain.verify_manifest(&header)?;
        fails(manifest.open(&a, &blob), Error::Unusable);
    }
    Ok(())
}

#[test]
fn stored_history_must_be_whole() -> Result<()> {
    let a = device(4);
    let b = device(5);
    let (mut chain, _) = start();
    let first = (chain.pin(), chain.roster().expect("roster").clone());
    rotate(&mut chain, Action::Add, &a, &[a.bundle(), b.bundle()])?;
    let two = chain.roster().expect("roster").clone();
    rotate(&mut chain, Action::Remove, &a, &[a.bundle()])?;
    let pin = chain.pin();
    let whole = chain.roster().expect("roster").clone();
    let resume = |pin, roster| Chain::resume(context(), pin, roster);
    assert!(resume(first.0, first.1.clone()).is_ok());
    assert!(resume(pin, whole.clone()).is_ok());

    let mut no_keys = whole.clone();
    no_keys.retired_keys.clear();
    let mut no_ids = whole.clone();
    no_ids.retired_ids.clear();
    for bad in [no_keys, no_ids] {
        fails(resume(pin, bad), Error::InvalidChain);
    }
    for bad in [two, whole.clone()] {
        fails(resume(first.0, bad), Error::InvalidChain);
    }
    let r = recovery().bundle();
    for key in [r.signing, r.wrapping, a.bundle().signing] {
        let mut bad = whole.clone();
        bad.retired_keys.pop_first();
        bad.retired_keys.insert(key);
        fails(resume(pin, bad), Error::Forbidden);
    }
    Ok(())
}

#[test]
fn keys_do_not_change_roles() -> Result<()> {
    let a = device(4);
    let b = device(5).bundle();
    let r = recovery().bundle();
    let (mut chain, _) = start();
    rotate(&mut chain, Action::Add, &a, &[a.bundle(), b])?;
    rotate(&mut chain, Action::Remove, &a, &[a.bundle()])?;
    let new = device(7).bundle();
    let mut tried = 0;
    // A signing key is not always a valid wrapping key, but some of these are.
    for (signing, wrapping) in [
        (r.signing, new.wrapping),
        (new.signing, r.wrapping),
        (new.signing, b.signing),
        (b.wrapping, new.wrapping),
        (new.signing, r.signing),
        (r.wrapping, new.wrapping),
        (new.signing, a.bundle().signing),
    ] {
        let mixed = Bundle {
            signing,
            wrapping,
            ..new
        };
        let result = rotate(&mut chain, Action::Add, &a, &[a.bundle(), mixed]);
        fails(result, Error::Forbidden);
        tried += usize::from(Bundle::decode(&mixed.encode()).is_ok());
    }
    assert!(tried >= 2);
    Ok(())
}

#[test]
fn unusual_curve_points() -> Result<()> {
    let point = |text| <[u8; 32]>::try_from(hex::decode(text).expect("hex")).expect("size");
    let good = device(4).bundle().encode();
    for low in [
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ] {
        let mut bad = good;
        bad[48..].copy_from_slice(&point(low));
        fails(Bundle::decode(&bad), Error::Framing);
    }

    // The same bytes in both places. This signing key is also a valid wrapping key.
    let both = Keys::device(id(4), &secret(1), &secret(2))?
        .bundle()
        .signing;
    assert!(crate::keys::valid_x25519(both));
    let mut bad = good;
    bad[16..48].copy_from_slice(&both);
    assert!(Bundle::decode(&bad).is_ok());
    bad[48..].copy_from_slice(&both);
    fails(Bundle::decode(&bad), Error::Framing);

    // A real key plus the point of order two.
    let key = ed25519_dalek::VerifyingKey::from_bytes(&device(4).bundle().signing);
    let mixed = key.expect("key").to_edwards() + curve25519_dalek::constants::EIGHT_TORSION[4];
    let mut bad = good;
    bad[16..48].copy_from_slice(&mixed.compress().to_bytes());
    fails(Bundle::decode(&bad), Error::Framing);
    Ok(())
}

#[test]
fn a_changed_signature_scalar_is_refused() -> Result<()> {
    let m = genesis();
    // The order of the group: adding it gives another number with the same meaning.
    let order = hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
        .expect("hex");
    let mut bad = m.header.clone();
    let at = bad.len() - 32;
    let mut carry = 0;
    for (byte, add) in bad[at..].iter_mut().zip(order) {
        let sum = u16::from(*byte) + u16::from(add) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    fails(
        Chain::new(context()).verify_manifest(&bad),
        Error::InvalidChain,
    );
    Ok(())
}

#[test]
fn at_most_sixteen_devices() -> Result<()> {
    let a = device(4);
    let (mut chain, _) = start();
    let mut devices = vec![a.bundle()];
    for n in 5..20 {
        devices.push(Keys::device(id(n), &secret(100 + n), &secret(150 + n))?.bundle());
        rotate(&mut chain, Action::Add, &a, &devices)?;
    }
    assert_eq!(chain.roster().expect("roster").devices.len(), 16);
    devices.push(Keys::device(id(20), &secret(120), &secret(170))?.bundle());
    fails(
        rotate(&mut chain, Action::Add, &a, &devices),
        Error::Forbidden,
    );
    Ok(())
}

#[test]
fn counters_end_instead_of_starting_over() -> Result<()> {
    let a = device(4);
    let (chain, key) = start();
    let roster = chain.roster().expect("roster").clone();
    let last = Pin {
        sequence: MAX_COUNTER,
        ..chain.pin()
    };
    let full = Chain::resume(context(), last, roster.clone())?;
    fails(full.propose_batch(&a, &key, b""), Error::Framing);
    let last = Pin {
        epoch: MAX_COUNTER,
        ..chain.pin()
    };
    let full = Chain::resume(context(), last, roster)?;
    let r = recovery().bundle();
    let next = full.propose_manifest(Action::Compact, &a, r, &[a.bundle()], b"");
    fails(next, Error::Framing);
    Ok(())
}

#[test]
fn no_batch_before_the_first_manifest() -> Result<()> {
    let (chain, key) = start();
    let mut header = chain.propose_batch(&device(4), &key, b"")?.header;
    // Epoch, manifest and previous head of an empty chain.
    header[64..72].fill(0);
    header[72..104].fill(0);
    header[112..144].fill(0);
    let mut empty = Chain::new(context());
    fails(empty.verify_batch(&header), Error::InvalidChain);
    Ok(())
}
