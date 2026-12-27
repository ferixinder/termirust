use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

const SETUP: &str = concat!(
    "AAEAAAASaHR0cHM6Ly9bOjoxXTo4NDQzFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcBAQEBAQEBAQEB",
    "AQEBAQEBBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
);
const RECOVERY: &str = concat!(
    "dGVybWlydXN0LXN5bmMAAQEBAQEBAQEBAQEBAQEBAQECAgICAgICAgICAgICAgICAwMDAwMDAwMDAwMDAwMDAwAA",
    "ABJodHRwczovL1s6OjFdOjg0NDMXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFwxF5mWEOchsEoOmd9uB",
    "8ZEGRej-TkbAm6jzSlXnX-hjKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio",
);
const INVITE: &str = concat!(
    "dGVybWlydXN0LXN5bmMAAQEBAQEBAQEBAQEBAQEBAQECAgICAgICAgICAgICAgICAwMDAwMDAwMDAwMDAwMDAwAA",
    "ABJodHRwczovL1s6OjFdOjg0NDMXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFwYGBgYGBgYGBgYGBgYG",
    "BgY",
);
const CHANGE: &str = concat!(
    "AAEBAQEBAQEBAQEBAQEBAQEBAAAAEmh0dHBzOi8vWzo6MV06ODQ0MxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcX",
    "FxcXFxcX",
);
const LOGIN: &str = concat!(
    "0404040404040404040404040404040408080808080808080808080808080808080808080808080808080808",
    "08080808b1eed41f496d5aae6679de097e1028521c02045622d0eac000ce460d6bf2cbc2195e0ad1df8832a8",
    "d2778de53fb91edffc72ceb17bc3178421c05c2dc8c79d08",
);

#[test]
fn codes() -> Result<()> {
    let setup = SetupCode::decode(SETUP)?;
    assert_eq!(setup.endpoint, endpoint());
    assert_eq!(setup.instance, id(1));
    assert!(setup.token.0 == secret(7).0);
    assert!(setup.encode()?.as_str() == SETUP);

    let recovery = RecoveryCode::decode(RECOVERY)?;
    assert_eq!(recovery.context, context());
    assert_eq!(recovery.endpoint, endpoint());
    assert_eq!(recovery.genesis, hash(&genesis().header));
    assert!(recovery.seed.0 == secret(42).0);
    assert!(recovery.encode()?.as_str() == RECOVERY);

    let invite = Invitation::decode(INVITE)?;
    assert_eq!(
        invite,
        Invitation {
            context: context(),
            endpoint: endpoint(),
            slot: [6; 16]
        }
    );
    assert_eq!(invite.encode()?.as_str(), INVITE);
    let change = EndpointChange::decode(CHANGE)?;
    assert_eq!(
        change,
        EndpointChange {
            instance: id(1),
            endpoint: endpoint()
        }
    );
    assert_eq!(change.encode()?.as_str(), CHANGE);
    Ok(())
}

fn kinds(s: &str) -> usize {
    [
        SetupCode::decode(s).is_ok(),
        RecoveryCode::decode(s).is_ok(),
        Invitation::decode(s).is_ok(),
        EndpointChange::decode(s).is_ok(),
    ]
    .into_iter()
    .filter(|b| *b)
    .count()
}

#[test]
fn strict_codes() {
    for text in [SETUP, RECOVERY, INVITE, CHANGE] {
        assert_eq!(kinds(text), 1);
        let mut bytes = URL_SAFE_NO_PAD.decode(text).expect("vector");
        assert_eq!(kinds(&URL_SAFE_NO_PAD.encode(&bytes[..bytes.len() - 1])), 0);
        bytes.push(0);
        assert_eq!(kinds(&URL_SAFE_NO_PAD.encode(&bytes)), 0);
        bytes[1] ^= 1;
        assert_eq!(kinds(&URL_SAFE_NO_PAD.encode(&bytes[..bytes.len() - 1])), 0);
        assert_eq!(kinds(&format!("{text}=")), 0);
        assert_eq!(kinds(&format!(" {text}")), 0);
    }
    assert_eq!(kinds(&"A".repeat(2049)), 0);
    let mut text = INVITE.to_owned();
    assert_eq!(text.pop(), Some('Y'));
    text.push('Z');
    assert_eq!(kinds(&text), 0);
}

#[test]
fn overlapping_v1_layouts() -> Result<()> {
    let mut bytes = vec![0, 1, 0, 0, 0, 9];
    bytes.extend_from_slice(b"https://a");
    bytes.extend_from_slice(&[0; 3]);
    bytes.extend_from_slice(&41u32.to_be_bytes());
    bytes.extend_from_slice(b"https://");
    bytes.extend_from_slice(&[b'a'; 33]);
    bytes.extend_from_slice(&[7; 32]);
    let text = URL_SAFE_NO_PAD.encode(&bytes);
    let setup = SetupCode {
        endpoint: Endpoint::decode(&bytes[2..47])?,
        instance: id(b'a'),
        token: secret(7),
    };
    let change = EndpointChange {
        instance: Id::new(bytes[2..18].try_into().expect("id"))?,
        endpoint: Endpoint::decode(&bytes[18..])?,
    };
    assert!(setup.encode().is_err());
    assert!(change.encode().is_err());
    assert_eq!(kinds(&text), 0);
    Ok(())
}

const RECOVERY_LOGIN: &str = concat!(
    "0000000000000000000000000000000008080808080808080808080808080808080808080808080808080808",
    "08080808da534755dde1e8e8ed4314420aadac4854308d58a2686431241b39fcc80b3150997a23fac3575d78",
    "c2582f4ddfd219a153a19f25405a231d8c337fbcd84edb04",
);

#[test]
fn login() -> Result<()> {
    let p = context();
    let e = endpoint();
    let h = [8; 32];
    for keys in [device(4), recovery()] {
        let bytes = Login::sign(p, &e, &keys, h)?.encode();
        if keys.bundle().id().is_some() {
            assert_eq!(hex::encode(bytes), LOGIN);
        } else {
            assert_eq!(bytes[..16], [0; 16]);
            assert_eq!(hex::encode(bytes), RECOVERY_LOGIN);
        }
        let login = Login::decode(&bytes)?;
        assert_eq!(login.challenge(), h);
        assert_eq!(login.device(), keys.bundle().id());
        login.verify(p, &e, keys.bundle(), h)?;
        assert!(login.verify(p, &e, keys.bundle(), [9; 32]).is_err());
        assert!(login.verify(p, &e, device(5).bundle(), h).is_err());
        assert!(
            login
                .verify(
                    Context {
                        account: id(8),
                        ..p
                    },
                    &e,
                    keys.bundle(),
                    h
                )
                .is_err()
        );
        assert!(
            login
                .verify(
                    p,
                    &Endpoint::new("https://other", [23; 32])?,
                    keys.bundle(),
                    h
                )
                .is_err()
        );
        assert!(Login::decode(&bytes[..111]).is_err());
        assert!(Login::decode(&[0; 113]).is_err());
        let mut bad = bytes;
        bad[0] ^= 1;
        assert!(
            Login::decode(&bad)?
                .verify(p, &e, keys.bundle(), h)
                .is_err()
        );
        let wrong = keys.sign(p, "join", &[&e.encode()?[..], &bytes[..48]].concat())?;
        bad = bytes;
        bad[48..].copy_from_slice(&wrong);
        assert!(
            Login::decode(&bad)?
                .verify(p, &e, keys.bundle(), h)
                .is_err()
        );
    }
    Ok(())
}
