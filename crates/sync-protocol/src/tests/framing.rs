use super::*;
use crate::relay::*;

const ACCOUNT: &str = "34a826d1e3b02e33c18671a6bf8fd29b58d33ebaa012c683031b7003c1e3149b";
const EPOCH: &str = "30b1361cbcbd82f5488948d0ca0086e2e0401111827679d02e0c94096cf693e0";
const BATCH: &str = "7a58f4c9dae67de530c04e7835d70e78988dc5c6c78fa594748006c10d151e4b";
const AFTER: &str = "6348e884496d83e42fa2ba96fb4447b39f3a2df9f71be8d6b4060d32e5a6a696";

#[test]
fn bodies() -> Result<()> {
    let m = genesis();
    let (chain, key) = start();
    let t = chain.batch_with_rng(&device(4), &key, b"changes", &mut Stream(120))?;
    let epoch = Upload {
        header: &m.header,
        blob: &m.blob,
    };
    let batch = Upload {
        header: &t.header,
        blob: &t.blob,
    };
    let objects = [Object::Manifest(epoch.header), Object::Batch(batch.header)];
    let account = epoch.encode_account(&secret(7))?;
    let z = epoch.encode_epoch()?;
    let y = batch.encode_batch()?;
    let page = encode_after(&objects)?;
    assert_eq!(hex::encode(hash(account.as_ref())), ACCOUNT);
    assert_eq!(hex::encode(hash(&z)), EPOCH);
    assert_eq!(hex::encode(hash(&y)), BATCH);
    assert_eq!(hex::encode(hash(&page)), AFTER);
    let (token, genesis) = Upload::decode_account(account.as_ref())?;
    assert!(token.0 == secret(7).0);
    assert_eq!(genesis, epoch);
    assert_eq!(Upload::decode_epoch(&z)?, epoch);
    assert_eq!(Upload::decode_batch(&y)?, batch);
    assert_eq!(decode_after(&page)?, objects);
    malformed(account.as_ref(), |b| Upload::decode_account(b).is_err());
    malformed(&z, |b| Upload::decode_epoch(b).is_err());
    malformed(&y, |b| Upload::decode_batch(b).is_err());
    malformed(&page, |b| decode_after(b).is_err());
    Ok(())
}

fn malformed(body: &[u8], rejects: impl Fn(&[u8]) -> bool) {
    assert!(rejects(&body[..body.len() - 1]));
    let mut longer = body.to_vec();
    longer.push(0);
    assert!(rejects(&longer));
}

#[test]
fn fixed_bodies() -> Result<()> {
    for (device, raw) in [(None, [0; 16]), (Some(id(7)), [7; 16])] {
        assert_eq!(challenge_request(device), raw);
        assert_eq!(read_challenge_request(&raw)?, device);
        malformed(&raw, |b| read_challenge_request(b).is_err());
    }
    assert_eq!(read_hash(&[8; 32])?, [8; 32]);
    assert!(Secret::decode(&[7; 32])?.0 == secret(7).0);
    malformed(&[7; 32], |b| {
        Secret::decode(b).is_err() && read_hash(b).is_err()
    });
    Ok(())
}

#[test]
fn caps() -> Result<()> {
    let header = [0; MAX_HEADER];
    let full = [Object::Batch(&header); 64];
    let encoded = encode_after(&full)?;
    assert_eq!(encoded.len(), MAX_AFTER);
    assert_eq!(decode_after(&encoded)?, full);
    assert!(encode_after(&[Object::Batch(&[]); 65]).is_err());
    assert!(decode_after(&[0, 0, 0, 65]).is_err());
    assert!(decode_after(&[0, 0, 0, 1, 3, 0, 0, 0, 0]).is_err());
    let too_long = &[0; MAX_HEADER + 1];
    assert!(encode_after(&[Object::Manifest(too_long)]).is_err());
    let invalid = Upload {
        header: too_long,
        blob: &[],
    };
    assert!(invalid.encode_epoch().is_err());
    assert!(invalid.encode_batch().is_err());
    let blob = vec![0; MAX_SNAPSHOT + 1];
    assert!(
        Upload {
            header: &[],
            blob: &blob
        }
        .encode_account(&secret(1))
        .is_err()
    );
    let large = Upload {
        header: &[],
        blob: &blob[..MAX_BATCH + 1],
    };
    assert!(large.encode_batch().is_err());
    assert!(Upload::decode_batch(&large.encode_epoch()?).is_err());
    for len in [MAX_SNAPSHOT + 1, usize::MAX] {
        let mut bytes = vec![0; 4];
        bytes.extend_from_slice(&(len as u32).to_be_bytes());
        assert!(Upload::decode_epoch(&bytes).is_err());
    }
    Ok(())
}
