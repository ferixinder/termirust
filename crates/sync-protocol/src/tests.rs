use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use super::*;

mod enrollment;
mod framing;
mod pairing;
mod vectors;

fn endpoint() -> Endpoint {
    Endpoint::new("https://[::1]:8443", [23; 32]).expect("origin")
}

struct Stream(u8);

impl TryCryptoRng for Stream {}

impl TryRng for Stream {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> std::result::Result<(), Infallible> {
        for byte in bytes {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

fn id(n: u8) -> Id {
    Id::new([n; 16]).expect("nonzero")
}

fn context() -> Context {
    Context {
        instance: id(1),
        account: id(2),
        vault: id(3),
    }
}

fn secret(n: u8) -> Secret {
    Secret(Zeroizing::new([n; 32]))
}

fn device(n: u8) -> Keys {
    Keys::device(id(n), &secret(n + 10), &secret(n + 20)).expect("device")
}

fn recovery() -> Keys {
    Keys::recovery(context(), &secret(42)).expect("recovery")
}

fn genesis() -> Proposal {
    let signer = device(4);
    Chain::new(context())
        .manifest_with_rng(
            Action::Create,
            &signer,
            recovery().bundle(),
            &[signer.bundle()],
            &[0; 5],
            &mut Stream(0),
        )
        .expect("create")
}

fn start() -> (Chain, EpochKey) {
    let proposal = genesis();
    let mut chain = Chain::new(context());
    let manifest = chain.verify_manifest(&proposal.header).expect("genesis");
    let (key, _) = manifest.open(&device(4), &proposal.blob).expect("snapshot");
    (chain, key)
}

#[test]
fn vectors() -> Result<()> {
    let p = context();
    let e = Endpoint::new("https://[::1]:8443", [23; 32])?;
    let mut chain = Chain::new(p);
    let m = genesis();
    let manifest = chain.verify_manifest(&m.header)?;
    let (key, state) = manifest.open(&device(4), &m.blob)?;
    assert_eq!(state.as_ref(), [0; 5]);
    assert_eq!(manifest.open(&recovery(), &m.blob)?.1.as_ref(), [0; 5]);
    let t = chain.batch_with_rng(&device(4), &key, b"changes", &mut Stream(120))?;
    let batch = chain.verify_batch(&t.header)?;
    assert_eq!(batch.open(&key, &t.blob)?.as_ref(), b"changes");

    assert_eq!(hex::encode(p.encode()), vectors::P);
    assert_eq!(hex::encode(e.encode()?), vectors::E);
    assert_eq!(hex::encode(&p.message("manifest", b"")?), vectors::C);
    assert_eq!(
        hex::encode(secret(42).derive(p, "recover-box", b"")?.0.as_ref()),
        vectors::K
    );
    assert_eq!(hex::encode(recovery().bundle().encode()), vectors::R);
    assert_eq!(hex::encode(device(4).bundle().encode()), vectors::D);
    assert_eq!(hex::encode(&m.header), vectors::M);
    assert_eq!(hex::encode(&m.blob), vectors::Z);
    assert_eq!(hex::encode(manifest.pin().encode()?), vectors::PIN);
    assert_eq!(hex::encode(&t.header), vectors::T);
    assert_eq!(hex::encode(&t.blob), vectors::Y);
    assert_eq!(hex::encode(batch.pin().encode()?), vectors::HEAD);
    Ok(())
}

mod negative;
mod records;
