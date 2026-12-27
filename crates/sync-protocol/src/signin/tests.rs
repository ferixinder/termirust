use opaque_ke::CipherSuite;
use opaque_ke::hybrid_array::Array;
use opaque_ke::hybrid_array::sizes::U64;
use opaque_ke::ksf::Ksf as _;
use zeroize::Zeroizing;

use super::{
    Attempt, Locker, MAX_ANSWER, Password, Proven, RECORD, Random, Registration, SEALED_LOCKER,
    SETUP, Setup, Suite, UserName, check_record,
};
use crate::{Bundle, Context, Endpoint, Error, Id, Keys, Pin, Secret};

fn locker() -> Locker {
    let id = |byte| Id::new([byte; 16]).expect("id");
    Locker {
        context: Context {
            instance: id(1),
            account: id(2),
            vault: id(3),
        },
        genesis: [4; 32],
        pin: Pin {
            epoch: 5,
            manifest: [6; 32],
            sequence: 7,
            head: [8; 32],
        },
        device: id(9),
        signing: Secret::decode(&[10; 32]).expect("secret"),
        wrapping: Secret::decode(&[11; 32]).expect("secret"),
    }
}

fn name(text: &str) -> UserName {
    UserName::new(text).expect("name")
}

fn password(text: &str) -> Password {
    Password::new(text).expect("password")
}

fn register(setup: &Setup, name: &UserName, password: &Password) -> (Vec<u8>, Vec<u8>) {
    let (registration, request) = Registration::start(name, password).expect("started");
    let response = setup.register(name, &request).expect("answered");
    registration.finish(&response, &locker()).expect("finished")
}

#[test]
fn the_right_password_opens_the_locker() {
    let setup = Setup::generate().expect("setup");
    let (name, password) = (name("Ferit"), password("correct horse battery"));
    let (record, sealed) = register(&setup, &name, &password);
    assert_eq!((record.len(), sealed.len()), (RECORD, SEALED_LOCKER));
    check_record(&record).expect("record");
    let stored = setup.encode();
    assert_eq!(stored.len(), SETUP);
    let setup = Setup::decode(&stored).expect("stored");

    let (attempt, request) = Attempt::start(&name, &password).expect("started");
    let (pending, response) = setup
        .login(&name, Some(&record), &request)
        .expect("answered");
    let (proven, proof) = attempt.finish(&response).expect("proven");
    let endpoint = Endpoint::new("https://sync.example:3423", [12; 32]).expect("endpoint");
    let answer = pending
        .finish(&proof, &endpoint, &sealed)
        .expect("believed");
    let (place, opened) = proven.open(&answer).expect("opened");
    assert_eq!(place, endpoint);
    let expected = locker();
    assert_eq!(opened.context, expected.context);
    assert_eq!(opened.genesis, expected.genesis);
    assert_eq!(opened.pin, expected.pin);
    assert_eq!(opened.device, expected.device);
    assert_eq!(opened.signing.0, expected.signing.0);
    assert_eq!(opened.wrapping.0, expected.wrapping.0);
}

#[test]
fn nothing_else_gets_in() {
    let setup = Setup::generate().expect("setup");
    let (name, right) = (name("ferit"), password("correct horse battery"));
    let (record, sealed) = register(&setup, &name, &right);
    let endpoint = Endpoint::new("https://sync.example", [0; 32]).expect("endpoint");

    // A wrong password, an unknown name and somebody in the place of the relay look the same.
    let wrong = password("correct horse batterz");
    let other = Setup::generate().expect("setup");
    let known = Some(record.as_slice());
    for (setup, record, password) in [
        (&setup, known, &wrong),
        (&setup, None, &right),
        (&other, known, &right),
        (&other, None, &right),
    ] {
        let (attempt, request) = Attempt::start(&name, password).expect("started");
        let (pending, response) = setup.login(&name, record, &request).expect("answered");
        assert!(matches!(attempt.finish(&response), Err(Error::Forbidden)));
        let guess = pending.finish(&[1; 64], &endpoint, &sealed);
        assert!(matches!(guess, Err(Error::Forbidden)));
    }

    // Only the relay that took part can answer the proof, and only as it is.
    let (attempt, request) = Attempt::start(&name, &right).expect("started");
    let (pending, response) = setup.login(&name, known, &request).expect("answered");
    let (proven, proof) = attempt.finish(&response).expect("proven");
    let mut answer = pending
        .finish(&proof, &endpoint, &sealed)
        .expect("believed");
    answer[10] ^= 1;
    assert!(matches!(proven.open(&answer), Err(Error::Forbidden)));
}

#[test]
fn a_locker_belongs_to_its_name_and_key() {
    let ferit = name("ferit");
    let sealed = locker().seal(&ferit, &[1; 64]).expect("sealed");
    assert!(Locker::open(&ferit, &[1; 64], &sealed).is_ok());
    assert!(Locker::open(&name("other"), &[1; 64], &sealed).is_err());
    assert!(Locker::open(&ferit, &[2; 64], &sealed).is_err());
    for index in [0, 24, SEALED_LOCKER - 1] {
        let mut changed = sealed.clone();
        changed[index] ^= 1;
        assert!(Locker::open(&ferit, &[1; 64], &changed).is_err());
    }
    assert!(Locker::open(&ferit, &[1; 64], &sealed[1..]).is_err());
}

#[test]
fn names_and_passwords_have_one_spelling() {
    assert_eq!(name("Ferit.O_1-x").as_str(), "ferit.o_1-x");
    for wrong in ["ab", "a b c", "ferİt", &"a".repeat(33)] {
        assert!(UserName::new(wrong).is_err(), "{wrong}");
    }
    // The same letter, typed on a Mac and elsewhere.
    let (apart, whole) = ("u\u{308}ber lange nacht", "\u{fc}ber lange nacht");
    assert_eq!(password(apart).as_str(), password(whole).as_str());
    assert!(Password::new("eleven char").is_err());
    assert!(Password::new("\u{fc}ber ein tag").is_ok());
    assert!(Password::new(&"a".repeat(257)).is_err());
}

/// Every computer has to come to the same key, in this version and in all later ones. The
/// values in here come from other implementations.
#[test]
fn the_password_is_stretched_as_agreed() {
    let stretch = <Suite as CipherSuite>::Ksf::default();
    let input = Array::<u8, U64>::from([7; 64]);
    let key = stretch.hash(input).expect("stretched");
    let expected = "8fe3a741443f436efb4f2a619f74a23b93ad1ceb3db178c0dac8e52a012e347f06a3dd94eaba9a60ca9ad14d753a84f4d226bc0bcd4f21e8dfaf456cf32f5563";
    assert_eq!(hex::encode(key), expected);
}

const ANSWER: &str = "000000380000001468747470733a2f2f73796e632e6578616d706c650d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000012a0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0cdbbb2348fe6f322026e0b8eea56d3fa7cd09a89bba910eee185e48254f034b52f656894368d7ab4a4d009127cf2c5458124d0c28b89c611133d16a91eb6ca8c08694b54c7e0e21102e06d0551b661786c5de707eaf3bba532cdcc850da8461e6be09d837c52ca6b5ca3757d4384daf4f62965db20c4d0a919b6444eda24197f135a9040a23066314f35ea875952d27ab8ef7e4e03e70ceba0b3aca0ec38c57289be6c6acb15f1373f6379fa4a807b455e4febdf70c681e47425530768079eee863e3f5686d70a4b2d31ce52a5cd6ced65bc22b9cfb16004f54e1a7bd7cc23bff141ac83c62c48c9c6f88f92b60b6611f1bb47f959c7ba3382bbf2a45dbe8ecbd23877c56581c20bb6898d19425629a885f37a5a59171be92967f7222ede82ee78f6b77d315e32ae8cecae54c46dcfc137496";

fn proven() -> Proven {
    Proven {
        name: name("ferit"),
        session: Zeroizing::new(vec![2; 64]),
        export: Zeroizing::new(vec![1; 64]),
    }
}

#[test]
fn answers_and_lockers_are_laid_out_as_agreed() {
    let answer = hex::decode(ANSWER).expect("hex");
    let (endpoint, opened) = proven().open(&answer).expect("opened");
    let expected = Endpoint::new("https://sync.example", [13; 32]).expect("endpoint");
    assert_eq!(endpoint, expected);
    let expected = locker();
    assert_eq!(opened.context, expected.context);
    assert_eq!(opened.genesis, expected.genesis);
    assert_eq!(opened.pin, expected.pin);
    assert_eq!(opened.device, expected.device);
    assert_eq!(opened.signing.0, expected.signing.0);
    assert_eq!(opened.wrapping.0, expected.wrapping.0);
}

#[test]
fn messages_of_another_size_are_refused() {
    let answer = hex::decode(ANSWER).expect("hex");
    for wrong in [&[][..], &[0; 31], &[0; MAX_ANSWER + 1]] {
        assert!(matches!(proven().open(wrong), Err(Error::Framing)));
    }
    assert!(matches!(
        proven().open(&answer[..answer.len() - 1]),
        Err(Error::Forbidden)
    ));
    let setup = Setup::generate().expect("setup");
    let (name, password) = (name("ferit"), password("correct horse battery"));
    for len in [0, 31, 33, 95, 97] {
        let bytes = vec![1; len];
        assert!(setup.register(&name, &bytes).is_err());
        assert!(setup.login(&name, None, &bytes).is_err());
        assert!(check_record(&bytes).is_err());
        assert!(Setup::decode(&bytes).is_err());
        let (attempt, _) = Attempt::start(&name, &password).expect("started");
        assert!(attempt.finish(&bytes).is_err());
        let (registration, _) = Registration::start(&name, &password).expect("started");
        assert!(registration.finish(&bytes, &locker()).is_err());
    }
}

#[test]
fn nothing_leaves_that_was_made_without_randomness() {
    let mut random = Random::default();
    assert!(random.check(()).is_ok());
    random.failed = true;
    assert!(matches!(random.check(()), Err(Error::Random)));
}

/// Made with opaque-ke 4.0.1. What one version has stored, all later ones have to accept.
const SETUP_BEFORE: &str = "f9a3cb5baeb2c33be1f758e625ca31ef62b657010be34d68123bb8cfaed9ef10dec9166474629302ccee681c9231c3d5494853cb1ed4c0a183072d79d6b9542f710d0abb76c3104060172271c87811510df8a6f15ee259934b4d6b1deca4ab0c606aa6c41f2f3a6dcc59593a2e9afac9f6039d866acb3c2485351d95ac377444";
const RECORD_BEFORE: &str = "b25a607098a4de854461addfb24f5e4ef0bd6dca2de836e08947bf482926d5187a9cb208c22e2f68ae225ccc65beb03d82d730630939509b301fcc3720fcec40ee5834709b5aff58a0692b511aa9c852a6344d0062695a475c69e0df90497b888fe3c85754e78deddbde15d04a16d763190a1f0ffb0d1af7fb45091caa2f225b53bade37e92a738891ef461faec5c1409cf9f7932057e9623f877c43710376a77baa9d786565e37936fe1266daae450b3abbc1f569e676b926f05f179e5f5048";
const EXPORT_BEFORE: &str = "81373a290fc7cad7986fd557474e3340d744b8d8d637a601e89e716a0cd490479003f8c005848891ce3aef3297729c59180098ea08ff413c8b51d837286e3c18";

#[test]
fn an_entry_from_another_version_still_works() {
    let setup = Setup::decode(&hex::decode(SETUP_BEFORE).expect("hex")).expect("setup");
    let record = hex::decode(RECORD_BEFORE).expect("hex");
    let (name, password) = (name("ferit"), password("correct horse battery"));
    let (attempt, request) = Attempt::start(&name, &password).expect("started");
    let known = Some(record.as_slice());
    let (pending, response) = setup.login(&name, known, &request).expect("answered");
    let (proven, proof) = attempt.finish(&response).expect("proven");
    assert_eq!(hex::encode(&*proven.export), EXPORT_BEFORE);
    let endpoint = Endpoint::new("https://sync.example", [0; 32]).expect("endpoint");
    let sealed = locker().seal(&name, &proven.export).expect("sealed");
    let answer = pending
        .finish(&proof, &endpoint, &sealed)
        .expect("believed");
    assert!(proven.open(&answer).is_ok());
}

#[test]
fn a_sign_in_device_is_known_by_its_key() {
    let secret = |byte| Secret::decode(&[byte; 32]).expect("secret");
    let (signing, wrapping) = (secret(1), secret(2));
    let signin = Keys::signin(&signing, &wrapping).expect("keys").bundle();
    assert!(signin.is_signin());
    let same = Bundle::decode(&signin.encode()).expect("bundle");
    assert!(same.is_signin());
    // Computed with Python: SHA-256 over the tag, the version and the key.
    let id: String = signin.encode()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(id, "f207e31bb033620f6b6ad053c5daa45c");
    let id = signin.id().expect("an id");
    let other = Keys::device(id, &secret(3), &wrapping).expect("keys");
    assert!(!other.bundle().is_signin());
    let computer = Keys::device(Id::generate().expect("id"), &signing, &wrapping);
    assert!(!computer.expect("keys").bundle().is_signin());
}
