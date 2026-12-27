use super::{
    Attempt, Locker, Password, RECORD, Registration, SEALED_LOCKER, SETUP, Setup, Stretch,
    UserName, check_record,
};
use crate::{Context, Endpoint, Error, Id, Pin, Secret};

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

/// Every computer has to come to the same key, in this version and in all later ones.
#[test]
fn the_password_is_stretched_as_agreed() {
    let mut key = [0; 32];
    Stretch::derive(b"termirust", &mut key).expect("derived");
    assert_eq!(
        hex::encode(key),
        "756025edbc2646c5ba52cc0b104872e15d9e1b6832797c33bfb3582eca508ae7"
    );
}
