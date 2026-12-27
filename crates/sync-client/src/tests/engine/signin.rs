//! A password in place of another computer.
use super::*;
use crate::{SignIn, check_password, generate_password};

const FIRST: &str = "violet kettle ocean drum";
const SECOND: &str = "marble pigeon harvest lamp";
const THIRD: &str = "copper tunnel feather moon";
const FOURTH: &str = "granite whistle orchard tide";

impl Synced {
    fn set(&mut self, password: &str) -> Result<Report> {
        self.engine.set_password("Ferit", password)
    }

    fn open(&mut self, password: &str) -> Result<SignIn> {
        let vault = &self.vault.vault;
        SignIn::open(vault, &mut self.wire, "sync.example", "ferit", password)
    }

    fn sign_in(&mut self, password: &str) -> Result<()> {
        let opened = self.open(password)?;
        assert!(!opened.is_elsewhere());
        opened.finish(&self.vault.vault, &mut self.wire)
    }

    /// What the user sees as a computer.
    fn computers(&self) -> usize {
        let devices = self.status().devices;
        devices.iter().filter(|device| !device.is_signin).count()
    }

    fn block(&self, path: &'static str) {
        self.trouble.lock().expect("lock").block = Some(path);
    }

    /// Whether the relay lists nothing but these computers and one sign-in device.
    fn is_tidy(&mut self, computers: usize) -> bool {
        self.sync();
        let status = self.status();
        let is_done = !status.is_signin_unfinished && !status.is_removing;
        is_done && status.devices.len() == computers + 1 && self.computers() == computers
    }
}

fn is_wrong<T>(result: Result<T>) -> bool {
    matches!(result, Err(Error::WrongPassword))
}

#[test]
fn a_password_brings_everything_to_a_new_computer() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.vault.put(&host("from a"));
    a.vault.put(&identity("secret"));
    let weak = a.set("password1234");
    assert!(matches!(weak, Err(Error::WeakPassword)));
    a.set(FIRST).expect("set");
    let signin = a.status().signin.expect("set");
    assert_eq!(signin.name.as_deref(), Some("ferit"));
    assert!(a.is_tidy(1));

    let mut b = add_device(&server, &mut a);
    a.engine.remove(vec![b.account().device]).expect("removed");
    assert!(a.is_tidy(1));
    b = server.device();
    b.vault.put(&host("from b"));
    b.vault.put(&SshKey {
        id: KeyId::new(),
        label: "from b".into(),
        private: Secret::new("private"),
        passphrase: Some(Secret::new("phrase")),
        public: "ssh-ed25519 AAAA".into(),
        certificate: None,
    });
    assert!(is_wrong(b.sign_in(SECOND)));
    b.sign_in(FIRST).expect("signed in");
    assert_eq!(b.labels(), ["from a", "from b"]);
    assert_eq!(password(&b.vault).as_deref(), Some("secret"));
    b.sync();
    a.sync();
    assert_eq!(a.labels(), ["from a", "from b"]);
    // Also what is secret, in both directions.
    let key = a.vault.one::<SshKey>();
    assert_eq!(key.passphrase.expect("sent").expose(), "phrase");
    assert_eq!(a.computers(), 2);
    let added = b.account().device;
    let news = |news: &News| matches!(news, News::Added(name) if name.contains(&crate::remote::short_id(added)));
    assert!(a.status().news.iter().any(news));

    // The new one can change it too, and then only the new password is right.
    b.set(SECOND).expect("changed");
    let mut c = server.device();
    assert!(is_wrong(c.sign_in(FIRST)));
    c.sign_in(SECOND).expect("signed in");
    c.sync();
    assert!(b.is_tidy(3));

    // Turned off, it opens nothing any more. The computers stay.
    a.sync();
    a.engine.turn_off_password().expect("turned off");
    assert!(a.status().signin.is_none());
    assert_eq!(a.status().devices.len(), 3);
    let mut d = server.device();
    assert!(is_wrong(d.sign_in(SECOND)));
    b.sync();
    c.sync();
}

#[test]
fn an_interrupted_change_of_the_password_can_go_on() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.set(FIRST).expect("set");
    // Every request of the change can get lost on the way there or back.
    let steps = [
        "/epochs",
        "/signin/start",
        "/signin",
        " /signin",
        "/v1/signin",
        "/head",
    ];
    for (number, step) in steps.into_iter().enumerate() {
        for is_lost in [false, true] {
            let new = generate_password().expect("random");
            match is_lost {
                false => a.block(step),
                true => a.lose(step),
            }
            let first = a.set(&new);
            assert!(
                matches!(first, Err(Error::Offline(_))),
                "{number} {is_lost}"
            );
            a.set(&new).expect("repeated");
            assert!(a.is_tidy(1), "{number} {is_lost}");
            a.open(&new).map(|_| ()).expect("the new one works");
            assert!(is_wrong(a.open(FIRST)));
        }
    }
}

#[test]
fn an_unproven_password_does_not_replace_the_one_before() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.set(FIRST).expect("set");
    let old = a.status().signin.expect("set").device;
    // The server has the new one, but nobody has seen it work.
    a.block("/v1/signin");
    assert!(matches!(a.set(SECOND), Err(Error::Offline(_))));
    a.sync();
    let status = a.status();
    assert!(status.is_signin_unfinished && !status.is_removing);
    assert!(status.devices.iter().any(|device| device.id == old));
    // Another computer goes on with another one, and the first must not bring its own back.
    let mut b = add_device(&server, &mut a);
    b.set(THIRD).expect("set");
    a.set(SECOND).expect("typed again");
    assert!(a.is_tidy(2));
    b.sync();
    assert_eq!(b.status().signin, a.status().signin);
    assert!(is_wrong(a.open(FIRST)));
    a.open(SECOND).map(|_| ()).expect("the new one works");
    let news = b.status().news;
    assert!(news.iter().any(|news| matches!(news, News::SignInAdded(_))));
    assert!(
        news.iter()
            .any(|news| matches!(news, News::SignInRemoved(_)))
    );
    a.engine.remove(vec![b.account().device]).expect("removed");
    // One that was given up leaves nothing behind.
    a.block("/signin/start");
    a.set(FIRST).expect_err("blocked");
    a.engine.turn_off_password().expect("turned off");
    assert_eq!(a.status().devices.len(), 1);
    assert!(!a.status().is_signin_unfinished);
}

#[test]
fn a_password_that_may_have_arrived_never_shares_its_keys() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.set(FIRST).expect("set");
    a.lose(" /signin");
    assert!(matches!(a.set(SECOND), Err(Error::Offline(_))));
    a.sync();
    let listed = a.status().devices;
    let listed: Vec<_> = listed.iter().filter(|device| device.is_signin).collect();
    assert_eq!(listed.len(), 2);
    let sent = listed.iter().find(|device| {
        let signin = a.status().signin.expect("the first");
        device.id != signin.device
    });
    let sent = sent.expect("the second").id;
    // The server has it, and says that it has nothing.
    a.trouble.lock().expect("lock").missing = Some("/signin");
    a.set(&generate_password().expect("random"))
        .expect_err("refused");
    a.trouble.lock().expect("lock").missing = None;
    let last = generate_password().expect("random");
    a.set(&last).expect("set");
    let status = a.status();
    assert!(status.devices.iter().all(|device| device.id != sent));
    assert!(is_wrong(a.open(SECOND)));
    assert!(a.is_tidy(1));
    a.open(&last).map(|_| ()).expect("the last one works");
}

#[test]
fn a_password_that_arrives_late_leaves_one_that_works() {
    // Before the next try lists its device, before it sends its password and after that.
    for (step, works) in [
        ("/epochs", SECOND),
        (" /signin", THIRD),
        ("/v1/signin", THIRD),
    ] {
        let server = Server::start();
        let (mut a, _) = server.first_device(true);
        a.set(FIRST).expect("set");
        a.trouble.lock().expect("lock").hold = Some(" /signin");
        assert!(matches!(a.set(SECOND), Err(Error::Offline(_))));
        let (address, trouble) = (server.address, a.trouble.clone());
        let late: Event = Box::new(move || {
            let request = std::mem::take(&mut trouble.lock().expect("lock").held);
            let answer = deliver(address, &request);
            let is_taken = answer.starts_with(b"HTTP/1.1 2");
            assert_eq!(is_taken, works == SECOND);
        });
        a.trouble
            .lock()
            .expect("lock")
            .events
            .push_back((step, late));
        let result = a.set(THIRD);
        assert_eq!(result.is_ok(), works == THIRD, "{step}");
        // Until then the user is told that one was not seen to work.
        a.sync();
        assert_eq!(a.status().is_signin_unfinished, works == SECOND, "{step}");
        a.open(works).map(|_| ()).expect("one works");
        a.set(FOURTH).expect("again");
        assert!(a.is_tidy(1));
        a.open(FOURTH).map(|_| ()).expect("the last one works");
        assert!(is_wrong(a.open(works)));
    }
}

#[test]
fn two_computers_that_set_a_password_leave_one_that_works() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.set(FIRST).expect("set");
    let mut b = add_device(&server, &mut a);
    // The first one has seen its password work, and has not removed the old one yet.
    let (done, result) = channel();
    let other: Event = Box::new(move || {
        let set = b.set(THIRD);
        done.send((b, set)).expect("told");
    });
    let events = [("/v1/signin", Box::new(|| ()) as Event), ("/head", other)];
    a.trouble.lock().expect("lock").events.extend(events);
    assert!(matches!(a.set(SECOND), Err(Error::Busy { .. })));
    let (mut b, set) = result.recv().expect("it has happened");
    set.expect("set");
    a.open(THIRD).map(|_| ()).expect("the later one works");
    assert!(is_wrong(a.open(SECOND)));
    assert!(is_wrong(a.open(FIRST)));
    assert!(b.is_tidy(2));
    a.set(SECOND).expect("again");
    assert!(a.is_tidy(2));
    a.open(SECOND).map(|_| ()).expect("the new one works");
}

#[test]
fn a_new_computer_is_added_only_once() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.vault.put(&host("from a"));
    a.set(FIRST).expect("set");
    let mut b = server.device();
    let opened = b.open(FIRST).expect("opened");
    for is_lost in [false, true] {
        match is_lost {
            false => b.block("/epochs"),
            true => b.lose("/epochs"),
        }
        let result = opened.finish(&b.vault.vault, &mut b.wire);
        assert!(matches!(result, Err(Error::Offline(_))));
        assert!(Status::read(&b.vault.vault).expect("read").is_none());
    }
    // As after a restart, with everything typed again.
    b.sign_in(FIRST).expect("signed in");
    assert_eq!(b.labels(), ["from a"]);
    b.sync();
    a.sync();
    assert!(a.is_tidy(2));

    // Whoever was removed can come back, but not as the same device.
    let old = b.account().device;
    a.engine.remove(vec![old]).expect("removed");
    assert!(a.is_tidy(1));
    assert!(matches!(b.engine.sync(), Err(Error::Left)));
    b.sign_in(FIRST).expect("signed in");
    assert_ne!(b.account().device, old);
}

#[test]
fn a_removed_computer_takes_its_password_along() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    b.set(FIRST).expect("set");
    a.sync();
    let lost = b.account().device;
    // Also after a failure.
    a.block("/epochs");
    a.engine.remove(vec![lost]).expect_err("blocked");
    assert!(a.status().is_removing);
    a.sync();
    assert_eq!(a.status().devices.len(), 1);
    assert!(is_wrong(server.device().sign_in(FIRST)));

    // Its own stays, and so does a computer that has not said its name yet.
    a.set(SECOND).expect("set");
    let mut c = add_device(&server, &mut a);
    let mut d = server.device();
    d.sign_in(SECOND).expect("signed in");
    a.sync();
    a.engine.remove(vec![c.account().device]).expect("removed");
    assert!(matches!(c.engine.sync(), Err(Error::Left)));
    d.sync();
    assert!(a.is_tidy(2));
    // The signed list decides, whatever the server says about the password.
    d.trouble.lock().expect("lock").missing = Some("/signin");
    d.engine.turn_off_password().expect("turned off");
    assert_eq!(d.status().devices.len(), 2);
    assert!(is_wrong(server.device().sign_in(SECOND)));
}

#[test]
fn a_user_name_belongs_to_one_account() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let (mut other, _) = server.first_device(true);
    a.set(FIRST).expect("set");
    assert!(matches!(other.set(SECOND), Err(Error::NameTaken)));
    let origin = endpoint().origin().to_owned();
    check_password("other", &origin, SECOND).expect("strong");
    other.engine.set_password("other", SECOND).expect("set");
    assert!(other.is_tidy(1));
    assert!(a.is_tidy(1));
}

#[test]
fn the_server_cannot_hide_what_the_locker_or_the_vault_knows() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let before = a.account().newest;
    a.set(FIRST).expect("set");
    let mut b = server.device();
    b.trouble.lock().expect("lock").head = Some(before);
    assert!(matches!(b.sign_in(FIRST), Err(Error::Rollback)));
    b.trouble.lock().expect("lock").head = None;
    b.sign_in(FIRST).expect("signed in");
    // This vault has seen more than the locker by now.
    let old = b.account().newest;
    b.vault.put(&host("new"));
    b.sync();
    b.trouble.lock().expect("lock").head = Some(old);
    assert!(matches!(b.sign_in(FIRST), Err(Error::Rollback)));
}

#[test]
fn a_secret_that_was_kept_out_stays_out_after_joining_again() {
    // Others can turn syncing of secrets on before or after this one leaves.
    let mut left = None;
    for is_late in [false, true] {
        let server = Server::start();
        let (mut a, _) = server.first_device(false);
        a.set(FIRST).expect("set");
        let mut b = server.device();
        b.vault.put(&identity("only here"));
        b.sign_in(FIRST).expect("signed in");
        b.sync();
        if is_late {
            Status::turn_off(&b.vault.vault).expect("off");
        }
        a.engine.sync_secrets(true).expect("changed");
        if !is_late {
            b.sync();
            Status::turn_off(&b.vault.vault).expect("off");
        }
        b.sign_in(FIRST).expect("signed in again");
        b.sync();
        a.sync();
        let there = a.vault.all::<Identity>();
        assert!(!there.is_empty() && there.iter().all(|identity| identity.password.is_none()));
        left = Some(b);
    }
    let b = left.expect("one");

    // Another account is another decision.
    let elsewhere = Server::start();
    let (mut c, _) = elsewhere.first_device(true);
    c.set(FIRST).expect("set");
    let mut d = elsewhere.device();
    d.vault = b.vault;
    Status::turn_off(&d.vault.vault).expect("off");
    d.engine = Engine::new(d.vault.vault.clone(), d.wire.clone(), "d");
    d.sign_in(FIRST).expect("signed in");
    d.sync();
    c.sync();
    let there = c.vault.all::<Identity>();
    assert!(!there.is_empty() && there.iter().any(|identity| identity.password.is_some()));
}
