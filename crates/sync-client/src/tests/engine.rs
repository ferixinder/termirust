//! Whole devices against the real relay over loopback.
mod signin;

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use termirust_sync_protocol::relay::{self, Upload};
use termirust_sync_protocol::signin::Setup;
use termirust_sync_protocol::{Action, Endpoint, Id, Pin, Proposal, records};
use termirust_sync_server::{Relay, http};

use super::*;
use crate::account::Account;
use crate::remote::Remote;
use crate::{
    Answer, Ask, Compare, Draft, Engine, Error, Fault, News, Recovery, Report, Status, Transport,
};

struct Server {
    address: SocketAddr,
    path: std::path::PathBuf,
    _runtime: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

fn endpoint() -> Endpoint {
    Endpoint::new("https://sync.example", [7; 32]).expect("endpoint")
}

impl Server {
    fn start() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("relay.db");
        drop(Relay::open(&path, endpoint()).expect("created"));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("bound");
        let address = listener.local_addr().expect("address");
        // Every look at the clock is a second later, so that no test runs into the limits.
        let clock = AtomicU64::new(1_000_000);
        let options = http::Options {
            clock: Arc::new(move || Duration::from_secs(clock.fetch_add(1, Ordering::Relaxed))),
            signin: Some(Arc::new(Setup::generate().expect("setup"))),
            ..http::Options::default()
        };
        runtime.spawn(http::serve(listener, path.clone(), 8, options));
        Self {
            address,
            path,
            _runtime: runtime,
            _dir: dir,
        }
    }

    fn setup_code(&self) -> String {
        let mut relay = Relay::reopen(&self.path).expect("opened");
        let code = relay.create_enrollment(1_000_000).expect("enrolled");
        code.encode().expect("code").as_str().to_owned()
    }

    fn device(&self) -> Synced {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let name = format!("computer {}", COUNT.fetch_add(1, Ordering::Relaxed));
        let vault = Device::new();
        let wire = Wire {
            address: self.address,
            trouble: Arc::default(),
        };
        Synced {
            trouble: wire.trouble.clone(),
            engine: Engine::new(vault.vault.clone(), wire.clone(), &name),
            wire,
            vault,
        }
    }

    /// A device with a new account, and its recovery code.
    fn first_device(&self, secrets: bool) -> (Synced, String) {
        let mut device = self.device();
        let draft = Draft::new(&self.setup_code(), secrets).expect("draft");
        assert_eq!(draft.origin(), "https://sync.example");
        let code = draft.recovery_code().to_owned();
        let (start, end) = code.split_at(code.len() / 2);
        let wrong = draft.confirm(&format!("x{start}"), &device.vault.vault);
        assert!(matches!(wrong, Err(Error::WrongCode)));
        draft
            .confirm(&format!(" {start}\n{end} "), &device.vault.vault)
            .expect("confirmed");
        device.sync();
        (device, code)
    }
}

#[derive(Default)]
struct Trouble {
    /// Loses the answer to the next request whose path ends like this.
    lose: Option<&'static str>,
    /// The next request whose path ends like this does not arrive.
    block: Option<&'static str>,
    /// The same, but it gets this answer.
    fake: Option<(&'static str, Pin)>,
    /// After the next request whose path ends like this, nobody is let in any more.
    refuse: Option<&'static str>,
    /// The server says that there is nothing at such a path.
    missing: Option<&'static str>,
    is_out: bool,
    /// Nobody is let in, and this is the answer to why.
    removal: Option<Vec<u8>>,
    /// What the server claims its head to be.
    head: Option<Pin>,
    /// How many reads the server allows until it wants a pause.
    reads: Option<usize>,
    pauses: u64,
    /// The next request whose path ends like this arrives only later.
    hold: Option<&'static str>,
    held: Vec<u8>,
    /// What happens just before the next request whose path ends like this, one by one.
    events: VecDeque<(&'static str, Event)>,
}

type Event = Box<dyn FnOnce() + Send>;

fn deliver(address: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).expect("connected");
    stream.write_all(request).expect("sent");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).expect("answered");
    answer
}

#[derive(Clone)]
struct Wire {
    address: SocketAddr,
    trouble: Arc<Mutex<Trouble>>,
}

/// `end` can begin with a space, for what a device writes.
fn is_at(ask: &Ask<'_>, end: &str) -> bool {
    match end.strip_prefix(' ') {
        Some(end) => ask.post && ask.token.is_some() && ask.path.ends_with(end),
        None => ask.path.ends_with(end),
    }
}

impl Transport for Wire {
    fn connect(&mut self, to: &Endpoint) -> Result<()> {
        assert_eq!(*to, endpoint());
        Ok(())
    }

    fn meet(&mut self, origin: &str) -> Result<()> {
        assert_eq!(origin, endpoint().origin());
        Ok(())
    }

    fn send(&mut self, ask: Ask<'_>) -> Result<Answer> {
        let event = {
            let events = &mut self.trouble.lock().expect("lock").events;
            events.pop_front_if(|(end, _)| is_at(&ask, end))
        };
        if let Some((_, event)) = event {
            event();
        }
        let mut trouble = self.trouble.lock().expect("lock");
        if trouble.block.is_some_and(|end| is_at(&ask, end)) {
            trouble.block = None;
            return Err(Error::Offline("blocked".into()));
        }
        trouble.is_out |= trouble.refuse.is_some_and(|end| ask.path.ends_with(end));
        if let Some(page) = &trouble.removal
            && ask.path.ends_with("/removal")
        {
            return Ok(Answer {
                status: 200,
                retry_after: None,
                body: page.clone(),
            });
        }
        if trouble.is_out || trouble.removal.is_some() {
            return Ok(Answer {
                status: 401,
                retry_after: None,
                body: Vec::new(),
            });
        }
        if trouble.missing.is_some_and(|end| ask.path.ends_with(end)) {
            return Ok(Answer {
                status: 404,
                retry_after: None,
                body: Vec::new(),
            });
        }
        let fake = &mut trouble.fake;
        if let Some((_, pin)) = fake.take_if(|(end, _)| ask.path.ends_with(*end)) {
            return Ok(Answer {
                status: 200,
                retry_after: None,
                body: pin.encode()?.to_vec(),
            });
        }
        if let Some(head) = trouble.head.filter(|_| ask.path.ends_with("/head")) {
            return Ok(Answer {
                status: 200,
                retry_after: None,
                body: head.encode()?.to_vec(),
            });
        }
        let reads = ["/blob/", "/after/", "/head"];
        if !ask.post && reads.iter().any(|part| ask.path.contains(part)) {
            if trouble.reads == Some(0) {
                return Ok(Answer {
                    status: 429,
                    retry_after: Some(3),
                    body: Vec::new(),
                });
            }
            trouble.reads = trouble.reads.map(|left| left - 1);
        }
        let method = if ask.post { "POST" } else { "GET" };
        let mut head = format!("{method} {} HTTP/1.1\r\nHost: sync.example\r\n", ask.path);
        if ask.post {
            head += "Content-Type: application/octet-stream\r\n";
            head += &format!("Content-Length: {}\r\n", ask.body.len());
        }
        if let Some(token) = ask.token {
            let token = URL_SAFE_NO_PAD.encode(token.0.as_ref());
            head += &format!("Authorization: Bearer {token}\r\n");
        }
        let request = [head.as_bytes(), b"\r\n", ask.body].concat();
        if trouble.hold.is_some_and(|end| is_at(&ask, end)) {
            trouble.hold = None;
            trouble.held = request;
            return Err(Error::Offline("held".into()));
        }
        let mut answer = deliver(self.address, &request);
        if trouble.lose.is_some_and(|end| is_at(&ask, end)) {
            trouble.lose = None;
            return Err(Error::Offline("lost".into()));
        }
        let split = answer.windows(4).position(|w| w == b"\r\n\r\n");
        let body = answer.split_off(split.expect("a head") + 4);
        let status = std::str::from_utf8(&answer[9..12]).expect("text");
        Ok(Answer {
            status: status.parse().expect("a number"),
            retry_after: None,
            body,
        })
    }

    fn pause(&mut self, _: Duration) {
        let mut trouble = self.trouble.lock().expect("lock");
        trouble.pauses += 1;
        if trouble.pauses.is_multiple_of(3) {
            trouble.reads = Some(4);
        }
    }
}

struct Synced {
    vault: Device,
    engine: Engine<Wire>,
    wire: Wire,
    trouble: Arc<Mutex<Trouble>>,
}

impl Synced {
    fn sync(&mut self) -> Report {
        self.engine.sync().expect("synced")
    }

    fn lose(&self, path: &'static str) {
        self.trouble.lock().expect("lock").lose = Some(path);
    }

    fn account(&self) -> Account {
        let account = self.vault.vault.try_write(Account::load);
        account.expect("read").expect("an account")
    }

    fn status(&self) -> Status {
        let status = Status::read(&self.vault.vault).expect("read");
        status.expect("syncing is on")
    }

    fn labels(&self) -> Vec<String> {
        let hosts = self.vault.all::<Host>().into_iter();
        let mut labels: Vec<_> = hosts.map(|host| host.label).collect();
        labels.sort();
        labels
    }

    /// Sends something that this app would never send.
    fn submit(&mut self, is_epoch: bool, propose: impl FnOnce(&Account) -> Proposal) {
        let account = self.account();
        let proposal = propose(&account);
        let vault = self.vault.vault.clone();
        let mut remote = Remote {
            vault: &vault,
            transport: &mut self.wire,
            context: account.context(),
            endpoint: account.endpoint.clone(),
            token: None,
            until: None,
        };
        let upload = Upload {
            header: &proposal.header,
            blob: &proposal.blob,
        };
        let keys = account.keys().expect("keys");
        remote.submit(&keys, is_epoch, upload).expect("accepted");
    }

    fn submit_batch(&mut self, content: &[u8]) {
        self.submit(false, |account| {
            let keys = account.keys().expect("keys");
            let chain = &account.chain;
            chain
                .propose_batch(&keys, &account.key, content)
                .expect("signed")
        });
    }
}

/// A user in front of one of the two computers.
struct User {
    invitation: Sender<String>,
    mine: Sender<String>,
    theirs: Receiver<String>,
    agrees: bool,
}

impl Compare for User {
    fn show_invitation(&mut self, code: &str) {
        self.invitation.send(code.to_owned()).expect("shown");
    }

    fn matches(&mut self, digits: &str, _: Duration) -> bool {
        assert_eq!(digits.len(), 6);
        self.mine.send(digits.to_owned()).expect("told");
        let theirs = self.theirs.recv_timeout(Duration::from_secs(20));
        assert_eq!(theirs.expect("told"), digits);
        self.agrees
    }

    fn wait(&mut self) -> bool {
        // Every question makes the server a few seconds older, and the invitation with it.
        thread::sleep(Duration::from_millis(100));
        true
    }
}

fn pair_with(old: &mut Synced, new: &mut Synced, agrees: bool) -> (Result<()>, Result<()>) {
    let (invitation, code) = channel();
    let (to_new, from_old) = channel();
    let (to_old, from_new) = channel();
    thread::scope(|scope| {
        let mut user = User {
            invitation: invitation.clone(),
            mine: to_new,
            theirs: from_new,
            agrees,
        };
        let inviting = scope.spawn(move || old.engine.invite(&mut user));
        let code = code.recv_timeout(Duration::from_secs(20)).expect("a code");
        let mut user = User {
            invitation,
            mine: to_old,
            theirs: from_old,
            // The refusing side is the inviting one.
            agrees,
        };
        let joined = crate::join(&new.vault.vault, &mut new.wire, &code, &mut user);
        (inviting.join().expect("no panic"), joined)
    })
}

fn add_device(server: &Server, old: &mut Synced) -> Synced {
    let mut new = server.device();
    let (invited, joined) = pair_with(old, &mut new, true);
    invited.expect("invited");
    joined.expect("joined");
    new.sync();
    new
}

#[test]
fn two_computers_share_a_vault() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.vault.put(&host("from a"));
    a.vault.put(&identity("secret"));
    a.sync();
    let mut b = server.device();
    b.vault.put(&host("from b"));
    let (invited, joined) = pair_with(&mut a, &mut b, true);
    invited.expect("invited");
    joined.expect("joined");
    assert_eq!(b.labels(), ["from a", "from b"]);
    assert_eq!(password(&b.vault).as_deref(), Some("secret"));

    b.sync();
    a.sync();
    assert!(a.engine.take_changed());
    a.sync();
    assert!(!a.engine.take_changed());
    assert_eq!(a.labels(), ["from a", "from b"]);
    let (of_a, of_b) = (a.status().devices, b.status().devices);
    assert_eq!(of_a.len(), 2);
    for (a, b) in of_a.iter().zip(&of_b) {
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_ne!(a.is_this, b.is_this);
    }
}

#[test]
fn different_digits_let_nobody_in() {
    let server = Server::start();
    let (mut a, _) = server.first_device(false);
    let mut b = server.device();
    let (invited, joined) = pair_with(&mut a, &mut b, false);
    assert!(matches!(invited, Err(Error::Cancelled)));
    assert!(matches!(joined, Err(Error::Cancelled)));
    assert_eq!(a.status().devices.len(), 1);
    assert!(matches!(b.engine.sync(), Err(Error::Off)));

    // Guessing often is not possible either.
    for _ in 0..2 {
        assert!(pair_with(&mut a, &mut b, false).0.is_err());
    }
    let mut user = User {
        invitation: channel().0,
        mine: channel().0,
        theirs: channel().1,
        agrees: true,
    };
    assert!(matches!(a.engine.invite(&mut user), Err(Error::TooOften)));
}

#[test]
fn lost_answers_change_nothing() {
    let server = Server::start();
    let mut a = server.device();
    let draft = Draft::new(&server.setup_code(), true).expect("draft");
    let code = draft.recovery_code();
    draft.confirm(code, &a.vault.vault).expect("confirmed");
    a.lose("/v1/accounts");
    assert!(matches!(a.engine.sync(), Err(Error::Offline(_))));
    a.sync();

    a.vault.put(&host("one"));
    a.lose("/batches");
    assert!(matches!(a.engine.sync(), Err(Error::Offline(_))));
    // Even when the user goes on in the meantime.
    rename(&a.vault, "two");
    a.sync();
    assert!(a.status().conflicts.is_empty());
    // Its own name and the host in both versions.
    assert_eq!(a.account().chain.pin().sequence, 3);

    let mut b = add_device(&server, &mut a);
    assert_eq!(b.labels(), ["two"]);
    a.lose("/epochs");
    assert!(a.engine.sync_secrets(false).is_err());
    a.sync();
    assert!(!a.status().secrets);
    b.sync();
    assert!(!b.status().secrets);
    assert_eq!(b.account().chain.pin(), a.account().chain.pin());
}

#[test]
fn computers_have_names_until_somebody_deletes_them() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    a.sync();
    let name = |status: Status, is_this| {
        let mut devices = status.devices.into_iter();
        devices.find(|d| d.is_this == is_this).expect("listed").name
    };
    let own = name(b.status(), true);
    assert!(own.starts_with("computer "));
    assert_eq!(name(a.status(), false), own);
    // Never a record of the vault.
    assert!(a.labels().is_empty() && a.status().conflicts.is_empty());

    let device = b.account().device;
    let edit = a.account().state.edit(device, None).expect("deleted");
    let changes = records::encode_changes(&[edit]).expect("encoded");
    a.submit_batch(&changes);
    b.vault.put(&host("one"));
    b.sync();
    a.sync();
    assert_eq!(a.labels(), ["one"]);
    assert_eq!(name(a.status(), false), crate::remote::short_id(device));
}

#[test]
fn snapshots_replace_long_histories() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    a.vault.put(&host("0"));
    a.sync();
    b.sync();
    rename(&b.vault, "b");
    for n in 1..=12 {
        a.vault.put(&host(&n.to_string()));
        a.sync();
    }
    let pin = a.account().chain.pin();
    assert!(pin.epoch > 2 && pin.sequence < 12);
    b.sync();
    a.sync();
    assert_eq!(a.labels().len(), 13);
    assert_eq!(a.labels(), b.labels());
    assert!(a.labels().contains(&"b".into()));
}

#[test]
fn the_choice_about_secrets_reaches_everyone() {
    let server = Server::start();
    let (mut a, _) = server.first_device(false);
    a.vault.put(&identity("of a"));
    a.sync();
    let mut b = add_device(&server, &mut a);
    assert_eq!(password(&b.vault), None);
    a.engine.sync_secrets(true).expect("changed");
    b.sync();
    assert!(b.status().secrets);
    assert_eq!(password(&b.vault).as_deref(), Some("of a"));
    b.engine.sync_secrets(false).expect("changed");
    a.sync();
    assert_eq!(password(&a.vault).as_deref(), Some("of a"));
    let state = a.account().state;
    let mut values = state.rows().filter_map(|(_, row)| row.value());
    assert!(values.all(|value| !value.clone().hide()));
}

fn told(name: String, id: Id) -> String {
    format!("{name} ({})", crate::remote::short_id(id))
}

#[test]
fn removed_devices_stay_out_and_others_hear_of_it() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    let mut c = add_device(&server, &mut b);
    let b_name = b.status().devices.into_iter().find(|d| d.is_this);
    let b_name = b_name.expect("listed").name;
    // The first one was away while c came and b went.
    let lost = b.account().device;
    c.vault.put(&host("from c"));
    c.engine.remove(vec![lost]).expect("removed");
    assert!(matches!(b.engine.sync(), Err(Error::Left)));
    a.sync();
    let c_name = c.status().devices.into_iter().find(|d| d.is_this);
    assert!(
        c_name
            .as_ref()
            .is_some_and(|c| c.name.starts_with("computer "))
    );
    let expected = [
        News::Added(told(b_name.clone(), lost)),
        News::Added(told(c_name.expect("listed").name, c.account().device)),
        News::Removed(told(b_name, lost)),
    ];
    let mut news = a.status().news;
    // It added b itself.
    assert!(!news.contains(&expected[0]));
    news.sort_by_key(|news| matches!(news, News::Removed(_)));
    assert_eq!(news, expected[1..]);
    Status::forget_news(&a.vault.vault).expect("forgotten");
    assert!(a.status().news.is_empty());
    assert_eq!(a.labels(), ["from c"]);
}

#[test]
fn a_removed_device_deletes_what_the_account_has() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let login = identity("secret");
    a.vault.put(&login);
    a.vault.put(&host("shared"));
    let mut b = add_device(&server, &mut a);
    b.sync();
    let theirs = b.vault.one::<Identity>().id;
    rename(&b.vault, "changed there");
    b.sync();
    a.sync();
    // Never sent, but it uses something that was.
    let mut own = host("own");
    own.settings.identity = Some(theirs);
    b.vault.put(&own);
    // Many pages of history, and more after the removal.
    for count in 0..150 {
        rename(&a.vault, &format!("name {count}"));
        a.sync();
    }
    a.engine.remove(vec![b.account().device]).expect("removed");
    a.vault.put(&host("later"));
    a.sync();

    // Nothing happens without the proof, whatever the server says.
    b.trouble.lock().expect("lock").block = Some("/removal");
    assert!(matches!(b.engine.sync(), Err(Error::Offline(_))));
    assert_eq!(b.labels(), ["changed there", "own"]);

    b.engine.take_changed();
    assert!(matches!(b.engine.sync(), Err(Error::Left)));
    assert!(b.engine.take_changed());
    assert_eq!(b.labels(), ["own"]);
    assert_eq!(b.vault.one::<Host>().settings.identity, None);
    assert!(b.vault.all::<Identity>().is_empty());
    assert!(Status::read(&b.vault.vault).expect("read").is_none());
    assert!(matches!(b.engine.sync(), Err(Error::Off)));
    assert_eq!(a.labels(), ["later", "name 149"]);
}

#[test]
fn a_removal_on_another_branch_deletes_nothing() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.vault.put(&host("precious"));
    let mut b = add_device(&server, &mut a);
    b.sync();
    // It has seen something signed that it could not use, so it still stands before that.
    a.sync();
    a.submit_batch(b"nonsense");
    assert!(b.sync().problem.is_some());
    assert_ne!(b.account().newest, b.account().chain.pin());

    // A removal that starts from the older point, as a restored server would have it.
    let account = b.account();
    let keys = a.account().keys().expect("keys");
    let roster = account.chain.roster().expect("a roster");
    let mut left = roster.devices.clone();
    left.retain(|bundle| bundle.id() != Some(account.device));
    let content = account.state.encode().expect("encoded");
    let removal = account
        .chain
        .propose_manifest(Action::Remove, &keys, roster.recovery, &left, &content)
        .expect("signed");
    let page = [relay::Object::Manifest(&removal.header)];
    b.trouble.lock().expect("lock").removal = Some(relay::encode_after(&page).expect("page"));
    assert!(matches!(b.engine.sync(), Err(Error::Rollback)));
    assert_eq!(b.labels(), ["precious"]);
    assert!(Status::read(&b.vault.vault).expect("read").is_some());
}

#[test]
fn what_came_before_the_removal_is_still_reported() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    b.sync();
    b.engine.take_changed();
    a.vault.put(&host("new"));
    a.sync();
    // Removed between reading and sending, and then the network goes away.
    b.vault.put(&host("own"));
    {
        let mut trouble = b.trouble.lock().expect("lock");
        trouble.refuse = Some("/batches");
        trouble.block = Some("/removal");
    }
    assert!(matches!(b.engine.sync(), Err(Error::Offline(_))));
    assert_eq!(b.labels(), ["new", "own"]);
    assert!(b.engine.take_changed());
}

#[test]
fn a_host_key_that_was_trusted_here_too_stays() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    b.sync();
    let trusted = || KnownHost {
        id: KnownHostId::new(),
        address: "a.example".into(),
        port: 22,
        key: KEY.into(),
    };
    a.vault.put(&trusted());
    a.vault.put(&host("shared"));
    a.sync();
    b.sync();
    b.vault.put(&trusted());
    a.engine.remove(vec![b.account().device]).expect("removed");
    assert!(matches!(b.engine.sync(), Err(Error::Left)));
    assert!(b.labels().is_empty());
    assert_eq!(b.vault.all::<KnownHost>().len(), 1);
}

#[test]
fn a_locked_account_deletes_nothing() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.vault.put(&host("precious"));
    a.sync();
    let id = a.account().context().account;
    let mut relay = Relay::reopen(&server.path).expect("opened");
    relay.disable(id).expect("disabled");
    assert!(matches!(a.engine.sync(), Err(Error::Removed)));
    assert_eq!(a.labels(), ["precious"]);
    relay.enable(id).expect("enabled");
    a.sync();
    relay.delete(id).expect("deleted");
    assert!(matches!(a.engine.sync(), Err(Error::Removed)));
    assert_eq!(a.labels(), ["precious"]);
}

#[test]
fn changes_from_others_count_even_when_sending_fails() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    a.sync();
    a.engine.take_changed();
    b.vault.put(&host("from b"));
    b.sync();
    a.vault.put(&host("from a"));
    a.lose("/batches");
    assert!(matches!(a.engine.sync(), Err(Error::Offline(_))));
    assert_eq!(a.labels(), ["from a", "from b"]);
    assert!(a.engine.take_changed());
}

#[test]
fn the_recovery_code_brings_everything_back() {
    let server = Server::start();
    let (mut a, code) = server.first_device(true);
    a.vault.put(&host("precious"));
    a.vault.put(&identity("secret"));
    a.sync();

    let mut new = server.device();
    let vault = new.vault.vault.clone();
    let wrong = Recovery::open(&vault, &mut new.wire, "no code", "");
    assert!(matches!(wrong, Err(Error::WrongCode)));
    let (start, end) = code.split_at(20);
    let typed = format!(" {start} \n{end}\n");
    let recovery = Recovery::open(&vault, &mut new.wire, &typed, "").expect("opened");
    assert_eq!(recovery.records(), Some(2));
    assert_eq!(recovery.fault(), None);
    recovery
        .finish(&vault, &mut new.wire, false)
        .expect("recovered");
    new.sync();
    assert_eq!(new.labels(), ["precious"]);
    assert_eq!(password(&new.vault).as_deref(), Some("secret"));
    assert!(new.status().secrets);
    assert_eq!(new.status().devices.len(), 1);
    assert!(matches!(a.engine.sync(), Err(Error::Removed)));

    // The one that was thrown out can come back without doubling its records.
    let vault = a.vault.vault.clone();
    rename(&a.vault, "changed");
    let recovery = Recovery::open(&vault, &mut a.wire, &code, "").expect("opened");
    recovery
        .finish(&vault, &mut a.wire, false)
        .expect("recovered");
    a.sync();
    assert_eq!(a.labels(), ["changed"]);
    assert!(a.status().conflicts.is_empty());
}

#[test]
fn an_older_history_is_refused() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let old = a.account().chain.pin();
    a.vault.put(&host("one"));
    a.sync();
    a.trouble.lock().expect("lock").head = Some(old);
    assert!(matches!(a.engine.sync(), Err(Error::Rollback)));
    let mut invented = a.account().chain.pin();
    invented.sequence += 1;
    invented.head = [9; 32];
    a.trouble.lock().expect("lock").head = Some(invented);
    assert!(matches!(a.engine.sync(), Err(Error::Rollback)));
    a.trouble.lock().expect("lock").head = None;
    a.sync();
    assert_eq!(a.labels(), ["one"]);
}

#[test]
fn unusable_content_stops_syncing_until_it_is_repaired() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    a.vault.put(&host("good"));
    a.sync();
    b.sync();
    b.submit_batch(b"nonsense");

    a.vault.put(&host("waiting"));
    let problem = a.sync().problem.expect("a problem");
    assert_eq!(problem.fault, Fault::Unusable);
    let author = problem.author.expect("known");
    assert_eq!(author.id, b.account().device);
    assert_eq!(a.labels(), ["good", "waiting"]);
    // It is found again after a restart, and the server cannot hide it.
    let seen = a.account();
    assert_ne!(seen.newest, seen.chain.pin());
    a.engine = Engine::new(a.vault.vault.clone(), a.wire.clone(), "computer");
    assert!(a.sync().problem.is_some());
    assert!(matches!(a.engine.sync_secrets(false), Err(Error::Paused)));
    a.trouble.lock().expect("lock").head = Some(seen.chain.pin());
    assert!(matches!(a.engine.sync(), Err(Error::Rollback)));
    a.trouble.lock().expect("lock").head = None;

    let report = a.engine.remove(vec![author.id]).expect("removed");
    assert_eq!(report.problem, None);
    assert_eq!(a.status().devices.len(), 1);
    let mut c = add_device(&server, &mut a);
    assert_eq!(c.labels(), ["good", "waiting"]);
    assert!(c.sync().problem.is_none());
}

#[test]
fn a_snapshot_with_other_content_needs_consent() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    a.vault.put(&host("lost"));
    a.sync();
    b.sync();
    b.submit(true, |account| {
        let roster = account.chain.roster().expect("a roster");
        let empty = State::empty(true).encode().expect("small");
        account
            .chain
            .propose_manifest(
                Action::Compact,
                &account.keys().expect("keys"),
                roster.recovery,
                &roster.devices,
                &empty,
            )
            .expect("signed")
    });
    let problem = a.sync().problem.expect("a problem");
    assert_eq!(problem.fault, Fault::Differs);
    assert_eq!(a.labels(), ["lost"]);

    // Nothing goes lost: what the snapshot left out is sent again.
    assert_eq!(a.engine.accept().expect("accepted").problem, None);
    assert_eq!(a.labels(), ["lost"]);
    let mut c = add_device(&server, &mut a);
    c.sync();
    assert_eq!(c.labels(), ["lost"]);
}

#[test]
fn a_long_history_is_read_with_pauses() {
    let server = Server::start();
    let (mut a, code) = server.first_device(true);
    for n in 0..6 {
        a.vault.put(&host(&n.to_string()));
        a.sync();
    }
    let mut b = server.device();
    b.trouble.lock().expect("lock").reads = Some(1);
    let (invited, joined) = pair_with(&mut a, &mut b, true);
    invited.expect("invited");
    joined.expect("joined");
    assert_eq!(b.labels().len(), 6);

    let mut c = server.device();
    c.trouble.lock().expect("lock").reads = Some(1);
    let vault = c.vault.vault.clone();
    let recovery = Recovery::open(&vault, &mut c.wire, &code, "").expect("opened");
    assert_eq!(recovery.records(), Some(6));
    assert!(c.trouble.lock().expect("lock").pauses >= 3);
}

#[test]
fn a_removed_device_does_not_get_what_was_waiting() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    a.sync();
    let key = b.account().key.to_bytes();
    let before = a.account().chain.pin();
    a.vault.put(&identity("new"));
    a.engine.remove(vec![b.account().device]).expect("removed");
    // The first thing the server got is the removal, and the password has the new key.
    let after = a.account();
    assert_eq!(
        (after.chain.pin().epoch, after.chain.pin().sequence),
        (before.epoch + 1, 1)
    );
    assert_ne!(after.key.to_bytes(), key);
    assert!(matches!(b.engine.sync(), Err(Error::Left)));
    assert!(b.vault.all::<Identity>().is_empty());

    // Nor does anybody get a secret that was entered just before they were turned off.
    let mut c = add_device(&server, &mut a);
    let mut mine = a.vault.one::<Identity>();
    mine.password = Some(Secret::new("newer"));
    a.vault.put(&mine);
    a.engine.sync_secrets(false).expect("changed");
    c.sync();
    assert_eq!(password(&c.vault).as_deref(), Some("new"));
    assert_eq!(password(&a.vault).as_deref(), Some("newer"));
}

#[test]
fn what_was_meant_to_go_first_still_does_after_a_failure() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = add_device(&server, &mut a);
    a.sync();
    let before = a.account().chain.pin();
    a.vault.put(&identity("new"));
    a.trouble.lock().expect("lock").block = Some("/epochs");
    let lost = b.account().device;
    let failed = a.engine.remove(vec![lost]);
    assert!(matches!(failed, Err(Error::Offline(_))));
    // An ordinary run, after a restart, must not send the password to b.
    a.engine = Engine::new(a.vault.vault.clone(), a.wire.clone(), "computer");
    a.sync();
    assert_eq!(a.account().chain.pin().epoch, before.epoch + 1);
    assert_eq!(a.status().devices.len(), 1);
    assert!(matches!(b.engine.sync(), Err(Error::Left)));
    assert!(b.vault.all::<Identity>().is_empty());

    let mut c = add_device(&server, &mut a);
    let mut mine = a.vault.one::<Identity>();
    mine.password = Some(Secret::new("newer"));
    a.vault.put(&mine);
    a.trouble.lock().expect("lock").block = Some("/epochs");
    assert!(a.engine.sync_secrets(false).is_err());
    a.sync();
    c.sync();
    assert!(!c.status().secrets);
    assert_eq!(password(&c.vault).as_deref(), Some("new"));
    // Nobody can remove the computer they sit at, and trying blocks nothing.
    assert!(a.engine.remove(vec![a.account().device]).is_err());
    a.vault.put(&host("later"));
    a.sync();
    c.sync();
    assert_eq!(c.labels(), ["later"]);
}

#[test]
fn a_recovery_survives_a_lost_answer() {
    let server = Server::start();
    let (mut a, code) = server.first_device(true);
    a.vault.put(&host("precious"));
    a.sync();
    // Once with the same preview, once with the code entered again.
    for is_same in [true, false] {
        let mut new = server.device();
        let vault = new.vault.vault.clone();
        let mut recovery = Recovery::open(&vault, &mut new.wire, &code, "").expect("opened");
        new.lose("/epochs");
        let lost = recovery.finish(&vault, &mut new.wire, true);
        assert!(matches!(lost, Err(Error::Offline(_))));
        assert!(matches!(new.engine.sync(), Err(Error::Off)));
        if !is_same {
            recovery = Recovery::open(&vault, &mut new.wire, &code, "").expect("opened");
        }
        let repeated = recovery.finish(&vault, &mut new.wire, true);
        repeated.expect("recovered");
        // One for the first device, and one for each recovery.
        let epoch = if is_same { 2 } else { 3 };
        assert_eq!(new.account().chain.pin().epoch, epoch);
        new.sync();
        assert_eq!(new.labels(), ["precious"]);
        assert_eq!(new.status().devices.len(), 1);
    }
}

#[test]
fn a_repeated_recovery_sends_what_was_agreed_to_now() {
    let server = Server::start();
    let (mut a, code) = server.first_device(true);
    let older = a.account().chain.pin();
    a.submit(true, |account| {
        let roster = account.chain.roster().expect("a roster");
        let keys = account.keys().expect("keys");
        let chain = &account.chain;
        chain
            .propose_manifest(
                Action::Compact,
                &keys,
                roster.recovery,
                &roster.devices,
                b"nonsense",
            )
            .expect("signed")
    });
    let mut new = server.device();
    let vault = new.vault.vault.clone();
    let recovery = Recovery::open(&vault, &mut new.wire, &code, "").expect("opened");
    assert_eq!(recovery.records(), None);
    new.trouble.lock().expect("lock").block = Some("/epochs");
    assert!(recovery.finish(&vault, &mut new.wire, true).is_err());

    // What was seen then cannot be hidden now.
    new.trouble.lock().expect("lock").head = Some(older);
    let hidden = Recovery::open(&vault, &mut new.wire, &code, "");
    assert!(matches!(hidden, Err(Error::Rollback)));
    new.trouble.lock().expect("lock").head = None;

    let recovery = Recovery::open(&vault, &mut new.wire, &code, "").expect("opened");
    let finished = recovery.finish(&vault, &mut new.wire, false);
    finished.expect("recovered");
    assert!(!new.status().secrets);

    // The server has the same, as the next one to read it finds out.
    let mut next = server.device();
    let vault = next.vault.vault.clone();
    let recovery = Recovery::open(&vault, &mut next.wire, &code, "").expect("opened");
    assert_eq!(recovery.records(), Some(0));
    let finished = recovery.finish(&vault, &mut next.wire, true);
    finished.expect("recovered");
    assert!(!next.status().secrets);
}

#[test]
fn a_wish_outlives_a_recovery_but_not_its_fulfilment() {
    let server = Server::start();
    let (mut a, code) = server.first_device(true);
    a.vault.put(&identity("old"));
    a.sync();
    let mut mine = a.vault.one::<Identity>();
    mine.password = Some(Secret::new("new"));
    a.vault.put(&mine);
    a.trouble.lock().expect("lock").block = Some("/epochs");
    assert!(a.engine.sync_secrets(false).is_err());
    let vault = a.vault.vault.clone();
    let recovery = Recovery::open(&vault, &mut a.wire, &code, "").expect("opened");
    let finished = recovery.finish(&vault, &mut a.wire, true);
    finished.expect("recovered");
    a.sync();
    assert!(!a.status().secrets);
    assert_eq!(password(&a.vault).as_deref(), Some("new"));

    // Somebody else may decide otherwise afterwards.
    let mut b = add_device(&server, &mut a);
    a.engine.sync_secrets(true).expect("changed");
    b.sync();
    a.lose("/epochs");
    assert!(a.engine.sync_secrets(false).is_err());
    b.sync();
    assert!(!b.status().secrets);
    b.engine.sync_secrets(true).expect("changed");
    a.sync();
    assert!(a.status().secrets);
}

#[test]
fn a_recovery_the_server_only_claims_is_not_believed() {
    let server = Server::start();
    let (mut a, code) = server.first_device(true);
    let mut new = server.device();
    let vault = new.vault.vault.clone();
    let recovery = Recovery::open(&vault, &mut new.wire, &code, "").expect("opened");
    let pin = a.account().chain.pin();
    new.trouble.lock().expect("lock").fake = Some(("/epochs", pin));
    let claimed = recovery.finish(&vault, &mut new.wire, true);
    assert!(matches!(claimed, Err(Error::Rollback)));
    assert!(matches!(new.engine.sync(), Err(Error::Off)));
    a.sync();
}

#[test]
fn recovering_into_the_same_vault_keeps_the_synced_passwords() {
    let server = Server::start();
    let (mut a, code) = server.first_device(true);
    a.vault.put(&identity("secret"));
    a.sync();
    let vault = a.vault.vault.clone();
    let recovery = Recovery::open(&vault, &mut a.wire, &code, "").expect("opened");
    let finished = recovery.finish(&vault, &mut a.wire, true);
    finished.expect("recovered");
    a.sync();
    let b = add_device(&server, &mut a);
    assert_eq!(password(&b.vault).as_deref(), Some("secret"));
}

#[test]
fn nobody_can_turn_on_syncing_of_secrets_unseen() {
    let server = Server::start();
    let (mut a, _) = server.first_device(false);
    let mut b = add_device(&server, &mut a);
    a.sync();
    b.vault.put(&host("one"));
    b.sync();
    b.submit(true, |account| {
        let roster = account.chain.roster().expect("a roster");
        let on = account.state.with_secrets(true).expect("switched");
        account
            .chain
            .propose_manifest(
                Action::Compact,
                &account.keys().expect("keys"),
                roster.recovery,
                &roster.devices,
                &on.encode().expect("encoded"),
            )
            .expect("signed")
    });
    let problem = a.sync().problem.expect("a problem");
    assert_eq!(problem.fault, Fault::Differs);
    assert!(!a.status().secrets);
}

#[test]
fn nothing_is_asked_after_the_time_is_up() {
    let server = Server::start();
    let (a, _) = server.first_device(true);
    let account = a.account();
    let mut wire = a.wire.clone();
    let mut remote = Remote {
        vault: &a.vault.vault,
        transport: &mut wire,
        context: account.context(),
        endpoint: account.endpoint.clone(),
        token: None,
        until: Some(std::time::Instant::now()),
    };
    let keys = account.keys().expect("keys");
    assert!(matches!(remote.head(&keys), Err(Error::Expired)));
    remote.until = None;
    remote.head(&keys).expect("answered");
}

#[test]
fn a_late_invitation_is_not_sent_again() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    let mut b = server.device();
    a.lose("/epochs");
    let (invited, joined) = pair_with(&mut a, &mut b, true);
    // It arrived, but the user was told that it failed.
    assert!(matches!(invited, Err(Error::Offline(_))));
    joined.expect("joined");
    a.sync();
    assert_eq!(a.status().news.len(), 1);
}

#[test]
fn an_older_snapshot_costs_no_edits() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.vault.put(&host("old"));
    a.sync();
    let mut b = add_device(&server, &mut a);
    let old = b.account().state;
    rename(&a.vault, "newer");
    a.sync();
    b.sync();
    b.submit(true, |account| {
        let roster = account.chain.roster().expect("a roster");
        account
            .chain
            .propose_manifest(
                Action::Compact,
                &account.keys().expect("keys"),
                roster.recovery,
                &roster.devices,
                &old.encode().expect("encoded"),
            )
            .expect("signed")
    });
    assert_eq!(a.sync().problem.expect("a problem").fault, Fault::Differs);
    a.engine.accept().expect("accepted");
    assert_eq!(a.labels(), ["newer"]);
    let conflicts = a.status().conflicts;
    assert_eq!(conflicts.len(), 1);
    let resolve = |shown| Status::resolve(&a.vault.vault, conflicts[0].id, shown, Choice::Mine);
    // The user can only decide about what they have seen.
    let shown = conflicts[0].print();
    rename(&a.vault, "newest");
    assert!(matches!(resolve(shown), Err(Error::Changed)));
    // Also when it is too large to be synced.
    let mut large = a.vault.one::<Host>();
    let label = std::mem::replace(
        &mut large.label,
        "x".repeat(2 * termirust_sync_protocol::records::MAX_VALUE),
    );
    a.vault.put(&large);
    let shown_large = a.status().conflicts[0].print();
    large.label.push('y');
    a.vault.put(&large);
    assert!(matches!(resolve(shown_large), Err(Error::Changed)));
    large.label = label;
    a.vault.put(&large);
    rename(&a.vault, "newer");
    resolve(shown).expect("resolved");
    a.sync();
    let mut c = add_device(&server, &mut a);
    c.sync();
    assert_eq!(c.labels(), ["newer"]);
}

#[test]
fn an_engine_forgets_the_account_before() {
    let server = Server::start();
    let (mut a, _) = server.first_device(true);
    a.submit_batch(b"nonsense");
    assert!(a.sync().problem.is_some());
    Status::turn_off(&a.vault.vault).expect("off");
    let draft = Draft::new(&server.setup_code(), true).expect("draft");
    let code = draft.recovery_code();
    draft.confirm(code, &a.vault.vault).expect("confirmed");
    a.vault.put(&host("one"));
    assert_eq!(a.sync().problem, None);
    assert!(a.account().chain.pin().sequence > 0);
}
