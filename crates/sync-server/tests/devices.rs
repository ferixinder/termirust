//! Two computers and the real program, over the real TLS connection.
use std::{
    collections::HashMap,
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, Sender, channel},
    },
    thread,
    time::Duration,
};

use tempfile::TempDir;
use termirust_sync_client::{
    Choice, Compare, Draft, Engine, Error, Https, Recovery, Report, Result, SignIn, Status,
    generate_password, join,
};
use termirust_vault::{
    DeviceKeys, Host, HostId, Identity, IdentityId, Opened, Protocol, Secret, Settings, Vault,
};
use zeroize::Zeroizing;

struct Program {
    dir: TempDir,
    port: u16,
    child: Option<Child>,
}

impl Drop for Program {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Program {
    fn start() -> Self {
        let free = TcpListener::bind("127.0.0.1:0").expect("bound");
        let port = free.local_addr().expect("address").port();
        drop(free);
        let dir = tempfile::tempdir().expect("temp dir");
        let mut program = Self {
            dir,
            port,
            child: None,
        };
        program.serve();
        program
    }

    fn data(&self) -> std::path::PathBuf {
        self.dir.path().join("data")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_termirust-sync"));
        let address = format!("127.0.0.1:{}", self.port);
        command
            .args(args)
            .env("TERMIRUST_SYNC_DATA", self.data())
            .env("TERMIRUST_SYNC_ORIGIN", format!("https://{address}"))
            .env("TERMIRUST_SYNC_LISTEN", address);
        command
    }

    fn run(&self, args: &[&str]) -> String {
        let output = self.command(args).output().expect("started");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {error}");
        String::from_utf8(output.stdout)
            .expect("text")
            .trim()
            .into()
    }

    fn serve(&mut self) {
        let mut command = self.command(&["serve"]);
        self.child = Some(command.stdout(Stdio::null()).spawn().expect("started"));
        for _ in 0..200 {
            let mut health = self.command(&["health"]);
            if health
                .stderr(Stdio::null())
                .status()
                .expect("ran")
                .success()
            {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("the server does not answer");
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Default)]
struct MemoryKeys(Mutex<HashMap<String, Vec<u8>>>);

impl DeviceKeys for MemoryKeys {
    fn load(&self, name: &str) -> termirust_vault::Result<Option<Zeroizing<Vec<u8>>>> {
        let keys = self.0.lock().expect("lock");
        Ok(keys.get(name).cloned().map(Zeroizing::new))
    }
    fn save(&self, name: &str, key: &[u8]) -> termirust_vault::Result<()> {
        let mut keys = self.0.lock().expect("lock");
        keys.insert(name.into(), key.into());
        Ok(())
    }
    fn delete(&self, name: &str) -> termirust_vault::Result<()> {
        self.0.lock().expect("lock").remove(name);
        Ok(())
    }
}

struct Computer {
    vault: Vault,
    engine: Engine<Https>,
    _dir: TempDir,
}

/// The server allows only so many logins a minute, and says how long to wait.
fn patient<T>(mut ask: impl FnMut() -> Result<T>) -> Result<T> {
    for _ in 0..5 {
        match ask() {
            Err(Error::Busy { wait }) => thread::sleep(Duration::from_secs(u64::from(wait) + 1)),
            answer => return answer,
        }
    }
    ask()
}

impl Computer {
    fn new(name: &str) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let keys = Arc::new(MemoryKeys::default());
        let Opened::Unlocked(vault) = Vault::open(&dir.path().join("vault.db"), keys).expect("new")
        else {
            panic!("locked")
        };
        Self {
            engine: Engine::new(vault.clone(), Https::default(), name),
            vault,
            _dir: dir,
        }
    }

    fn sync(&mut self) -> Report {
        let report = patient(|| self.engine.sync()).expect("synced");
        assert!(report.problem.is_none());
        report
    }

    fn status(&self) -> Status {
        Status::read(&self.vault).expect("read").expect("on")
    }

    fn hosts(&self) -> Vec<Host> {
        let mut hosts = self.vault.list::<Host>().expect("read");
        hosts.sort_by(|a, b| a.label.cmp(&b.label));
        hosts
    }

    fn labels(&self) -> Vec<String> {
        self.hosts().into_iter().map(|host| host.label).collect()
    }

    fn rename(&self, old: &str, new: &str) {
        let mut hosts = self.hosts().into_iter();
        let mut host = hosts.find(|host| host.label == old).expect("the host");
        host.label = new.into();
        self.vault.write(|w| w.put(&host)).expect("written");
    }

    fn password(&self) -> Option<String> {
        let logins = self.vault.list::<Identity>().expect("read");
        let password = logins.first()?.password.as_ref()?;
        Some(password.expose().to_owned())
    }

    fn add(&self, label: &str, login: Option<IdentityId>) {
        let host = Host {
            id: HostId::new(),
            label: label.into(),
            address: format!("{label}.example.org"),
            group: None,
            protocol: Protocol::Ssh,
            settings: Settings {
                identity: login,
                ..Settings::default()
            },
            notes: String::new(),
            tags: Vec::new(),
        };
        self.vault.write(|w| w.put(&host)).expect("written");
    }
}

/// Compares the digits of both screens.
struct User {
    invitation: Option<Sender<String>>,
    mine: Sender<String>,
    theirs: Receiver<String>,
}

impl Compare for User {
    fn show_invitation(&mut self, code: &str) {
        let shown = self.invitation.as_ref().expect("the old computer");
        shown.send(code.to_owned()).expect("shown");
    }
    fn matches(&mut self, digits: &str, _: Duration) -> bool {
        self.mine.send(digits.to_owned()).expect("told");
        let theirs = self.theirs.recv_timeout(Duration::from_secs(60));
        theirs.expect("told") == digits
    }
    fn wait(&mut self) -> bool {
        // As slow as the app, because of the limits.
        thread::sleep(Duration::from_secs(4));
        true
    }
}

fn pair(old: &mut Computer, new: &mut Computer) {
    let (invitation, code) = channel();
    let (to_new, from_old) = channel();
    let (to_old, from_new) = channel();
    thread::scope(|scope| {
        let inviting = scope.spawn(|| {
            old.engine.invite(&mut User {
                invitation: Some(invitation),
                mine: to_new,
                theirs: from_new,
            })
        });
        let code = code.recv_timeout(Duration::from_secs(30)).expect("a code");
        let mut user = User {
            invitation: None,
            mine: to_old,
            theirs: from_old,
        };
        join(&new.vault, &mut Https::default(), &code, &mut user).expect("joined");
        inviting.join().expect("no panic").expect("invited");
    });
}

#[test]
fn a_password_is_all_that_a_new_computer_needs() {
    let mut server = Program::start();
    let mut first = Computer::new("desktop");
    let login = Identity {
        id: IdentityId::new(),
        label: "admin".into(),
        username: "root".into(),
        password: Some(Secret::new("correct horse battery")),
        key: None,
    };
    first.vault.write(|w| w.put(&login)).expect("written");
    first.add("alpha", Some(login.id));
    let draft = Draft::new(&server.run(&["enroll"]), true).expect("a setup code");
    let recovery = draft.recovery_code().to_owned();
    draft.confirm(&recovery, &first.vault).expect("confirmed");
    first.sync();
    let password = generate_password().expect("random");
    patient(|| first.engine.set_password("ferit", &password)).expect("set");

    // The server restarts in between, and nobody has ever seen its certificate.
    server.stop();
    server.serve();
    let address = format!("127.0.0.1:{}", server.port);
    let mut second = Computer::new("laptop");
    let mut https = Https::default();
    let mut open = |password: &str| {
        patient(|| SignIn::open(&second.vault, &mut https, &address, "Ferit", password))
    };
    let wrong = open("not the right password");
    assert!(matches!(wrong.err(), Some(Error::WrongPassword)));
    let opened = open(&password).expect("opened");
    assert!(!opened.is_elsewhere());
    patient(|| opened.finish(&second.vault, &mut https)).expect("signed in");
    second.sync();
    assert_eq!(second.labels(), ["alpha"]);
    assert_eq!(second.password().as_deref(), Some("correct horse battery"));
    second.add("beta", None);
    second.sync();
    first.sync();
    assert_eq!(first.labels(), ["alpha", "beta"]);
    for text in [password.as_str(), "correct horse battery", "alpha"] {
        assert!(!contains(&server.data(), text.as_bytes()), "{text}");
    }
}

fn contains(dir: &Path, text: &[u8]) -> bool {
    let files = std::fs::read_dir(dir).expect("listed");
    files.map(|file| file.expect("listed").path()).any(|path| {
        let bytes = std::fs::read(path).unwrap_or_default();
        bytes.windows(text.len()).any(|part| part == text)
    })
}

#[test]
fn two_computers_share_a_vault_from_setup_to_recovery() {
    let mut server = Program::start();
    let mut first = Computer::new("desktop");
    let login = Identity {
        id: IdentityId::new(),
        label: "admin".into(),
        username: "root".into(),
        password: Some(Secret::new("correct horse battery")),
        key: None,
    };
    let id = login.id;
    first.vault.write(|w| w.put(&login)).expect("written");
    first.add("alpha", Some(id));
    let draft = Draft::new(&server.run(&["enroll"]), true).expect("a setup code");
    let recovery = draft.recovery_code().to_owned();
    draft.confirm(&recovery, &first.vault).expect("confirmed");
    first.sync();

    let mut second = Computer::new("laptop");
    pair(&mut first, &mut second);
    second.sync();
    assert_eq!(second.labels(), ["alpha"]);
    assert_eq!(second.password().as_deref(), Some("correct horse battery"));
    assert_eq!(second.status().devices.len(), 2);

    // Both ways, and while the server is away.
    second.add("beta", None);
    second.sync();
    first.sync();
    assert_eq!(first.labels(), ["alpha", "beta"]);
    server.stop();
    first.rename("alpha", "alpha from desktop");
    second.rename("alpha", "alpha from laptop");
    second.add("gamma", None);
    assert!(matches!(first.engine.sync(), Err(Error::Offline(_))));
    server.serve();
    first.sync();
    second.sync();
    let conflicts = second.status().conflicts;
    assert_eq!(conflicts.len(), 1);
    let shown = conflicts[0].print();
    Status::resolve(&second.vault, conflicts[0].id, shown, Choice::Mine).expect("resolved");
    second.sync();
    first.sync();
    assert_eq!(first.labels(), ["alpha from laptop", "beta", "gamma"]);
    assert_eq!(first.labels(), second.labels());

    // Nothing of it can be read on the server. The computers have told it only their names.
    for text in [
        "correct horse battery",
        "alpha",
        "example.org",
        "from laptop",
    ] {
        assert!(!contains(&server.data(), text.as_bytes()), "{text}");
    }

    // The server moves with a backup, and its key is replaced.
    let copy = server.dir.path().join("copy");
    server.run(&["backup", &copy.display().to_string()]);
    server.stop();
    std::fs::remove_dir_all(server.data()).expect("deleted");
    std::fs::rename(&copy, server.data()).expect("restored");
    server.serve();
    first.sync();
    let code = server.run(&["endpoint", "--new-key"]);
    server.stop();
    server.serve();
    assert!(matches!(first.engine.sync(), Err(Error::Offline(_))));
    for computer in [&mut first, &mut second] {
        patient(|| computer.engine.change_endpoint(&code)).expect("changed");
        computer.sync();
    }

    // A lost laptop learns nothing more.
    let devices = first.status().devices;
    let lost: Vec<_> = devices.iter().filter(|device| !device.is_this).collect();
    assert_eq!(lost.len(), 1);
    patient(|| first.engine.remove(vec![lost[0].id])).expect("removed");
    first.add("delta", None);
    first.sync();
    assert!(matches!(patient(|| second.engine.sync()), Err(Error::Left)));
    assert!(second.labels().is_empty());

    // All computers are gone. The code on paper still names the old key.
    let expected = first.labels();
    drop(first);
    let mut third = Computer::new("replacement");
    let open = |address: &str| {
        patient(|| Recovery::open(&third.vault, &mut Https::default(), &recovery, address))
    };
    assert!(matches!(open("").err(), Some(Error::Offline(_))));
    let other = Program::start().run(&["endpoint"]);
    assert!(matches!(open(&other).err(), Some(Error::WrongCode)));
    let found = open(&server.run(&["endpoint"]));
    let found = found.expect("opened");
    assert_eq!(found.records(), Some(expected.len() + 1));
    patient(|| found.finish(&third.vault, &mut Https::default(), true)).expect("restored");
    third.sync();
    assert_eq!(third.labels(), expected);
    assert_eq!(third.password().as_deref(), Some("correct horse battery"));
}
