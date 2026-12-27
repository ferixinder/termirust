//! Syncing through the settings, against the real relay over loopback.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use termirust_sync_client::{
    Answer, Ask, Compare, Draft, Endpoint, Engine, Error, SignIn, Status, Transport, join,
};
use termirust_sync_protocol::signin::Setup;
use termirust_sync_server::{Relay, http};
use termirust_vault::{Opened, Vault};

use super::*;
use crate::sync::{Connect, Pairing, sync};

struct Service {
    address: SocketAddr,
    path: std::path::PathBuf,
    is_away: Arc<AtomicBool>,
    _runtime: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

impl Service {
    fn start() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("relay.db");
        let endpoint = Endpoint::new("https://sync.example", [7; 32]).expect("endpoint");
        drop(Relay::open(&path, endpoint).expect("created"));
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
            is_away: Arc::default(),
            _runtime: runtime,
            _dir: dir,
        }
    }

    fn setup_code(&self) -> String {
        let mut relay = Relay::reopen(&self.path).expect("opened");
        let code = relay.create_enrollment(1_000_000).expect("enrolled");
        code.encode().expect("code").as_str().to_owned()
    }

    fn connect(&self) -> Connect {
        let wire = self.wire();
        Arc::new(move || Box::new(wire.clone()))
    }

    fn wire(&self) -> Wire {
        Wire(self.address, self.is_away.clone())
    }
}

#[derive(Clone)]
struct Wire(SocketAddr, Arc<AtomicBool>);

impl Transport for Wire {
    fn meet(&mut self, _: &str) -> termirust_sync_client::Result<()> {
        Ok(())
    }

    fn connect(&mut self, _: &Endpoint) -> termirust_sync_client::Result<()> {
        Ok(())
    }

    fn send(&mut self, ask: Ask<'_>) -> termirust_sync_client::Result<Answer> {
        if self.1.load(Ordering::Relaxed) {
            return Err(Error::Offline("away".into()));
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
        let mut stream = TcpStream::connect(self.0).expect("connected");
        stream.write_all(head.as_bytes()).expect("sent");
        stream.write_all(b"\r\n").expect("sent");
        stream.write_all(ask.body).expect("sent");
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).expect("answered");
        let split = answer.windows(4).position(|w| w == b"\r\n\r\n");
        let body = answer.split_off(split.expect("a head") + 4);
        let status = std::str::from_utf8(&answer[9..12]).expect("text");
        Ok(Answer {
            status: status.parse().expect("a number"),
            retry_after: None,
            body,
        })
    }
}

/// The user of the second computer, who trusts every number.
struct Agrees(std::sync::mpsc::Sender<String>);

impl Compare for Agrees {
    fn show_invitation(&mut self, _: &str) {}

    fn matches(&mut self, digits: &str, _: Duration) -> bool {
        self.0.send(digits.to_owned()).expect("told");
        true
    }

    fn wait(&mut self) -> bool {
        std::thread::sleep(Duration::from_millis(20));
        true
    }
}

fn open_with(service: &Service, cx: &mut TestAppContext) -> Window {
    cx.executor().allow_parking();
    let dir = tempfile::tempdir().expect("temp dir");
    let settings = r#"{"disable_update_check": true}"#;
    std::fs::write(dir.path().join("settings.json"), settings).expect("settings");
    let offline: updates::Fetch = Arc::new(|| anyhow::bail!("offline"));
    let window = open_new(dir, offline, service.connect(), cx);
    // So high that nothing has to be scrolled.
    cx.simulate_window_resize(window.handle, gpui_kit::size(px(1200.), px(4000.)));
    window.act(cx, |window, cx| {
        window.dispatch_action(Box::new(workspace::OpenSettings), cx);
    });
    window
}

/// Sets up syncing with clicks, and returns the recovery code.
fn set_up(window: &Window, service: &Service, cx: &mut TestAppContext) -> String {
    window.click(("sync-way", 0usize), cx);
    window.input("not a code", cx);
    window.click("sync-submit", cx);
    assert!(window.shows("sync-error", cx));
    window.press("secondary-a", cx);
    window.input(&service.setup_code(), cx);
    window.click("sync-submit", cx);
    window.click("sync-copy", cx);
    let copied = cx.read_from_clipboard().and_then(|item| item.text());
    let code = copied.expect("a recovery code");
    // Nothing starts before the user has shown that the code is kept.
    window.click("sync-confirm", cx);
    window.wait_for("sync-error", cx);
    assert!(cx.read(|cx| sync(cx).read(cx).status.is_none()));
    window.input(&code, cx);
    window.click("sync-confirm", cx);
    window.wait("first round", cx, |cx| {
        cx.read(|cx| sync(cx).read(cx).synced.is_some())
    });
    // The password for other computers can wait.
    window.wait_for("sign-in-cancel", cx);
    window.click("sign-in-cancel", cx);
    code
}

fn labeled(label: &str) -> Host {
    Host {
        id: HostId::new(),
        label: label.into(),
        address: format!("{label}.example.org"),
        group: None,
        protocol: Protocol::Ssh,
        settings: Settings::default(),
        notes: String::new(),
        tags: Vec::new(),
    }
}

fn add_host(label: &'static str, cx: &mut TestAppContext) {
    change(cx, move |w| w.put(&labeled(label)));
}

fn vault(dir: &tempfile::TempDir) -> Vault {
    let path = dir.path().join("vault.db");
    let keys = Arc::new(MemoryKeys::default());
    match Vault::open(&path, keys).expect("opens") {
        Opened::Unlocked(vault) => vault,
        Opened::Locked(_) => panic!("locked"),
    }
}

fn devices(cx: &mut TestAppContext) -> usize {
    cx.read(|cx| {
        let status = &sync(cx).read(cx).status;
        status.as_ref().map_or(0, |status| status.devices.len())
    })
}

/// Adds a second computer with clicks.
fn add_computer(
    window: &Window,
    service: &Service,
    dir: &tempfile::TempDir,
    cx: &mut TestAppContext,
) -> Vault {
    window.click("sync-invite", cx);
    let mut code = None;
    window.wait("invitation", cx, |cx| {
        cx.read(|cx| {
            if let Some(Pairing::Code(shown)) = &sync(cx).read(cx).pairing {
                code = Some(shown.clone());
            }
        });
        code.is_some()
    });
    let other = vault(dir);
    let (tell, told) = std::sync::mpsc::channel();
    let joining = std::thread::spawn({
        let (other, mut wire) = (other.clone(), service.wire());
        let code = code.expect("a code");
        move || join(&other, &mut wire, &code, &mut Agrees(tell))
    });
    window.wait_for("sync-same", cx);
    let digits = told.recv_timeout(Duration::from_secs(20)).expect("digits");
    cx.read(|cx| {
        let sync = sync(cx).read(cx);
        assert!(matches!(&sync.pairing, Some(Pairing::Digits(mine)) if *mine == digits));
    });
    window.click("sync-same", cx);
    joining.join().expect("no panic").expect("joined");
    window.wait("second computer", cx, |cx| devices(cx) == 2);
    other
}

#[gpui_kit::test]
fn a_removed_computer_loses_the_synced_hosts(cx: &mut TestAppContext) {
    let service = Service::start();
    let window = open_with(&service, cx);
    add_host("first", cx);
    set_up(&window, &service, cx);
    let dir = tempfile::tempdir().expect("temp dir");
    let other = add_computer(&window, &service, &dir, cx);
    let mut engine = Engine::new(other.clone(), service.wire(), "laptop");
    engine.sync().expect("synced");
    let status = Status::read(&other).expect("read").expect("on");
    let app = status.devices.iter().find(|device| !device.is_this);
    engine
        .remove(vec![app.expect("the app").id])
        .expect("removed");

    window.click("sync-now", cx);
    window.wait_for_way(cx);
    window.wait("empty list", cx, |cx| {
        cx.read(|cx| data(cx).hosts.is_empty())
    });
    // It says why.
    assert!(window.shows("sync-error", cx));
    cx.read(|cx| assert!(matches!(sync(cx).read(cx).error, Some(Error::Left))));
    assert_eq!(other.list::<Host>().expect("read").len(), 1);
}

#[gpui_kit::test]
fn a_second_computer_is_added_and_removed_in_the_settings(cx: &mut TestAppContext) {
    let service = Service::start();
    let window = open_with(&service, cx);
    add_host("first", cx);
    set_up(&window, &service, cx);
    let dir = tempfile::tempdir().expect("temp dir");
    let other = add_computer(&window, &service, &dir, cx);

    // What the other one writes shows up here without a click on anything but "now".
    let mut engine = Engine::new(other.clone(), service.wire(), "laptop");
    engine.sync().expect("synced");
    let second = labeled("second");
    other.write(|w| w.put(&second)).expect("written");
    engine.sync().expect("synced");
    window.click("sync-now", cx);
    window.wait("host", cx, |cx| cx.read(|cx| data(cx).hosts.len()) == 2);

    // A change here goes out by itself after a moment.
    add_host("third", cx);
    cx.executor().advance_clock(Duration::from_secs(3));
    cx.run_until_parked();
    window.wait("other computer", cx, |_| {
        engine.sync().expect("synced");
        other.list::<Host>().expect("read").len() == 3
    });

    let index = cx.read(|cx| {
        let sync = sync(cx).read(cx);
        let status = sync.status.as_ref().expect("on");
        status.devices.iter().position(|device| !device.is_this)
    });
    window.click(("sync-remove", index.expect("the other")), cx);
    window.click("ok", cx);
    window.wait("removal", cx, |cx| devices(cx) == 1);
    assert!(matches!(engine.sync(), Err(Error::Left)));
    assert!(other.list::<Host>().expect("read").is_empty());

    window.click("sync-off", cx);
    window.click("ok", cx);
    window.wait_for_way(cx);
    cx.read(|cx| assert_eq!(data(cx).hosts.len(), 3));
    std::thread::sleep(Duration::from_millis(100));
    cx.run_until_parked();
    assert!(cx.read(|cx| sync(cx).read(cx).status.is_none()));
}

impl Window {
    fn wait_for_way(&self, cx: &mut TestAppContext) {
        self.wait("the way in", cx, |cx| {
            let mut shown = false;
            self.act(cx, |window, _| {
                shown = window.try_find(("sync-way", 0usize)).is_some();
            });
            shown
        });
    }
}

#[gpui_kit::test]
fn the_recovery_code_restores_in_the_settings(cx: &mut TestAppContext) {
    let service = Service::start();
    let window = open_with(&service, cx);
    add_host("first", cx);
    let code = set_up(&window, &service, cx);
    cx.executor().advance_clock(Duration::from_secs(3));
    window.click("sync-off", cx);
    window.click("ok", cx);
    window.wait_for_way(cx);
    let id = cx.read(|cx| data(cx).hosts[0].id);
    change(cx, move |w| w.delete::<Host>(id.uuid()));

    window.click(("sync-way", 2usize), cx);
    window.input(&code, cx);
    window.click("sync-submit", cx);
    window.wait_for("sync-restore", cx);
    cx.read(|cx| {
        let found = sync(cx).read(cx).found.expect("found");
        assert_eq!((found.records, found.fault), (Some(1), None));
        assert!(data(cx).hosts.is_empty());
    });
    // Without the server the user can try again.
    service.is_away.store(true, Ordering::Relaxed);
    window.click("sync-restore", cx);
    window.wait_for("sync-error", cx);
    assert!(cx.read(|cx| data(cx).hosts.is_empty()));
    service.is_away.store(false, Ordering::Relaxed);
    window.click("sync-restore", cx);
    window.wait("host", cx, |cx| cx.read(|cx| data(cx).hosts.len()) == 1);
    window.wait("status", cx, |cx| {
        cx.read(|cx| sync(cx).read(cx).status.is_some())
    });
}

const PASSWORD: &str = "violet kettle ocean drum";

fn sign_in(service: &Service, vault: &Vault, password: &str) -> Result<(), Error> {
    let mut wire = service.wire();
    let opened = SignIn::open(vault, &mut wire, "sync.example", "ferit", password)?;
    opened.finish(vault, &mut wire)
}

fn user_name(cx: &mut TestAppContext) -> Option<String> {
    cx.read(|cx| {
        let status = sync(cx).read(cx).status.as_ref();
        status?.signin.as_ref()?.name.clone()
    })
}

#[gpui_kit::test]
fn a_password_is_set_changed_and_turned_off_in_the_settings(cx: &mut TestAppContext) {
    let service = Service::start();
    let window = open_with(&service, cx);
    add_host("first", cx);
    set_up(&window, &service, cx);
    window.click("password-set", cx);
    window.input("Ferit", cx);
    window.press("tab", cx);
    window.input("password1234", cx);
    window.click("sign-in-submit", cx);
    assert!(window.shows("sign-in-error", cx));
    window.click("sign-in-suggest", cx);
    // Another one than the shown one would be lost.
    window.click("sign-in-suggest", cx);
    assert!(window.shows("sign-in-copy", cx));
    window.input("x", cx);
    assert!(!window.shows("sign-in-copy", cx));
    window.click("sign-in-suggest", cx);
    window.click("sign-in-copy", cx);
    let copied = cx.read_from_clipboard().and_then(|item| item.text());
    let password = copied.expect("a password");
    window.click("sign-in-submit", cx);
    window.wait("password", cx, |cx| {
        user_name(cx).as_deref() == Some("ferit")
    });
    window.wait_for("password-off", cx);

    let dir = tempfile::tempdir().expect("temp dir");
    let other = vault(&dir);
    sign_in(&service, &other, &password).expect("signed in");
    assert_eq!(other.list::<Host>().expect("read").len(), 1);
    window.click("sync-now", cx);
    window.wait("second computer", cx, |cx| devices(cx) == 3);
    let mut engine = Engine::new(other.clone(), service.wire(), "laptop");
    engine.sync().expect("synced");
    window.click("sync-now", cx);
    let index = |cx: &mut TestAppContext| {
        cx.read(|cx| {
            let status = sync(cx).read(cx).status.as_ref()?;
            let mut devices = status.devices.iter();
            devices.position(|device| device.name == "laptop")
        })
    };
    window.wait("name", cx, |cx| index(cx).is_some());

    // Whoever goes may know the password, so there is a new one.
    let index = index(cx).expect("listed");
    service.is_away.store(true, Ordering::Relaxed);
    window.click(("sync-remove", index), cx);
    window.click("ok", cx);
    window.wait_for("sync-error", cx);
    assert!(!window.shows("sign-in-submit", cx));
    service.is_away.store(false, Ordering::Relaxed);
    window.click("sync-now", cx);
    window.wait_for("sign-in-submit", cx);
    window.wait("removal", cx, |cx| devices(cx) == 2);
    window.input(PASSWORD, cx);
    window.press("enter", cx);
    window.wait_for("password-off", cx);
    assert!(matches!(engine.sync(), Err(Error::Left)));
    let old = sign_in(&service, &other, &password);
    assert!(matches!(old, Err(Error::WrongPassword)));

    window.click("password-off", cx);
    window.click("ok", cx);
    window.wait("nothing left", cx, |cx| devices(cx) == 1);
    let old = sign_in(&service, &other, PASSWORD);
    assert!(matches!(old, Err(Error::WrongPassword)));
}

#[gpui_kit::test]
fn a_first_start_takes_everything_from_the_server(cx: &mut TestAppContext) {
    let service = Service::start();
    let other_dir = tempfile::tempdir().expect("temp dir");
    let other = vault(&other_dir);
    other.write(|w| w.put(&labeled("first"))).expect("written");
    let draft = Draft::new(&service.setup_code(), true).expect("draft");
    let code = draft.recovery_code().to_owned();
    draft.confirm(&code, &other).expect("confirmed");
    let mut engine = Engine::new(other, service.wire(), "desktop");
    engine.set_password("ferit", PASSWORD).expect("set");

    cx.executor().allow_parking();
    let dir = tempfile::tempdir().expect("temp dir");
    let offline: updates::Fetch = Arc::new(|| anyhow::bail!("offline"));
    let window = open_new(dir, offline, service.connect(), cx);
    cx.simulate_window_resize(window.handle, gpui_kit::size(px(1200.), px(4000.)));
    window.wait_for("setup-server", cx);
    window.click("setup-server", cx);
    window.input("sync.example", cx);
    window.press("tab", cx);
    window.input("ferit", cx);
    window.press("tab", cx);
    window.input("not the right one", cx);
    window.press("enter", cx);
    window.wait_for("sign-in-error", cx);
    cx.read(|cx| {
        let error = &sync(cx).read(cx).error;
        assert!(matches!(error, Some(Error::WrongPassword)));
    });
    window.press("secondary-a", cx);
    window.input(PASSWORD, cx);
    window.press("enter", cx);
    window.wait("host", cx, |cx| cx.read(|cx| data(cx).hosts.len()) == 1);
    window.wait("form to go", cx, |cx| !window.shows("sign-in-submit", cx));
    assert!(!window.shows("setup-server", cx));
    window.click("setup-done", cx);
    window.wait("start", cx, |cx| !window.shows("setup-done", cx));
}

#[gpui_kit::test]
fn hosts_are_kept_here_and_synced_with_the_menu(cx: &mut TestAppContext) {
    let service = Service::start();
    let window = open_with(&service, cx);
    add_host("first", cx);
    set_up(&window, &service, cx);
    let dir = tempfile::tempdir().expect("temp dir");
    let other = add_computer(&window, &service, &dir, cx);
    let mut engine = Engine::new(other.clone(), service.wire(), "laptop");
    let mut hosts_there = |count: usize, cx: &mut TestAppContext| {
        cx.executor().advance_clock(Duration::from_secs(3));
        window.wait("other computer", cx, |_| {
            engine.sync().expect("synced");
            other.list::<Host>().expect("read").len() == count
        });
    };
    hosts_there(1, cx);
    let here = |cx: &mut TestAppContext| {
        cx.read(|cx| {
            let status = sync(cx).read(cx).status.as_ref();
            status.map_or(0, |status| status.here.len())
        })
    };
    // Connect, files, edit, only here.
    let choose = |cx: &mut TestAppContext| {
        window.act(cx, |window, cx| window.right_click(("row", 0usize), cx));
        for key in ["down", "down", "down", "down", "enter"] {
            window.press(key, cx);
        }
    };
    choose(cx);
    assert_eq!(here(cx), 0);
    window.click("ok", cx);
    window.wait("mark", cx, |cx| here(cx) == 1);
    hosts_there(0, cx);
    cx.read(|cx| assert_eq!(data(cx).hosts.len(), 1));

    // The same place in the menu syncs it again.
    choose(cx);
    window.wait("no mark", cx, |cx| here(cx) == 0);
    hosts_there(1, cx);

    // New ones wait until they are chosen, or until all are.
    window.click(("sync-scope", 1usize), cx);
    window.wait("choice", cx, |cx| {
        cx.read(|cx| sync(cx).read(cx).status.as_ref().is_some_and(|s| s.picked))
    });
    add_host("second", cx);
    cx.executor().advance_clock(Duration::from_secs(3));
    window.wait("mark", cx, |cx| here(cx) == 1);
    hosts_there(1, cx);
    window.click(("sync-scope", 0usize), cx);
    window.click("ok", cx);
    window.wait("no mark", cx, |cx| here(cx) == 0);
    hosts_there(2, cx);
}

#[gpui_kit::test]
fn a_new_computer_can_keep_its_hosts_to_itself(cx: &mut TestAppContext) {
    let service = Service::start();
    let other_dir = tempfile::tempdir().expect("temp dir");
    let other = vault(&other_dir);
    other.write(|w| w.put(&labeled("there"))).expect("written");
    let draft = Draft::new(&service.setup_code(), true).expect("draft");
    let code = draft.recovery_code().to_owned();
    draft.confirm(&code, &other).expect("confirmed");
    let mut engine = Engine::new(other.clone(), service.wire(), "desktop");
    engine.set_password("ferit", PASSWORD).expect("set");

    let window = open_with(&service, cx);
    add_host("mine", cx);
    window.click("sync-sign-in", cx);
    window.input("sync.example", cx);
    window.press("tab", cx);
    window.input("ferit", cx);
    window.press("tab", cx);
    window.input(PASSWORD, cx);
    window.click(("sync-scope", 1usize), cx);
    window.click("sign-in-submit", cx);
    window.wait("hosts", cx, |cx| cx.read(|cx| data(cx).hosts.len()) == 2);
    window.wait("mark", cx, |cx| {
        cx.read(|cx| {
            let status = sync(cx).read(cx).status.as_ref();
            status.is_some_and(|status| status.here.len() == 1)
        })
    });
    window.click("sync-now", cx);
    window.wait("round", cx, |cx| {
        cx.read(|cx| sync(cx).read(cx).synced.is_some())
    });
    engine.sync().expect("synced");
    assert_eq!(other.list::<Host>().expect("read").len(), 1);
}
