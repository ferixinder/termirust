//! Uses the whole window without a screen.

mod server;
mod sync;

use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui_kit::component::WindowExt as _;
use gpui_kit::test::{ClickOptions, TestEventExt as _, TestWindowExt as _};
use gpui_kit::{
    AnyWindowHandle, App, AppContext as _, ClipboardItem, ElementId, Entity, Modifiers,
    MouseButton, TestAppContext, WindowOptions, point, px,
};
use termirust_files::Policy;
use termirust_sync_client::{Answer, Ask, Endpoint, Error, Transport};
use termirust_vault::{
    DeviceKeys, Forward, ForwardId, ForwardKind, Group, GroupId, Host, HostId, Identity,
    IdentityId, KnownHost, KnownHostId, Protocol, Result, Secret, SessionLog, Settings, Snippet,
    SnippetId, WorkspaceTemplate, Writer,
};
use zeroize::Zeroizing;

use crate::deletion;
use crate::editor::Item;
use crate::explorer::Section;
use crate::files_view::FilesView;
use crate::pane::Source;
use crate::store::{State, data, store};
use crate::tests::server::{Echo, Server};
use crate::workspace::Workspace;
use crate::{i18n, settings, shortcuts, store, theme, tunnels, updates, workspace};

#[derive(Default)]
struct MemoryKeys(Mutex<HashMap<String, Vec<u8>>>);

impl DeviceKeys for MemoryKeys {
    fn load(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let keys = self.0.lock().expect("lock");
        Ok(keys.get(name).cloned().map(Zeroizing::new))
    }
    fn save(&self, name: &str, key: &[u8]) -> Result<()> {
        let mut keys = self.0.lock().expect("lock");
        keys.insert(name.into(), key.into());
        Ok(())
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.lock().expect("lock").remove(name);
        Ok(())
    }
}

struct Offline;

impl Transport for Offline {
    fn meet(&mut self, _: &str) -> termirust_sync_client::Result<()> {
        Err(Error::Offline("no network".into()))
    }

    fn connect(&mut self, _: &Endpoint) -> termirust_sync_client::Result<()> {
        Err(Error::Offline("no network".into()))
    }

    fn send(&mut self, _: Ask<'_>) -> termirust_sync_client::Result<Answer> {
        Err(Error::Offline("no network".into()))
    }
}

struct Window {
    handle: AnyWindowHandle,
    workspace: Entity<Workspace>,
    dir: tempfile::TempDir,
}

/// No new versions, and no program that could be replaced.
fn offline() -> updates::Source {
    updates::Source {
        fetch: Arc::new(|_, _| anyhow::bail!("offline")),
        key: String::new(),
        program: None,
    }
}

fn open(cx: &mut TestAppContext) -> Window {
    let dir = tempfile::tempdir().expect("temp dir");
    // The check runs on a thread of its own, which most tests do not allow.
    let settings = r#"{"disable_update_check": true}"#;
    std::fs::write(dir.path().join("settings.json"), settings).expect("settings");
    open_in(dir, offline(), cx)
}

fn open_in(dir: tempfile::TempDir, newest: updates::Source, cx: &mut TestAppContext) -> Window {
    let settings = dir.path().join("settings.json");
    if !settings.exists() {
        // Otherwise it is the first start.
        std::fs::write(settings, "{}").expect("settings");
    }
    open_new(dir, newest, Arc::new(|| Box::new(Offline)), cx)
}

fn open_new(
    dir: tempfile::TempDir,
    newest: updates::Source,
    connect: crate::sync::Connect,
    cx: &mut TestAppContext,
) -> Window {
    let path = dir.path().to_owned();
    let created = Arc::new(Mutex::new(None));
    let slot = created.clone();
    cx.update(|cx| {
        gpui_kit::init(cx);
        settings::init(Some(path), cx);
        i18n::init(cx);
        theme::init(cx);
        store::init(Arc::new(MemoryKeys::default()), cx);
        crate::sync::init(connect, cx);
        tunnels::init(cx);
        shortcuts::init(cx);
        updates::init(newest, cx);
        gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
            let workspace = cx.new(|cx| Workspace::new(window, cx));
            *slot.lock().expect("lock") = Some(workspace.clone());
            workspace
        })
        .detach();
    });
    cx.run_until_parked();
    let handle = cx.update(|cx| cx.windows()[0]);
    let workspace = created.lock().expect("lock").take().expect("workspace");
    Window {
        handle,
        workspace,
        dir,
    }
}

impl Window {
    fn click(&self, id: impl Into<ElementId>, cx: &mut TestAppContext) {
        self.act(cx, |window, cx| window.click(id, cx));
    }

    fn input(&self, text: &str, cx: &mut TestAppContext) {
        self.act(cx, |window, cx| window.input(text, cx));
    }

    fn act(&self, cx: &mut TestAppContext, action: impl FnOnce(&mut gpui_kit::Window, &mut App)) {
        self.handle
            .update(cx, |_, window, cx| {
                window.render_frame(cx);
                action(window, cx);
            })
            .expect("window is open");
        cx.run_until_parked();
    }

    fn press(&self, key: &str, cx: &mut TestAppContext) {
        self.act(cx, |window, cx| window.press(key, cx));
    }

    fn connect(&self, host: HostId, cx: &mut TestAppContext) {
        let workspace = self.workspace.clone();
        self.act(cx, |window, cx| {
            workspace.update(cx, |this, cx| this.connect(host, window, cx));
        });
    }

    fn tabs(&self, cx: &TestAppContext) -> usize {
        cx.read(|cx| self.workspace.read(cx).tab_count())
    }

    fn tab_ids(&self, cx: &TestAppContext) -> Vec<usize> {
        cx.read(|cx| self.workspace.read(cx).tab_ids())
    }

    /// The network runs outside of the test's executor.
    fn wait(
        &self,
        what: &str,
        cx: &mut TestAppContext,
        mut done: impl FnMut(&mut TestAppContext) -> bool,
    ) {
        let start = Instant::now();
        while !done(cx) {
            assert!(start.elapsed() < Duration::from_secs(15), "no {what}");
            std::thread::sleep(Duration::from_millis(10));
            cx.run_until_parked();
        }
    }

    fn wait_for(&self, id: &'static str, cx: &mut TestAppContext) {
        self.wait(id, cx, |cx| self.shows(id, cx));
    }

    fn wait_for_shells(&self, count: usize, cx: &mut TestAppContext) {
        self.wait("shell", cx, |cx| {
            cx.read(|cx| self.workspace.read(cx).shell_count(cx)) == count
        });
    }

    fn shows(&self, id: &'static str, cx: &mut TestAppContext) -> bool {
        let mut shown = false;
        self.act(cx, |window, _| shown = window.try_find(id).is_some());
        shown
    }
}

#[gpui_kit::test]
fn locking_discards_a_pending_key(cx: &mut TestAppContext) {
    let window = open(cx);
    cx.update(|cx| {
        store(cx)
            .update(cx, |s, cx| s.set_password(Some(Secret::new("p")), cx))
            .detach()
    });
    cx.run_until_parked();
    let (send, receive) = async_channel::bounded(1);
    let editor = window
        .handle
        .update(cx, |_, window, cx| {
            cx.new(|cx| {
                let mut editor = crate::credential_editors::KeyEditor::new(None, window, cx);
                editor.generate = true;
                let task = cx.background_spawn(async move { receive.recv().await.ok() });
                editor.await_generation(task, cx);
                editor
            })
        })
        .expect("window");
    cx.run_until_parked();
    cx.update(|cx| store(cx).update(cx, |s, cx| s.lock(cx)).detach());
    cx.run_until_parked();
    assert!(window.shows("unlock", cx));
    window.input("p", cx);
    window.click("unlock", cx);
    let _ = send.try_send((
        Secret::default(),
        Secret::default(),
        "late".into(),
        Default::default(),
    ));
    cx.run_until_parked();
    cx.read(|cx| {
        assert!(editor.read(cx).generate);
        assert!(data(cx).keys.is_empty());
    });
}

#[gpui_kit::test]
fn a_key_is_not_sent_after_the_host_or_key_changed(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let shown = Server::configured(0, Echo::Install);
    let other = Server::configured(0, Echo::Install);
    let window = open(cx);
    let host = known_host(&shown, cx, |_| {});
    window.act(cx, |w, cx| {
        window.workspace.update(cx, |this, cx| {
            this.create(crate::explorer::New::Generate, w, cx)
        })
    });
    window.input("work key", cx);
    window.click("generate-key", cx);
    window.click("install-key", cx);
    // As if another computer had synced this.
    let mut moved = cx.read(|cx| data(cx).host(host).expect("host").clone());
    let before = moved.clone();
    moved.settings.port = Some(other.port);
    change(cx, move |w| w.put(&moved));
    window.click("send-key", cx);
    assert!(window.shows("cancel-install", cx));
    assert!(!window.shows("send-key", cx));

    window.click("cancel-install", cx);
    change(cx, move |w| w.put(&before));
    window.click("install-key", cx);
    let mut key = cx.read(|cx| data(cx).keys[0].clone());
    key.private = Secret::new("another key");
    change(cx, move |w| w.put(&key));
    window.click("send-key", cx);
    assert!(!window.shows("send-key", cx));
    assert!(shown.typed().is_empty() && other.typed().is_empty());
}

#[gpui_kit::test]
fn generate_key_from_credentials(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::configured(0, Echo::Install);
    let window = open(cx);
    let host = known_host(&server, cx, |_| {});
    window.act(cx, |w, cx| {
        window.workspace.update(cx, |this, cx| {
            this.create(crate::explorer::New::Generate, w, cx)
        })
    });
    window.input("work key", cx);
    window.click("generate-key", cx);
    cx.read(|cx| {
        let key = &data(cx).keys[0];
        assert_eq!(key.label, "work key");
        assert!(key.public.starts_with("ssh-ed25519 "));
        assert!(key.public.ends_with(" work key"));
        assert!(key.passphrase.is_none());
    });
    assert!(window.shows("copy-public", cx));
    window.click("install-key", cx);
    window.click("send-key", cx);
    window.wait_for("use-key", cx);
    assert!(server.typed().ends_with("verified"));
    assert!(!server.typed().contains("PRIVATE KEY"));
    cx.read(|cx| assert_eq!(data(cx).identities.len(), 1));
    window.click("use-key", cx);
    cx.read(|cx| {
        let all = data(cx);
        assert_eq!(all.identities.len(), 2);
        assert!(all.identities.iter().any(|i| i.password.is_some()));
        assert_eq!(
            all.login(all.host(host).expect("host")).key,
            Some(all.keys[0].id)
        );
    });
}

#[gpui_kit::test]
fn new_hosts_are_saved_and_listed(cx: &mut TestAppContext) {
    let window = open(cx);
    window.click("start-host", cx);
    // Nothing is stored without an address.
    window.click("save", cx);
    cx.read(|cx| assert!(data(cx).hosts.is_empty()));
    window.input("db.example.org", cx);
    window.click("save", cx);
    cx.read(|cx| {
        let hosts = &data(cx).hosts;
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].address, "db.example.org");
        // Without a login there is no reason to store an empty one.
        assert!(data(cx).identities.is_empty());
    });
}

#[gpui_kit::test]
fn an_open_form_does_not_undo_a_change_from_elsewhere(cx: &mut TestAppContext) {
    let window = open(cx);
    window.click("start-host", cx);
    window.input("db.example.org", cx);
    window.click("save", cx);
    window.input("2", cx);
    window.click("save", cx);
    let address = |cx: &mut TestAppContext| cx.read(|cx| data(cx).hosts[0].address.clone());
    assert_eq!(address(cx), "db.example.org2");

    let mut host = cx.read(|cx| data(cx).hosts[0].clone());
    host.address = "new.example.org".into();
    change(cx, move |w| w.put(&host));
    window.input("3", cx);
    window.click("save", cx);
    assert_eq!(address(cx), "new.example.org");
    // The warning was only about that change, not about a later one.
    let mut host = cx.read(|cx| data(cx).hosts[0].clone());
    host.address = "newer.example.org".into();
    change(cx, move |w| w.put(&host));
    window.click("save", cx);
    assert_eq!(address(cx), "newer.example.org");
    // Now the user knows.
    window.click("save", cx);
    assert_eq!(address(cx), "db.example.org23");
    window.input("4", cx);
    window.click("save", cx);
    assert_eq!(address(cx), "db.example.org234");
}

#[gpui_kit::test]
fn a_login_that_others_use_by_now_is_not_deleted(cx: &mut TestAppContext) {
    let _window = open(cx);
    let login = Identity {
        id: IdentityId::new(),
        label: String::new(),
        username: "root".into(),
        password: None,
        key: None,
    };
    let id = login.id;
    let user = Group {
        id: GroupId::new(),
        label: "others".into(),
        parent: None,
        settings: Settings {
            identity: Some(id),
            ..Settings::default()
        },
    };
    let group = user.id;
    let mut mine = place("mine", None);
    mine.settings.identity = Some(id);
    let host = Item::Host(mine.id);
    change(cx, move |w| {
        w.put(&login)?;
        w.put(&user)?;
        w.put(&mine)?;
        deletion::delete(w, &HashSet::from([host])).map(|_| ())
    });
    cx.read(|cx| assert_eq!(data(cx).identities.len(), 1));
    change(cx, move |w| {
        deletion::delete(w, &HashSet::from([Item::Group(group)])).map(|_| ())
    });
    cx.read(|cx| assert!(data(cx).identities.is_empty()));
}

fn place(label: &str, group: Option<GroupId>) -> Host {
    Host {
        id: HostId::new(),
        label: label.into(),
        address: format!("{label}.example.org"),
        protocol: Protocol::Ssh,
        group,
        tags: Vec::new(),
        notes: String::new(),
        settings: Settings::default(),
    }
}

fn folder(label: &str, parent: Option<GroupId>) -> Group {
    Group {
        id: GroupId::new(),
        label: label.into(),
        parent,
        settings: Settings::default(),
    }
}

fn host_labels(cx: &TestAppContext) -> Vec<String> {
    cx.read(|cx| data(cx).hosts.iter().map(|h| h.label.clone()).collect())
}

fn click_with(window: &Window, row: usize, modifiers: Modifiers, cx: &mut TestAppContext) {
    window.act(cx, |window, cx| {
        window.click_with_modifiers(("row", row), modifiers, cx);
    });
}

#[gpui_kit::test]
fn several_entries_are_deleted_together(cx: &mut TestAppContext) {
    let window = open(cx);
    window.click(("section", Section::Hosts as usize), cx);
    let shift = Modifiers {
        shift: true,
        ..Modifiers::default()
    };
    change(cx, |w| {
        ["a", "b", "c", "d", "e"]
            .iter()
            .try_for_each(|label| w.put(&place(label, None)))
    });
    // The first one is open next to the list.
    window.click(("row", 0usize), cx);
    assert!(window.shows("save", cx));
    assert!(!window.shows("delete-selected", cx));
    click_with(&window, 2, shift, cx);
    let secondary = cx.read(Modifiers::secondary_key);
    click_with(&window, 1, secondary, cx);
    click_with(&window, 4, secondary, cx);
    window.click("delete-selected", cx);
    // Nothing happens before the answer.
    assert_eq!(host_labels(cx).len(), 5);
    window.click("ok", cx);
    assert_eq!(host_labels(cx), ["b", "d"]);
    assert!(!window.shows("save", cx));
    assert!(!window.shows("delete-selected", cx));

    // A right click elsewhere is about that entry, and the key works too.
    window.click(("row", 0usize), cx);
    window.act(cx, |window, cx| window.right_click(("row", 1usize), cx));
    window.press("escape", cx);
    window.press("delete", cx);
    window.click("ok", cx);
    assert_eq!(host_labels(cx), ["b"]);
    // It was not the open one.
    assert!(window.shows("save", cx));

    // The menu does the same: connect, files, edit, run a snippet, delete.
    window.act(cx, |window, cx| window.right_click(("row", 0usize), cx));
    for key in ["down", "down", "down", "down", "down", "enter"] {
        window.press(key, cx);
    }
    window.click("ok", cx);
    assert!(host_labels(cx).is_empty());
}

#[gpui_kit::test]
fn hidden_entries_are_not_deleted(cx: &mut TestAppContext) {
    let window = open(cx);
    window.click(("section", Section::Hosts as usize), cx);
    let group = folder("group", None);
    let inside = place("inside", Some(group.id));
    change(cx, move |w| {
        w.put(&group)?;
        w.put(&inside)?;
        w.put(&place("one", None))?;
        w.put(&place("two", None))
    });
    window.click(("row", 1usize), cx);
    let shift = Modifiers {
        shift: true,
        ..Modifiers::default()
    };
    click_with(&window, 3, shift, cx);
    window.click(("toggle", 0usize), cx);
    window.click("delete-selected", cx);
    window.click("ok", cx);
    assert_eq!(host_labels(cx), ["inside"]);
}

#[gpui_kit::test]
fn a_host_that_leaves_the_group_in_time_is_not_deleted(cx: &mut TestAppContext) {
    let window = open(cx);
    window.click(("section", Section::Hosts as usize), cx);
    let group = folder("group", None);
    let mut leaves = place("leaves", Some(group.id));
    let stays = place("stays", Some(group.id));
    let (all, first) = ((group, stays), leaves.clone());
    change(cx, move |w| {
        w.put(&all.0)?;
        w.put(&all.1)?;
        w.put(&first)
    });
    window.act(cx, |window, cx| window.right_click(("row", 0usize), cx));
    // Edit, run a snippet, delete, delete with its content.
    for key in ["down", "down", "down", "down", "enter"] {
        window.press(key, cx);
    }
    // Another computer moves it while the question is open.
    leaves.group = None;
    change(cx, move |w| w.put(&leaves));
    window.click("ok", cx);
    assert_eq!(host_labels(cx).len(), 2);
    // It asks again, about what is there now.
    window.click("ok", cx);
    assert_eq!(host_labels(cx), ["leaves"]);
    cx.read(|cx| assert!(data(cx).groups.is_empty()));
}

#[gpui_kit::test]
fn a_log_file_that_cannot_be_removed_is_reported(cx: &mut TestAppContext) {
    let window = open(cx);
    let logs = ["held", "free"].map(|name| SessionLog::new(&place(name, None)).expect("log"));
    // A folder in the place of the file cannot be removed like one.
    let held = window.dir.path().join("logs");
    let held = held.join(format!("{}.log", logs[0].id.uuid()));
    std::fs::create_dir_all(&held).expect("folder");
    change(cx, move |w| logs.iter().try_for_each(|log| w.put(log)));
    window.click(("section", Section::Logs as usize), cx);
    window.click(("row", 0usize), cx);
    cx.run_until_parked();
    for notes in [0, 1] {
        // Only one of the two has something to tell, in whatever order they are shown.
        window.click(("row", 0usize), cx);
        window.press("delete", cx);
        window.click("ok", cx);
        let left = cx.read(|cx| data(cx).logs.len());
        assert_eq!(left, 1 - notes);
    }
    let mut notes = 0;
    window.act(cx, |w, cx| notes = w.notifications(cx).len());
    assert_eq!(notes, 1);
    assert!(held.exists());
}

#[gpui_kit::test]
fn groups_go_with_or_without_their_content(cx: &mut TestAppContext) {
    let _window = open(cx);
    let outer = folder("outer", None);
    let middle = folder("middle", Some(outer.id));
    let inner = folder("inner", Some(middle.id));
    let (outer_id, middle_id, inner_id) = (outer.id, middle.id, inner.id);
    let login = Identity {
        id: IdentityId::new(),
        label: "shared".into(),
        username: "root".into(),
        password: None,
        key: None,
    };
    let login_id = login.id;
    let mut user = place("user", None);
    user.settings.identity = Some(login_id);
    let deep = place("deep", Some(inner_id));
    let deep_id = deep.id;
    let forward = Forward {
        id: ForwardId::new(),
        label: String::new(),
        host: deep_id,
        kind: ForwardKind::Dynamic,
        bind_address: String::new(),
        bind_port: 1080,
        target_address: String::new(),
        target_port: 0,
    };
    let kept = Arc::new(AtomicUsize::new(0));
    let count = kept.clone();
    change(cx, move |w| {
        for group in [outer, middle, inner] {
            w.put(&group)?;
        }
        w.put(&login)?;
        w.put(&user)?;
        w.put(&deep)?;
        w.put(&forward)?;
        // Two groups on the way up go at once, and a login that is in use stays.
        let items = [
            Item::Group(middle_id),
            Item::Group(inner_id),
            Item::Identity(login_id),
        ];
        count.store(
            deletion::delete(w, &HashSet::from(items))?.kept,
            Ordering::SeqCst,
        );
        Ok(())
    });
    assert_eq!(kept.load(Ordering::SeqCst), 1);
    cx.read(|cx| {
        let data = data(cx);
        assert_eq!(data.identities.len(), 1);
        assert_eq!(data.host(deep_id).expect("kept").group, Some(outer_id));
    });

    let items =
        cx.read(|cx| deletion::with_content(&HashSet::from([Item::Group(outer_id)]), data(cx)));
    assert_eq!(items.len(), 2);
    change(cx, move |w| deletion::delete(w, &items).map(|_| ()));
    assert_eq!(host_labels(cx), ["user"]);
    cx.read(|cx| assert!(data(cx).forwards.is_empty() && data(cx).groups.is_empty()));
}

#[gpui_kit::test]
fn locking_hides_everything_until_the_password_is_entered(cx: &mut TestAppContext) {
    let window = open(cx);
    window.click("start-host", cx);
    window.input("db.example.org", cx);
    window.click("save", cx);

    cx.update(|cx| {
        store(cx)
            .update(cx, |store, cx| {
                store.set_password(Some(Secret::new("p")), cx)
            })
            .detach();
    });
    cx.run_until_parked();
    cx.update(|cx| {
        store(cx).update(cx, |store, cx| store.lock(cx)).detach();
    });
    cx.run_until_parked();
    cx.read(|cx| assert!(data(cx).hosts.is_empty()));
    assert!(!window.shows("save", cx));
    assert!(window.shows("unlock", cx));

    window.input("wrong", cx);
    window.click("unlock", cx);
    cx.read(|cx| assert!(matches!(store(cx).read(cx).state, State::Locked(_))));
    window.input("p", cx);
    window.click("unlock", cx);
    cx.read(|cx| assert_eq!(data(cx).hosts.len(), 1));
    assert!(!window.shows("unlock", cx));
    assert!(window.shows("home-page", cx));
}

fn change(
    cx: &mut TestAppContext,
    change: impl FnOnce(&Writer<'_>) -> Result<()> + Send + 'static,
) {
    cx.update(|cx| {
        store(cx)
            .update(cx, |store, cx| store.change(cx, change))
            .detach();
    });
    cx.run_until_parked();
}

fn host(server: &Server) -> Host {
    Host {
        id: HostId::new(),
        label: "test server".into(),
        address: "127.0.0.1".into(),
        protocol: Protocol::Ssh,
        group: None,
        tags: Vec::new(),
        notes: String::new(),
        settings: Settings {
            port: Some(server.port),
            ..Settings::default()
        },
    }
}

#[gpui_kit::test]
fn snippet_variables_window(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let host = known_host(&server, cx, |_| {});
    let id = SnippetId::new();
    change(cx, move |w| {
        w.put(&Snippet {
            id,
            label: "example".into(),
            package: String::new(),
            script: "echo {{name}} {{name}}".into(),
        })
    });
    window.connect(host, cx);
    window.wait_for_shells(1, cx);
    let workspace = window.workspace.clone();
    window.act(cx, move |window, cx| {
        workspace.update(cx, |this, cx| this.run_snippet(id, window, cx))
    });
    window.input("abc", cx);
    window.press("enter", cx);
    window.wait("expanded command", cx, |_| {
        server.typed().ends_with("echo abc abc\r")
    });
}

#[gpui_kit::test]
fn connecting_asks_once_and_remembers(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let snippet = Snippet {
        id: SnippetId::new(),
        label: "start".into(),
        package: String::new(),
        script: "hello\n".into(),
    };
    let mut host = host(&server);
    host.settings.startup_snippet = Some(snippet.id);
    let id = host.id;
    change(cx, move |w| {
        w.put(&snippet)?;
        w.put(&host)
    });

    window.connect(id, cx);
    // The username, then the server's key, then the password.
    window.wait_for("keep", cx);
    window.press("secondary-a", cx);
    window.input(server::USER, cx);
    window.click("keep", cx);
    window.press("enter", cx);
    window.wait("host key question", cx, |cx| {
        window.shows("answer", cx) && !window.shows("keep", cx)
    });
    cx.read(|cx| assert!(data(cx).known_hosts.is_empty()));
    window.click("answer", cx);
    window.wait_for("keep", cx);
    window.input(server::PASSWORD, cx);
    window.click("keep", cx);
    window.press("enter", cx);
    window.wait("startup snippet", cx, |_| server.typed() == "hello\r");
    cx.run_until_parked();
    cx.read(|cx| {
        let data = data(cx);
        assert_eq!(data.known_hosts.len(), 1);
        assert_eq!(data.known_hosts[0].port, server.port);
        let login = data.login(data.host(id).expect("host"));
        assert_eq!(login.username, server::USER);
        let password = login.password.expect("saved password");
        assert_eq!(password.expose(), server::PASSWORD);
    });

    // The terminal has the focus. A shell that ends normally closes its tab.
    window.input("exit", cx);
    window.press("enter", cx);
    window.wait("closed tab", cx, |cx| window.tabs(cx) == 0);

    // Nothing is asked again.
    server.typed.lock().expect("lock").clear();
    window.connect(id, cx);
    window.wait("second connection", cx, |cx| {
        assert!(!window.shows("answer", cx));
        server.typed() == "hello\r"
    });

    // After a lost connection the output stays until the user reconnects.
    window.input("crash", cx);
    window.press("enter", cx);
    window.wait_for("again", cx);
    server.typed.lock().expect("lock").clear();
    window.press("enter", cx);
    window.wait("reconnection", cx, |_| server.typed() == "hello\r");
    assert_eq!(window.tabs(cx), 1);
}

#[gpui_kit::test]
fn changed_host_keys_need_consent(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let host = host(&server);
    let id = host.id;
    let old = KnownHost {
        id: KnownHostId::new(),
        address: host.address.clone(),
        port: server.port,
        key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ"
            .into(),
    };
    let known = old.clone();
    change(cx, move |w| {
        w.put(&known)?;
        w.put(&host)
    });
    window.connect(id, cx);
    window.wait_for("keep", cx);
    window.press("enter", cx);
    window.wait("host key question", cx, |cx| {
        window.shows("answer", cx) && !window.shows("keep", cx)
    });
    window.click("refuse", cx);
    window.wait_for("again", cx);
    cx.read(|cx| assert!(data(cx).known_hosts == [old]));
    cx.read(|cx| assert!(data(cx).uses.is_empty()));
}

/// A host that connects without questions.
fn known_host(
    server: &Server,
    cx: &mut TestAppContext,
    adjust: impl FnOnce(&mut Settings),
) -> HostId {
    let login = Identity {
        id: IdentityId::new(),
        label: String::new(),
        username: server::USER.into(),
        password: Some(Secret::new(server::PASSWORD)),
        key: None,
    };
    let mut host = host(server);
    host.settings.identity = Some(login.id);
    adjust(&mut host.settings);
    let known = KnownHost {
        id: KnownHostId::new(),
        address: host.address.clone(),
        port: server.port,
        key: server.key.clone(),
    };
    let id = host.id;
    change(cx, move |w| {
        w.put(&login)?;
        w.put(&known)?;
        w.put(&host)
    });
    id
}

#[gpui_kit::test]
fn terminal_link(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::configured(0, Echo::Links);
    let window = open(cx);
    window.connect(known_host(&server, cx, |_| {}), cx);
    window.wait_for_shells(1, cx);
    let view = cx.read(|cx| window.workspace.read(cx).focused_view(cx));
    window.input("x", cx);
    window.wait("link", cx, |cx| {
        window.act(cx, |w, cx| {
            view.update(cx, |v, cx| {
                for x in [1, 11, 23, 38, 39, 40] {
                    v.click_cell(x, w, cx);
                }
            })
        });
        cx.read(|cx| !view.read(cx).opened.is_empty())
    });
    cx.read(|cx| assert_eq!(view.read(cx).opened, ["https://ok.test/"]));
    window.act(cx, |w, cx| view.update(cx, |v, cx| v.click_cell(40, w, cx)));
    cx.read(|cx| {
        assert_eq!(
            view.read(cx).opened,
            ["https://ok.test/", "https://real.test/"]
        )
    });
}
#[gpui_kit::test]
fn terminal_search(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    window.connect(known_host(&server, cx, |_| {}), cx);
    window.wait_for_shells(1, cx);
    window.input("abc abc", cx);
    window.press(
        if cfg!(target_os = "macos") {
            "cmd-f"
        } else {
            "ctrl-shift-f"
        },
        cx,
    );
    window.wait_for("terminal-search", cx);
    window.input("abc", cx);
    let count = |cx: &App| {
        window
            .workspace
            .read(cx)
            .focused_view(cx)
            .read(cx)
            .search_count()
    };
    window.wait("two hits", cx, |cx| cx.read(count) == Some((0, 2)));
    window.press("enter", cx);
    assert_eq!(cx.read(count), Some((1, 2)));
    window.press("shift-enter", cx);
    assert_eq!(cx.read(count), Some((0, 2)));
    window.press("escape", cx);
    assert!(!window.shows("terminal-search", cx));
}
#[gpui_kit::test]
fn terminal_font_zoom(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    window.connect(known_host(&server, cx, |_| {}), cx);
    window.wait_for_shells(1, cx);
    for (key, expected) in [
        ("+", Some(15)),
        ("-", Some(14)),
        ("=", Some(15)),
        ("add", Some(16)),
        ("0", None),
    ] {
        window.press(
            &format!(
                "{}-{key}",
                if cfg!(target_os = "macos") {
                    "cmd"
                } else {
                    "ctrl"
                }
            ),
            cx,
        );
        cx.read(|cx| assert_eq!(settings::settings(cx).terminal_size, expected));
    }
    window.act(cx, |_, cx| {
        shortcuts::set(
            shortcuts::ShortcutAction::FontSmaller,
            &gpui_kit::Keystroke::parse("ctrl-shift-m").expect("key"),
            false,
            cx,
        )
        .expect("reassign")
    });
    window.press("ctrl--", cx);
    window.wait("Ctrl+Minus", cx, |_| server.typed().contains('\x1f'));
}
#[gpui_kit::test]
fn theme_changes_an_open_terminal(cx: &mut TestAppContext) {
    use gpui_kit::component::ActiveTheme as _;
    use theme::ThemeChoice::*;
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    window.connect(known_host(&server, cx, |_| {}), cx);
    window.wait_for_shells(1, cx);
    let colors = |cx: &App| {
        (
            cx.theme().background,
            window.workspace.read(cx).focused_palette(cx),
        )
    };
    let original = cx.read(colors);
    for (choice, background) in [
        (Dark, 0x16171a),
        (Dracula, 0x282a36),
        (Nord, 0x2e3440),
        (Light, 0xfaf9f7),
        (CatppuccinLatte, 0xeff1f5),
        (SolarizedLight, 0xfdf6e3),
        (SolarizedDark, 0x002b36),
        (TokyoNight, 0x1a1b26),
        (OneDark, 0x282c34),
        (GruvboxDark, 0x282828),
        (CatppuccinMocha, 0x1e1e2e),
        (Dark, 0x16171a),
        (Nord, 0x2e3440),
    ] {
        window.act(cx, |_, cx| theme::set_choice(choice, cx));
        cx.run_until_parked();
        cx.read(|cx| {
            assert_eq!(
                cx.theme().background,
                gpui_kit::Hsla::from(gpui_kit::rgb(background))
            );
            assert_eq!(
                window.workspace.read(cx).focused_palette(cx),
                theme::terminal_palette(cx)
            );
        });
    }
    window.act(cx, |_, cx| theme::set_choice(System, cx));
    cx.run_until_parked();
    assert_eq!(cx.read(colors), original);
}

#[gpui_kit::test]
fn connected_host_gets_system_icon(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let host = known_host(&server, cx, |_| {});
    window.connect(host, cx);
    window.wait_for_shells(1, cx);
    window.wait("Ubuntu icon", cx, |cx| {
        cx.read(|cx| data(cx).systems.contains_key(&host))
    });
    window.act(cx, |window, _| {
        let _ = window.find(("os/ubuntu.svg", 0usize));
    });
    assert!(!server.typed().contains("/etc/os-release"));
}

#[gpui_kit::test]
fn appliance_gets_no_system_command(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::with_id(0, Echo::On, "SSH-2.0-RouterOS OpenSSH");
    let window = open(cx);
    let host = known_host(&server, cx, |_| {});
    window.connect(host, cx);
    window.wait_for_shells(1, cx);
    window.input("alive", cx);
    window.wait("shell input", cx, |_| server.typed().contains("alive"));
    assert!(!server.typed().contains("/etc/os-release"));
}

#[gpui_kit::test]
fn unknown_banner_uses_a_separate_channel_once(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::with_id(0, Echo::On, "SSH-2.0-DrOpBeAr_2024.85");
    let window = open(cx);
    let host = known_host(&server, cx, |_| {});
    change(cx, move |w| {
        w.put(&termirust_vault::HostSystem {
            id: termirust_vault::SystemId::new(),
            host,
            system: termirust_vault::OperatingSystem::Fedora,
        })
    });
    window.connect(host, cx);
    window.wait_for_shells(1, cx);
    window.wait("Debian icon", cx, |cx| {
        cx.read(|cx| data(cx).systems.get(&host) == Some(&termirust_vault::OperatingSystem::Debian))
    });
    window.connect(host, cx);
    window.wait_for_shells(2, cx);
    assert_eq!(server.typed().matches("/etc/os-release").count(), 1);
}

#[gpui_kit::test]
fn split_terminals_can_share_their_input(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let host = known_host(&server, cx, |_| {});
    let typed = |text: &str| {
        let count = |c| server.typed().matches(c).count();
        text.chars().map(count).collect::<Vec<_>>()
    };
    window.connect(host, cx);
    window.wait_for_shells(1, cx);
    window.click("split-right", cx);
    window.wait_for_shells(2, cx);
    assert_eq!(window.tabs(cx), 1);

    // The new terminal has the focus and gets the input alone.
    window.input("a", cx);
    window.wait("input", cx, |_| server.typed() == "a");
    window.click("broadcast", cx);
    window.input("b", cx);
    window.wait("shared input", cx, |_| typed("ab") == [1, 2]);
    window.click("broadcast", cx);
    window.input("c", cx);
    window.wait("input", cx, |_| typed("abc") == [1, 2, 1]);

    // Closing one leaves the other one, which gets the focus.
    window.press("enter", cx);
    window.input("exit", cx);
    window.press("enter", cx);
    window.wait_for_shells(1, cx);
    assert_eq!(window.tabs(cx), 1);
    window.input("exit", cx);
    window.press("enter", cx);
    window.wait("closed tab", cx, |cx| window.tabs(cx) == 0);
}

#[gpui_kit::test]
fn a_middle_click_closes_only_its_tab(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let host = known_host(&server, cx, |_| {});
    window.connect(host, cx);
    window.connect(host, cx);
    window.wait_for_shells(2, cx);
    let ids = window.tab_ids(cx);
    let click = |button, id, cx: &mut TestAppContext| {
        window.act(cx, |window, cx| {
            let options = ClickOptions::new().with_button(button);
            window.click_with_options(("tab", id), options, cx);
        });
    };
    click(MouseButton::Right, ids[0], cx);
    assert_eq!(window.tab_ids(cx), ids);
    click(MouseButton::Middle, ids[0], cx);
    assert_eq!(window.tab_ids(cx), [ids[1]]);
    window.wait_for_shells(1, cx);
}

/// Drags a tab to a place in the window.
fn drag_tab(
    window: &Window,
    id: usize,
    to: gpui_kit::Point<gpui_kit::Pixels>,
    cx: &mut TestAppContext,
) {
    window.act(cx, |window, cx| {
        let from = window.find(("tab", id)).bounds().center();
        window.pointer_down(from, MouseButton::Left, cx);
        window.pointer_move(from + point(px(10.), px(0.)), Some(MouseButton::Left), cx);
    });
    window.act(cx, |window, cx| {
        window.pointer_move(to, Some(MouseButton::Left), cx)
    });
    window.act(cx, |window, cx| {
        window.pointer_up(to, MouseButton::Left, cx)
    });
}

#[gpui_kit::test]
fn a_click_that_moves_a_little_is_still_a_click(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let host = known_host(&server, cx, |_| {});
    window.connect(host, cx);
    window.connect(host, cx);
    window.wait_for_shells(2, cx);
    let ids = window.tab_ids(cx);
    let shaky_click = |element: ElementId, cx: &mut TestAppContext| {
        window.act(cx, |window, cx| {
            let from = window.find(element).bounds().center();
            let to = from + point(px(3.), px(0.));
            window.pointer_down(from, MouseButton::Left, cx);
            window.pointer_move(to, Some(MouseButton::Left), cx);
            window.pointer_up(to, MouseButton::Left, cx);
        });
    };
    let active = |cx: &mut TestAppContext| cx.read(|cx| window.workspace.read(cx).active_id());
    assert_eq!(active(cx), Some(ids[1]));
    shaky_click(("tab", ids[0]).into(), cx);
    assert_eq!(active(cx), Some(ids[0]));
    shaky_click(("close", ids[0]).into(), cx);
    assert_eq!(window.tab_ids(cx), [ids[1]]);
}

#[gpui_kit::test]
fn dragged_tabs_share_the_window(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let (left, right) = (Server::start(), Server::start());
    let window = open(cx);
    let first = known_host(&left, cx, |_| {});
    let second = known_host(&right, cx, |_| {});
    window.connect(first, cx);
    window.wait_for_shells(1, cx);
    window.connect(second, cx);
    window.wait_for_shells(2, cx);
    let ids = window.tab_ids(cx);
    let terminal = |window: &Window, cx: &mut TestAppContext| {
        let mut bounds = None;
        window.act(cx, |window, _| {
            bounds = Some(window.find("terminal").bounds())
        });
        bounds.expect("a terminal")
    };

    // The second tab is in front. Dropping it on itself changes nothing.
    let bounds = terminal(&window, cx);
    let at_left = point(bounds.left() + px(20.), bounds.center().y);
    drag_tab(&window, ids[1], at_left, cx);
    assert_eq!(window.tab_ids(cx), ids);

    // The first one goes to its left and gets the input alone.
    drag_tab(&window, ids[0], at_left, cx);
    assert_eq!(window.tab_ids(cx), [ids[1]]);
    let focused = |cx: &mut TestAppContext| cx.read(|cx| window.workspace.read(cx).focused_pane());
    assert_eq!(focused(cx), Some(0));
    window.input("a", cx);
    window.wait("input", cx, |_| left.typed() == "a");
    assert_eq!(right.typed(), "");

    // Neither connection ends when it gets its own tab again.
    window.click("detach", cx);
    let ids = window.tab_ids(cx);
    assert_eq!(ids.len(), 2);
    window.input("b", cx);
    window.wait("input", cx, |_| left.typed() == "ab");

    // On another tab it goes to the right, and is not typed into together with the others.
    window.click(("tab", ids[0]), cx);
    window.click("split-right", cx);
    window.wait_for_shells(3, cx);
    window.click("broadcast", cx);
    let mut target = None;
    window.act(cx, |window, _| {
        target = Some(window.find(("tab", ids[0])).bounds().center());
    });
    drag_tab(&window, ids[1], target.expect("a tab"), cx);
    assert_eq!(window.tab_ids(cx), [ids[0]]);
    assert_eq!(focused(cx), Some(2));
    window.input("c", cx);
    window.wait("input", cx, |_| left.typed() == "abc");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(right.typed(), "");
}

/// Right clicks into a terminal of a split, counted from the left.
fn right_click_pane(window: &Window, index: usize, cx: &mut TestAppContext) {
    window.act(cx, |window, cx| {
        let place = window.find_all("terminal")[index].bounds().center();
        window.pointer_down(place, MouseButton::Right, cx);
        window.pointer_up(place, MouseButton::Right, cx);
    });
}

#[gpui_kit::test]
fn a_right_click_uses_the_pane_below_the_pointer(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    // Focus events need an active window.
    window.act(cx, |window, _| window.activate_window());
    let host = known_host(&server, cx, |_| {});
    window.connect(host, cx);
    window.wait_for_shells(1, cx);
    window.input("a", cx);
    window.click("split-right", cx);
    window.wait_for_shells(2, cx);
    window.input("b", cx);
    window.wait("both terminals", cx, |cx| !window.shows("connecting", cx));
    let focused = |cx: &mut TestAppContext| cx.read(|cx| window.workspace.read(cx).focused_pane());
    assert_eq!(focused(cx), Some(1));
    let item = ClipboardItem::new_string("paste".into());
    cx.update(|cx| cx.write_to_clipboard(item));
    right_click_pane(&window, 0, cx);
    window.wait("pasted text", cx, |_| server.typed() == "abpaste");
    window.wait("focus", cx, |cx| {
        window.act(cx, |_, _| ());
        focused(cx) == Some(0)
    });

    // One that ended takes nothing, and does not pass it on either.
    window.click("broadcast", cx);
    window.input("crash", cx);
    window.click("broadcast", cx);
    window.press("enter", cx);
    window.wait_for_shells(1, cx);
    window.click("broadcast", cx);
    let before = server.typed();
    right_click_pane(&window, 0, cx);
    std::thread::sleep(Duration::from_millis(100));
    cx.run_until_parked();
    assert_eq!(server.typed(), before);

    // Enter still connects again.
    window.press("enter", cx);
    window.wait_for_shells(2, cx);
}

#[gpui_kit::test]
fn sessions_are_recorded_only_when_wanted(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let silent = known_host(&server, cx, |_| {});
    window.connect(silent, cx);
    window.wait_for_shells(1, cx);
    window.input("exit", cx);
    window.press("enter", cx);
    window.wait("closed tab", cx, |cx| window.tabs(cx) == 0);
    cx.read(|cx| assert!(data(cx).logs.is_empty()));

    let host = known_host(&server, cx, |settings| settings.log_sessions = Some(true));
    window.connect(host, cx);
    window.wait_for_shells(1, cx);
    window.input("exit", cx);
    window.press("enter", cx);
    window.wait("closed tab", cx, |cx| window.tabs(cx) == 0);
    let log = cx.read(|cx| data(cx).logs.first().cloned().expect("log"));
    assert!(log.host == host);
    let dir = window.dir.path().join("logs");
    window.wait("complete log", cx, |_| {
        let content = log.read(&dir).expect("log");
        content.complete && content.output.starts_with(b"exit")
    });
}

#[gpui_kit::test]
fn port_forwards_run_without_a_terminal(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let forward = Forward {
        id: ForwardId::new(),
        label: String::new(),
        host: known_host(&server, cx, |_| {}),
        kind: ForwardKind::Local,
        bind_address: String::new(),
        bind_port: 0,
        target_address: "echo.example".into(),
        target_port: 7,
    };
    let id = forward.id;
    change(cx, move |w| w.put(&forward));
    let toggle = |cx: &mut TestAppContext| {
        window.act(cx, |window, cx| {
            tunnels::tunnels(cx).update(cx, |this, cx| this.toggle(id, window, cx));
        });
    };
    toggle(cx);
    let mut address = None;
    window.wait("forward", cx, |cx| {
        cx.read(|cx| {
            if let Some(tunnels::Status::Active { address: at, .. }) = tunnels::status(id, cx) {
                address = Some(*at);
            }
        });
        address.is_some()
    });
    let address = address.expect("address");
    assert!(address.ip().is_loopback());
    // The first client leaves without reading the answer, which resets its connection. That
    // is no reason to stop.
    for reads in [false, true] {
        let mut client = TcpStream::connect(address).expect("connected");
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        client.write_all(b"ping").expect("sent");
        let mut answer = [0; 4];
        assert_eq!(client.peek(&mut answer).ok().map(|n| n > 0), Some(true));
        if reads {
            client.read_exact(&mut answer).expect("answer");
            assert_eq!(&answer, b"ping");
        }
        drop(client);
        window.wait("end of the connection", cx, |cx| {
            let active = |cx: &App| tunnels::status(id, cx).cloned();
            cx.read(active)
                == Some(tunnels::Status::Active {
                    address,
                    clients: 0,
                })
        });
    }
    assert_eq!(window.tabs(cx), 0);

    toggle(cx);
    window.wait("end of the forward", cx, |_| {
        TcpStream::connect(address).is_err()
    });
    cx.read(|cx| assert!(tunnels::status(id, cx).is_none()));

    // Deleting the host also deletes the forward, which must not go on without a way to
    // stop it.
    toggle(cx);
    window.wait("forward", cx, |cx| {
        cx.read(|cx| {
            matches!(
                tunnels::status(id, cx),
                Some(tunnels::Status::Active { .. })
            )
        })
    });
    change(cx, move |w| w.delete::<Forward>(id.uuid()));
    cx.read(|cx| assert!(tunnels::status(id, cx).is_none()));
}

#[gpui_kit::test]
fn locking_ends_what_is_still_connecting(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    // The host key is not known, so the connection waits for an answer.
    let host = host(&server);
    let forward = Forward {
        id: ForwardId::new(),
        label: String::new(),
        host: host.id,
        kind: ForwardKind::Dynamic,
        bind_address: String::new(),
        bind_port: 0,
        target_address: String::new(),
        target_port: 0,
    };
    let id = forward.id;
    change(cx, move |w| {
        w.put(&host)?;
        w.put(&forward)
    });
    window.act(cx, |window, cx| {
        tunnels::tunnels(cx).update(cx, |this, cx| this.toggle(id, window, cx));
    });
    window.wait_for("keep", cx);
    cx.update(|cx| {
        store(cx)
            .update(cx, |store, cx| {
                store.set_password(Some(Secret::new("p")), cx)
            })
            .detach();
    });
    cx.run_until_parked();
    cx.read(|cx| assert!(tunnels::status(id, cx).is_some()));
    cx.update(|cx| {
        store(cx).update(cx, |store, cx| store.lock(cx)).detach();
    });
    cx.run_until_parked();
    cx.read(|cx| assert!(tunnels::status(id, cx).is_none()));

    // Shortcuts do nothing on the lock screen.
    window.act(cx, |window, cx| {
        window.dispatch_action(Box::new(workspace::NewTerminal), cx)
    });
    window.act(cx, |window, cx| {
        window.dispatch_action(Box::new(workspace::SplitRight), cx)
    });
    assert_eq!(window.tabs(cx), 0);
}

#[gpui_kit::test]
fn files_are_copied_and_conflicts_answered(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let window = open(cx);
    let from = window.dir.path().join("from");
    let to = window.dir.path().join("to");
    for dir in [&from, &to] {
        std::fs::create_dir(dir).expect("directory");
    }
    std::fs::write(from.join("a.txt"), "new").expect("file");
    std::fs::write(to.join("a.txt"), "other").expect("file");

    let mut view = None;
    window.act(cx, |window, cx| {
        view = Some(cx.new(|cx| FilesView::new(Some(Source::Local), window, cx)));
    });
    let view = view.expect("view");
    let sides = cx.read(|cx| view.read(cx).browsers().clone());
    let show = |side: usize, path: &std::path::Path, cx: &mut TestAppContext| {
        let browser = sides[side].clone();
        let path = path.to_str().expect("path").to_owned();
        let wanted = path.clone();
        window.act(cx, |window, cx| {
            browser.update(cx, |this, cx| this.go(Some(path), false, window, cx));
        });
        window.wait("directory", cx, |cx| {
            let spot = cx.read(|cx| browser.read(cx).spot());
            spot.is_some_and(|spot| spot.directory == wanted)
        });
    };
    show(0, &from, cx);
    show(1, &to, cx);
    window.act(cx, |_, cx| {
        sides[0].update(cx, |this, cx| {
            this.select_all(cx);
            this.send(cx);
        });
    });
    window.wait("question", cx, |cx| cx.read(|cx| view.read(cx).asks()));
    let text = |name: &str| std::fs::read_to_string(to.join(name)).ok();
    assert_eq!(text("a.txt").as_deref(), Some("other"));
    window.act(cx, |_, cx| {
        view.update(cx, |this, cx| this.answer_first(Policy::Rename, cx));
    });
    window.wait("second file", cx, |_| {
        text("a (2).txt").as_deref() == Some("new")
    });
    assert_eq!(text("a.txt").as_deref(), Some("other"));
}

#[gpui_kit::test]
fn telnet_hosts_never_skip_the_way_their_group_wants(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let device = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("client");
        let mut typed = [0; 2];
        stream.write_all(b"login: ").expect("sent");
        stream.read_exact(&mut typed).expect("typed");
        typed
    });
    let window = open(cx);
    let group = Group {
        id: GroupId::new(),
        label: "group".into(),
        parent: None,
        settings: Settings {
            jump_hosts: Some(vec![HostId::new()]),
            ..Settings::default()
        },
    };
    let telnet = |group| Host {
        id: HostId::new(),
        label: "switch".into(),
        address: "127.0.0.1".into(),
        protocol: Protocol::Telnet,
        group,
        tags: Vec::new(),
        notes: String::new(),
        settings: Settings {
            port: Some(port),
            ..Settings::default()
        },
    };
    let (direct, grouped) = (telnet(None), telnet(Some(group.id)));
    let (direct_id, grouped_id) = (direct.id, grouped.id);
    change(cx, move |w| {
        w.put(&group)?;
        w.put(&direct)?;
        w.put(&grouped)
    });
    window.connect(grouped_id, cx);
    window.wait_for("again", cx);
    assert!(!device.is_finished());

    window.connect(direct_id, cx);
    window.wait_for_shells(1, cx);
    window.input("ok", cx);
    assert_eq!(&device.join().expect("device"), b"ok");
    // The device closed the connection. Its output stays, with a way to connect again.
    window.wait_for_shells(0, cx);
    assert_eq!(window.tabs(cx), 2);
}

#[gpui_kit::test]
fn mosh_retries_the_locale_then_uses_udp(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("UDP");
    socket.set_nonblocking(true).expect("nonblocking");
    let server = Server::configured(socket.local_addr().expect("port").port(), Echo::On);
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    let mut host = cx.read(|cx| data(cx).host(id).expect("host").clone());
    host.protocol = Protocol::Mosh;
    change(cx, move |w| w.put(&host));
    window.connect(id, cx);
    window.wait("Mosh datagram", cx, |_| {
        socket.recv_from(&mut [0; 2048]).is_ok()
    });
    let commands = server.typed();
    let first = commands.find("LC_ALL=en_US.UTF-8").expect("first");
    let second = commands.find("LC_ALL=C.UTF-8").expect("retry");
    assert!(first < second);
}

#[gpui_kit::test]
fn confirmed_history_is_encrypted_ordered_and_clearable(cx: &mut TestAppContext) {
    let window = open(cx);
    let save = |command: &str, cx: &mut TestAppContext| {
        let mut line = termirust_complete::Line::default();
        line.input(command.as_bytes(), "$ ", false);
        let echo = format!("$ {command}");
        let entry = line.input(b"\r", &echo, false).expect("visible echo");
        cx.update(|cx| {
            store(cx)
                .update(cx, |s, cx| s.history(Some((entry, [0; 16])), cx))
                .detach();
        });
    };
    save("git status --short", cx);
    save("git diff", cx);
    cx.run_until_parked();
    cx.read(|cx| assert_eq!(data(cx).history.len(), 2));
    let bytes = std::fs::read(window.dir.path().join("vault.db")).expect("vault");
    assert!(!bytes.windows(10).any(|w| w == b"git status"));
    cx.update(|cx| {
        store(cx).update(cx, |s, cx| s.history(None, cx)).detach();
    });
    cx.run_until_parked();
    cx.read(|cx| assert!(data(cx).history.is_empty()));
}

#[gpui_kit::test]
fn a_silent_server_shows_progress_until_something_is_typed(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::configured(0, Echo::Off);
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    assert!(window.shows("connecting", cx));
    window.input("a", cx);
    window.wait("typed below the progress", cx, |_| server.typed() == "a");
    assert!(!window.shows("connecting", cx));
}

#[gpui_kit::test]
fn the_first_output_replaces_the_progress(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let snippet = Snippet {
        id: SnippetId::new(),
        label: "Example".into(),
        package: String::new(),
        script: "hello".into(),
    };
    let id = known_host(&server, cx, |settings| {
        settings.startup_snippet = Some(snippet.id)
    });
    change(cx, move |w| w.put(&snippet));
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    // Only the startup script was sent, whose echo is the first output.
    window.wait("terminal", cx, |cx| !window.shows("connecting", cx));
}

#[gpui_kit::test]
fn a_right_click_copies_the_selection_or_pastes(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    window.input("hello", cx);
    window.wait("echo", cx, |_| server.typed() == "hello");
    window.wait("terminal", cx, |cx| !window.shows("connecting", cx));
    let clipboard = |cx: &mut TestAppContext| cx.read_from_clipboard().and_then(|i| i.text());

    let word = ClickOptions::new()
        .with_offset(point(px(12.), px(14.)))
        .with_count(2);
    window.act(cx, |window, cx| {
        window.click_with_options("terminal", word, cx);
        window.right_click("terminal", cx);
    });
    assert_eq!(clipboard(cx).as_deref(), Some("hello"));
    assert_eq!(server.typed(), "hello");

    // The selection is gone, so the next click pastes.
    window.act(cx, |window, cx| window.right_click("terminal", cx));
    window.wait("pasted text", cx, |_| server.typed() == "hellohello");

    // Neither happens where the menu opens.
    let menu = |shift| {
        ClickOptions::new()
            .with_button(MouseButton::Right)
            .with_modifiers(Modifiers {
                shift,
                ..Modifiers::default()
            })
    };
    window.act(cx, |window, cx| {
        window.click_with_options("terminal", menu(true), cx);
    });
    // Closing the menu this way does not paste either.
    window.act(cx, |window, cx| {
        let corner = window.find("terminal").bounds().origin + point(px(4.), px(4.));
        window.pointer_down(corner, MouseButton::Right, cx);
        window.pointer_up(corner, MouseButton::Right, cx);
    });
    cx.update(|cx| settings::update(cx, |s| s.right_click_menu = true));
    window.act(cx, |window, cx| {
        window.click_with_options("terminal", menu(false), cx);
    });
    std::thread::sleep(Duration::from_millis(100));
    cx.run_until_parked();
    assert_eq!(server.typed(), "hellohello");
}

fn release(version: &'static str, asked: &Arc<AtomicUsize>) -> updates::Source {
    let asked = asked.clone();
    let fetch = move |_: &str, _| {
        asked.fetch_add(1, Ordering::SeqCst);
        Ok(format!(r#"{{"tag_name": "{version}"}}"#).into_bytes())
    };
    updates::Source {
        fetch: Arc::new(fetch),
        ..offline()
    }
}

/// Clicks the button of a notice, which slides in.
fn click_notice(id: &'static str, window: &Window, cx: &mut TestAppContext) {
    let mut last = None;
    window.wait("notice at rest", cx, |cx| {
        std::thread::sleep(Duration::from_millis(50));
        cx.executor().advance_clock(Duration::from_millis(50));
        let mut place = None;
        window.act(cx, |window, _| {
            let button = window.try_find(id).filter(|e| e.visible());
            place = button.map(|e| e.bounds());
        });
        place.is_some() && std::mem::replace(&mut last, place) == place
    });
    window.click(id, cx);
}

fn update_status(cx: &mut TestAppContext) -> updates::Status {
    cx.read(|cx| updates::updates(cx).read(cx).status)
}

/// Offers version 999.0.1 with a signature for `signed`, and installs it over a file. Returns
/// what is in that file afterwards.
fn install(signed: &'static str, cx: &mut TestAppContext) -> (Window, String) {
    use updates::install::tests::{Signer, pack};

    cx.executor().allow_parking();
    let dir = tempfile::tempdir().expect("temp dir");
    let program = dir.path().join("program");
    std::fs::write(&program, "old").expect("program");
    let signer = Signer::new();
    let key = signer.key();
    let package = pack(b"new");
    let fetch = move |address: &str, _| {
        let start = "https://github.com/ferixinder/termirust/releases/download/v999.0.1/";
        let Some(file) = address.strip_prefix(start) else {
            return Ok(br#"{"tag_name": "v999.0.1"}"#.to_vec());
        };
        assert!(file.starts_with("termirust-update-v999.0.1-"));
        Ok(match file.strip_suffix(".minisig") {
            Some(file) => {
                let name = file.replace("999.0.1", signed);
                signer.sign(&package, &name).into_bytes()
            }
            None => package.clone(),
        })
    };
    let source = updates::Source {
        fetch: Arc::new(fetch),
        key,
        program: Some(program.clone()),
    };
    let window = open_in(dir, source, cx);
    click_notice("notice-install", &window, cx);
    window.wait("end of the installation", cx, |cx| {
        !matches!(
            update_status(cx),
            updates::Status::Available(_) | updates::Status::Installing(_)
        )
    });
    let content = std::fs::read_to_string(program).expect("program");
    (window, content)
}

#[gpui_kit::test]
fn a_signed_version_replaces_the_program(cx: &mut TestAppContext) {
    let (window, content) = install("999.0.1", cx);
    assert_eq!(content, "new");
    assert!(matches!(update_status(cx), updates::Status::Installed(_)));
    // It is not offered again while the old version still runs.
    cx.update(|cx| updates::updates(cx).update(cx, |updates, cx| updates.check(cx)));
    assert!(matches!(update_status(cx), updates::Status::Installed(_)));
    window.wait_for("notice-restart", cx);
}

#[gpui_kit::test]
fn a_version_signed_as_another_one_is_refused(cx: &mut TestAppContext) {
    let (window, content) = install("0.0.1", cx);
    assert_eq!(content, "old");
    assert!(matches!(
        update_status(cx),
        updates::Status::InstallFailed(_)
    ));
    // The user can still get it from the page.
    click_notice("notice-open", &window, cx);
    let page = "https://github.com/ferixinder/termirust/releases/tag/v999.0.1";
    assert_eq!(cx.opened_url().as_deref(), Some(page));
}

#[gpui_kit::test]
fn a_new_version_is_announced_once(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let asked = Arc::new(AtomicUsize::new(0));
    let dir = tempfile::tempdir().expect("temp dir");
    let window = open_in(dir, release("v999.0.1", &asked), cx);
    click_notice("notice-open", &window, cx);
    let page = "https://github.com/ferixinder/termirust/releases/tag/v999.0.1";
    assert_eq!(cx.opened_url().as_deref(), Some(page));
    window.wait("closed notice", cx, |cx| {
        cx.executor().advance_clock(Duration::from_secs(1));
        !window.shows("notice-open", cx)
    });

    // It is found again the next day.
    cx.executor()
        .advance_clock(Duration::from_secs(25 * 60 * 60));
    window.wait("daily check", cx, |cx| {
        let status = cx.read(|cx| updates::updates(cx).read(cx).status);
        asked.load(Ordering::SeqCst) == 2 && status != updates::Status::Checking
    });
    assert!(!window.shows("notice-open", cx));
}

#[gpui_kit::test]
fn the_first_start_asks_for_preferences(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let asked = Arc::new(AtomicUsize::new(0));
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().to_owned();
    let connect: crate::sync::Connect = Arc::new(|| Box::new(Offline));
    let window = open_new(dir, release("v0.0.1", &asked), connect, cx);
    window.wait_for("setup-done", cx);
    // Shortcuts of the tabs do nothing yet.
    window.act(cx, |window, cx| {
        window.dispatch_action(Box::new(workspace::NewTerminal), cx)
    });
    assert_eq!(window.tabs(cx), 0);
    window.click(("right-click", 1usize), cx);
    window.click("theme", cx);
    window.click(2usize, cx);
    std::thread::sleep(Duration::from_millis(100));
    cx.run_until_parked();
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    window.act(cx, |window, cx| window.key_down("enter", true, cx));
    let stored = || std::fs::read_to_string(path.join("settings.json")).expect("settings");
    assert!(stored().contains(r#""setup_pending": true"#));

    window.click("setup-done", cx);
    window.wait_for("start-host", cx);
    window.wait("update check", cx, |_| asked.load(Ordering::SeqCst) == 1);
    window.wait("stored settings", cx, |_| {
        let stored = stored();
        [
            r#""setup_pending": false"#,
            r#""right_click_menu": true"#,
            r#""theme": "dark""#,
        ]
        .iter()
        .all(|part| stored.contains(part))
    });
}

#[gpui_kit::test]
fn nobody_is_asked_when_the_check_is_off(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let asked = Arc::new(AtomicUsize::new(0));
    let dir = tempfile::tempdir().expect("temp dir");
    let off = r#"{"disable_update_check": true}"#;
    std::fs::write(dir.path().join("settings.json"), off).expect("settings");
    let window = open_in(dir, release("v999.0.1", &asked), cx);
    cx.executor()
        .advance_clock(Duration::from_secs(25 * 60 * 60));
    std::thread::sleep(Duration::from_millis(100));
    cx.run_until_parked();
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    assert!(!window.shows("notice-open", cx));
}

#[gpui_kit::test]
fn completion_inserts_without_submitting(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    window.input("git stat", cx);
    window.wait_for("completion-menu", cx);
    window.press("ctrl-shift-space", cx);
    window.press("tab", cx);
    window.wait("completed command", cx, |_| {
        server.typed().contains("git status")
    });
    assert_eq!(server.typed(), "git status");
    window.input(" ", cx);
    window.wait_for("completion-menu", cx);
    window.press("enter", cx);
    window.wait("real enter", cx, |_| server.typed().ends_with('\r'));
    cx.run_until_parked();
    cx.read(|cx| assert_eq!(data(cx).history.len(), 1));
}

#[gpui_kit::test]
fn a_briefly_hidden_cursor_does_not_stop_suggestions(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::configured(0, Echo::CursorHidden);
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    for (index, key) in "git stat".char_indices() {
        window.input(&key.to_string(), cx);
        window.wait("echo", cx, |_| server.typed().len() > index);
    }
    window.wait_for("completion-menu", cx);
}

#[gpui_kit::test]
fn unconfirmed_input_stays_out_of_suggestions_and_history(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::configured(0, Echo::Off);
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    window.input("git stat", cx);
    window.wait("hidden input", cx, |_| server.typed() == "git stat");
    assert!(!window.shows("completion-menu", cx));
    window.press("enter", cx);
    window.wait("hidden enter", cx, |_| server.typed().ends_with('\r'));
    cx.read(|cx| assert!(data(cx).history.is_empty()));
}

#[gpui_kit::test]
fn tab_inserts_the_first_suggestion(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    window.input("git stat", cx);
    window.wait_for("completion-menu", cx);
    window.press("tab", cx);
    window.wait("completed command", cx, |_| server.typed() == "git status");
}

#[gpui_kit::test]
fn selecting_beyond_the_edge_scrolls(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    let text = format!("first\r\n{}last", "line\r\n".repeat(80));
    window.input(&text, cx);
    window.wait("echo", cx, |_| server.typed() == text);
    window.wait("terminal", cx, |cx| !window.shows("connecting", cx));
    window.act(cx, |window, _| window.activate_window());
    cx.run_until_parked();
    window.act(cx, |window, _| assert!(window.is_window_active()));
    let mut area = None;
    window.act(cx, |window, cx| {
        let bounds = window.find("terminal").bounds();
        window.pointer_down(bounds.center(), MouseButton::Left, cx);
        area = Some(bounds);
    });
    let area = area.expect("terminal");
    let above = point(area.origin.x + px(8.), area.origin.y - px(30.));
    window.act(cx, |window, cx| {
        window.pointer_move(above, Some(MouseButton::Left), cx);
    });
    for _ in 0..100 {
        cx.executor().advance_clock(Duration::from_millis(50));
        cx.run_until_parked();
    }
    window.act(cx, |window, cx| {
        window.pointer_up(above, MouseButton::Left, cx);
    });
    window.press("ctrl-c", cx);
    let copied = cx.read_from_clipboard().and_then(|item| item.text());
    assert!(copied.is_some_and(|text| text.starts_with("first\nline")));
}

#[gpui_kit::test]
fn ctrl_c_copies_only_a_selection(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    window.input("hello", cx);
    window.wait("typed text", cx, |_| server.typed() == "hello");
    window.wait("terminal", cx, |cx| !window.shows("connecting", cx));
    let word = ClickOptions::new()
        .with_offset(point(px(12.), px(14.)))
        .with_count(2);
    window.act(cx, |window, cx| {
        window.click_with_options("terminal", word, cx);
    });
    window.press("ctrl-c", cx);
    let copied = cx.read_from_clipboard().and_then(|item| item.text());
    assert_eq!(copied.as_deref(), Some("hello"));
    assert_eq!(server.typed(), "hello");
    // The selection is gone, so the program gets the next one.
    window.press("ctrl-c", cx);
    window.wait("interrupt", cx, |_| server.typed() == "hello\x03");
}

#[gpui_kit::test]
fn passive_suggestions_leave_shell_keys_alone(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    window.input("git stat", cx);
    window.wait_for("completion-menu", cx);
    window.press("escape", cx);
    window.press("tab", cx);
    window.press("up", cx);
    window.wait("shell keys", cx, |_| server.typed().ends_with("\t\x1b[A"));
}

#[gpui_kit::test]
fn snippet_completion_cannot_submit_a_trailing_newline(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let id = known_host(&server, cx, |_| {});
    change(cx, |w| {
        w.put(&Snippet {
            id: SnippetId::new(),
            label: "Example".into(),
            package: String::new(),
            script: "example-command --help\r\n".into(),
        })
    });
    window.connect(id, cx);
    window.wait_for_shells(1, cx);
    window.input("example-", cx);
    window.wait_for("completion-menu", cx);
    window.press("ctrl-shift-space", cx);
    window.press("enter", cx);
    window.wait("snippet text", cx, |_| server.typed().ends_with("--help"));
    assert_eq!(server.typed(), "example-command --help");
    cx.update(|cx| settings::update(cx, |s| s.disable_completion = true));
    window.press("enter", cx);
    window.input("example-", cx);
    window.wait("input while disabled", cx, |_| {
        server.typed().ends_with("\rexample-")
    });
    assert!(!window.shows("completion-menu", cx));
    window.press("enter", cx);
    cx.read(|cx| assert!(data(cx).history.is_empty()));
}

#[gpui_kit::test]
fn workspace_templates_save_restore_rename_skip_deleted_and_delete(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let host_a = known_host(&server, cx, |_| {});
    let host_b = known_host(&server, cx, |_| {});

    // Tab 1: host_a split right and then down (3 panes). Tab 2: host_b (1 pane).
    window.connect(host_a, cx);
    window.wait_for_shells(1, cx);
    window.click("split-right", cx);
    window.wait_for_shells(2, cx);
    window.click("split-down", cx);
    window.wait_for_shells(3, cx);
    window.connect(host_b, cx);
    window.wait_for_shells(4, cx);
    assert_eq!(window.tabs(cx), 2);
    cx.read(|cx| assert_eq!(window.workspace.read(cx).pane_count(), 4));

    // Save the current workspace under a name as an encrypted vault record.
    window.click("save-template", cx);
    window.input("OpsTemplateSecret", cx);
    window.click("save", cx);
    let id = cx.read(|cx| {
        assert_eq!(data(cx).templates.len(), 1);
        assert_eq!(data(cx).templates[0].label, "OpsTemplateSecret");
        assert_eq!(data(cx).templates[0].tabs.len(), 2);
        data(cx).templates[0].id
    });
    let bytes = std::fs::read(window.dir.path().join("vault.db")).expect("vault");
    assert!(
        !bytes
            .windows(b"OpsTemplateSecret".len())
            .any(|w| w == b"OpsTemplateSecret")
    );

    // Rename the saved template.
    window.press("secondary-a", cx);
    window.input("Renamed Ops", cx);
    window.click("save", cx);
    cx.read(|cx| assert_eq!(data(cx).templates[0].label, "Renamed Ops"));

    // Close everything, then reopen the template and verify splits and tabs come back.
    window.act(cx, |w, cx| {
        window
            .workspace
            .update(cx, |ws, cx| ws.close_all_tabs(w, cx));
    });
    assert_eq!(window.tabs(cx), 0);
    window.click("open-template", cx);
    window.wait_for_shells(4, cx);
    assert_eq!(window.tabs(cx), 2);
    cx.read(|cx| assert_eq!(window.workspace.read(cx).pane_count(), 4));

    // Delete host_b, close tabs, reopen: host_a's 3-pane split opens and host_b is skipped with a message.
    change(cx, move |w| w.delete::<Host>(host_b.uuid()));
    let mut before_notes = 0;
    window.act(cx, |w, cx| {
        before_notes = w.notifications(cx).len();
        window
            .workspace
            .update(cx, |ws, cx| ws.close_all_tabs(w, cx));
    });
    window.act(cx, |w, cx| {
        window
            .workspace
            .update(cx, |ws, cx| ws.open_template(id, w, cx));
    });
    window.wait_for_shells(3, cx);
    assert_eq!(window.tabs(cx), 1);
    cx.read(|cx| assert_eq!(window.workspace.read(cx).pane_count(), 3));
    let mut after_notes = 0;
    window.act(cx, |w, cx| after_notes = w.notifications(cx).len());
    assert_eq!(after_notes, before_notes + 1);

    // Delete host_a too: reopening opens no tabs and pushes a warning notification.
    change(cx, move |w| w.delete::<Host>(host_a.uuid()));
    window.act(cx, |w, cx| {
        window
            .workspace
            .update(cx, |ws, cx| ws.close_all_tabs(w, cx));
        before_notes = w.notifications(cx).len();
        window
            .workspace
            .update(cx, |ws, cx| ws.open_template(id, w, cx));
    });
    assert_eq!(window.tabs(cx), 0);
    window.act(cx, |w, cx| after_notes = w.notifications(cx).len());
    assert_eq!(after_notes, before_notes + 1);

    // Delete the template record.
    change(cx, move |w| w.delete::<WorkspaceTemplate>(id.uuid()));
    cx.read(|cx| assert!(data(cx).templates.is_empty()));
}

#[gpui_kit::test]
fn custom_shortcuts_rebind_conflicts_refuse_unusable_and_reset(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    let host = known_host(&server, cx, |_| {});
    window.connect(host, cx);
    window.wait_for_shells(1, cx);

    // Open the custom shortcuts page.
    window.click("shortcuts", cx);
    window.wait_for("shortcut-new_terminal", cx);

    // Unusable combinations (plain letters, Shift+letter, Tab, Enter) are refused.
    window.click("shortcut-new_terminal", cx);
    for bad in ["a", "shift-a", "tab", "enter"] {
        window.press(bad, cx);
        assert!(window.shows("form-error", cx), "expected error for {bad}");
        cx.read(|cx| {
            assert!(
                !shortcuts::current(cx).is_custom(shortcuts::ShortcutAction::NewTerminal),
                "{bad} must not be accepted"
            );
        });
    }
    window.press("escape", cx);

    // Rebind NewTerminal to alt-t.
    window.click("shortcut-new_terminal", cx);
    window.press("alt-t", cx);
    assert!(!window.shows("form-error", cx));
    cx.read(|cx| {
        assert_eq!(
            shortcuts::current(cx).binding_str(shortcuts::ShortcutAction::NewTerminal),
            "alt-t"
        );
        assert_eq!(
            settings::settings(cx)
                .shortcuts
                .get("new_terminal")
                .map(String::as_str),
            Some("alt-t")
        );
    });

    // Switch back to the SSH terminal: unassigned keys (including old default) still reach the shell.
    window.act(cx, |w, cx| {
        window
            .workspace
            .update(cx, |ws, cx| ws.activate_first_tab(w, cx));
    });
    window.input("z", cx);
    window.wait("plain letter", cx, |_| server.typed() == "z");
    window.press("ctrl-c", cx);
    window.wait("ctrl-c", cx, |_| server.typed() == "z\x03");
    #[cfg(not(target_os = "macos"))]
    {
        window.press("ctrl-shift-t", cx);
        window.wait("old default sent to shell", cx, |_| {
            server.typed() == "z\x03\x14"
        });
        assert_eq!(window.tabs(cx), 1);
    }

    // The newly bound shortcut triggers NewTerminal.
    window.press("alt-t", cx);
    assert_eq!(window.tabs(cx), 2);

    // Assigning the same key to another action shows conflicts on both rows.
    window.click("shortcuts", cx);
    window.click("shortcut-copy", cx);
    window.press("alt-t", cx);
    cx.read(|cx| assert!(shortcuts::current(cx).has_conflicts()));
    assert!(window.shows("shortcut-conflicts", cx));
    assert!(window.shows("conflict-copy", cx));
    assert!(window.shows("conflict-new_terminal", cx));

    // Resetting one shortcut resolves the conflict and leaves the other custom binding intact.
    window.click("reset-copy", cx);
    cx.read(|cx| {
        assert!(!shortcuts::current(cx).has_conflicts());
        assert!(!shortcuts::current(cx).is_custom(shortcuts::ShortcutAction::Copy));
        assert!(shortcuts::current(cx).is_custom(shortcuts::ShortcutAction::NewTerminal));
    });
    assert!(!window.shows("shortcut-conflicts", cx));

    // Resetting all shortcuts restores every binding to its default.
    window.click("reset-all-shortcuts", cx);
    cx.read(|cx| assert!(!shortcuts::current(cx).has_custom()));
}

/// Whatever the editor does not show for a protocol could not be corrected or removed.
#[gpui_kit::test]
fn saving_leaves_out_what_the_protocol_does_not_use(cx: &mut TestAppContext) {
    let window = open(cx);
    let login = Identity {
        id: IdentityId::new(),
        label: String::new(),
        username: "admin".into(),
        password: Some(Secret::new("secret")),
        key: None,
    };
    let host = Host {
        id: HostId::new(),
        label: "switch".into(),
        address: "192.0.2.1".into(),
        protocol: Protocol::Telnet,
        group: None,
        tags: Vec::new(),
        notes: String::new(),
        settings: Settings {
            port: Some(2323),
            identity: Some(login.id),
            agent_forwarding: Some(true),
            keepalive_seconds: Some(5),
            environment: vec![("A".into(), "b".into())],
            ..Settings::default()
        },
    };
    let id = host.id;
    change(cx, move |w| {
        w.put(&login)?;
        w.put(&host)
    });
    let workspace = window.workspace.clone();
    window.act(cx, |window, cx| {
        workspace.update(cx, |this, cx| this.open(Item::Host(id), window, cx));
    });
    window.click("save", cx);
    cx.read(|cx| {
        let expected = Settings {
            port: Some(2323),
            ..Settings::default()
        };
        assert_eq!(data(cx).host(id).expect("host").settings, expected);
        assert!(data(cx).identities.is_empty());
    });
}

#[gpui_kit::test]
fn home_orders_successful_connections_across_groups_and_unlock(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let window = open(cx);
    let one = Server::start();
    let two = Server::start();
    let a = known_host(&one, cx, |_| {});
    let b = known_host(&two, cx, |_| {});
    let mut second = cx.read(|cx| data(cx).host(b).expect("host").clone());
    let group = folder("work", None);
    second.group = Some(group.id);
    let unused = place("another server", Some(group.id));
    let c = unused.id;
    change(cx, move |w| {
        w.put(&group)?;
        w.put(&second)?;
        w.put(&unused)
    });
    let order = |cx: &TestAppContext| cx.read(|cx| window.workspace.read(cx).home_hosts());
    assert_eq!(order(cx), [a, c, b]);
    window.connect(a, cx);
    window.wait_for_shells(1, cx);
    window.connect(b, cx);
    window.wait_for_shells(2, cx);
    window.click("home", cx);
    assert_eq!(order(cx), [b, c, a]);
    window.click("home-search", cx);
    window.input("server", cx);
    assert_eq!(order(cx), [b, c, a]);
    cx.update(|cx| {
        store(cx)
            .update(cx, |store, cx| {
                store.set_password(Some(Secret::new("p")), cx)
            })
            .detach()
    });
    cx.run_until_parked();
    cx.update(|cx| store(cx).update(cx, |store, cx| store.lock(cx)).detach());
    window.wait_for("unlock", cx);
    window.input("p", cx);
    window.click("unlock", cx);
    window.wait_for("home-page", cx);
    assert_eq!(order(cx), [b, c, a]);
    window.click(("home-card", 1usize), cx);
    let written = cx.read(|cx| data(cx).uses[&a].written);
    cx.update(|cx| store::connected(a, cx));
    cx.run_until_parked();
    assert_eq!(order(cx), [a, b, c]);
    cx.read(|cx| {
        assert_eq!(
            window.workspace.read(cx).home_selection(),
            Some(Item::Host(b))
        );
        assert_eq!(data(cx).uses[&a].written, written);
    });
    cx.executor().advance_clock(Duration::from_secs(61));
    cx.run_until_parked();
    cx.read(|cx| assert!(data(cx).uses[&a].written > written));
}

#[gpui_kit::test]
fn home_lists_nested_hosts_and_searches_all_groups(cx: &mut TestAppContext) {
    let window = open(cx);
    assert!(window.shows("home-page", cx));
    let outer = folder("outer", None);
    let inner = folder("inner", Some(outer.id));
    change(cx, move |w| {
        w.put(&outer)?;
        w.put(&inner)?;
        w.put(&place("first", Some(outer.id)))?;
        w.put(&place("second", Some(inner.id)))?;
        w.put(&place("third", None))
    });
    window.act(cx, |w, _| {
        w.find(("home-card", 3usize));
    });
    window.click(("home-card", 0usize), cx);
    window.click("home-search", cx);
    window.input("inner second", cx);
    window.act(cx, |w, _| {
        w.find(("home-card", 0usize));
        assert!(w.try_find(("home-card", 1usize)).is_none());
    });
    window.input("missing", cx);
    window.act(cx, |w, _| {
        assert!(w.try_find(("home-card", 0usize)).is_none())
    });
}

#[gpui_kit::test]
fn home_opens_host_and_group_menus(cx: &mut TestAppContext) {
    let window = open(cx);
    change(cx, |w| {
        w.put(&folder("group", None))?;
        w.put(&place("server", None))
    });
    for card in 0..2usize {
        window.act(cx, |w, cx| {
            w.click_with_options(
                ("home-card", card),
                ClickOptions::new().with_button(MouseButton::Right),
                cx,
            )
        });
        window.wait_for("popup-menu", cx);
        window.press("escape", cx);
    }
}

#[gpui_kit::test]
fn the_side_panel_opens_on_the_home_page_only_when_asked(cx: &mut TestAppContext) {
    let window = open(cx);
    change(cx, |w| w.put(&place("server", None)));
    let shown = |cx: &TestAppContext| cx.read(|cx| window.workspace.read(cx).panel_shown());
    assert!(!shown(cx));
    window.click(("section", Section::Hosts as usize), cx);
    assert!(shown(cx));
    window.click("home", cx);
    assert!(!shown(cx));
    window.click("settings", cx);
    assert!(shown(cx));
}

#[gpui_kit::test]
fn home_double_click_connects_and_home_keeps_the_session(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let server = Server::start();
    let window = open(cx);
    known_host(&server, cx, |_| {});
    window.click(("home-card", 0usize), cx);
    assert_eq!(window.tabs(cx), 0);
    window.act(cx, |w, cx| {
        w.click_with_options(("home-card", 0usize), ClickOptions::new().with_count(2), cx)
    });
    window.wait_for_shells(1, cx);
    let id = window.tab_ids(cx)[0];
    window.click("home", cx);
    assert!(window.shows("home-page", cx));
    window.act(cx, |w, _| {
        w.find(("online", 0usize));
    });
    window.click(("tab", id), cx);
    assert!(window.shows("terminal", cx));
    window.wait_for_shells(1, cx);
}

#[gpui_kit::test]
fn home_keyboard_opens_the_selected_group(cx: &mut TestAppContext) {
    let window = open(cx);
    change(cx, |w| w.put(&folder("servers", None)));
    window.click("home", cx);
    window.press("right", cx);
    window.press("enter", cx);
    assert!(window.shows("home-back", cx));
    window.click("home-back", cx);
    assert!(!window.shows("home-back", cx));
}

#[gpui_kit::test]
fn snippet_batch_window(cx: &mut TestAppContext) {
    use termirust_i18n::Msg;
    cx.executor().allow_parking();
    let window = open(cx);
    let first = Server::start();
    let second = Server::configured(7, server::Echo::On);
    let mut changed = Server::start();
    changed.key = second.key.clone();
    let a = known_host(&first, cx, |_| {});
    let b = known_host(&second, cx, |_| {});
    let c = known_host(&changed, cx, |_| {});
    let workspace = &window.workspace;
    let mut view = None;
    window.act(cx, |window, cx| {
        view = Some(workspace.update(cx, |this, cx| {
            this.test_batch(vec![a, b, c], "batch-test", window, cx)
        }))
    });
    window.wait("batch outcomes", cx, |cx| {
        cx.read(|cx| {
            let rows = workspace.read(cx).batch_states(cx);
            rows.len() == 3
                && rows[0].1 == Some(0)
                && rows[1].1 == Some(7)
                && matches!(rows[2].0, Msg::BatchLogin)
        })
    });
    cx.read(|cx| {
        let rows = workspace.read(cx).batch_states(cx);
        assert!(rows[0].2 && rows[0].3.starts_with("hello"));
        assert!(!rows[1].2);
        assert!(changed.typed().is_empty());
    });
    assert!(!window.shows("cancel-batch", cx));
    assert!(window.shows("retry-batch", cx));
    // A retry does not follow a host to another address. Everything else can run again.
    let kept = cx.read(|cx| data(cx).host(b).expect("host").clone());
    let mut moved = kept.clone();
    moved.settings.port = Some(first.port);
    change(cx, move |w| w.put(&moved));
    window.click("retry-batch", cx);
    assert!(!window.shows("run-script", cx));
    change(cx, move |w| w.put(&kept));
    window.click("retry-batch", cx);
    assert!(window.shows("run-script", cx));
    window.click("cancel-script", cx);
    // Neither does one that is already waiting for the confirmation.
    let kept = cx.read(|cx| data(cx).host(b).expect("host").clone());
    let mut moved = kept.clone();
    moved.settings.port = Some(first.port);
    window.click("retry-batch", cx);
    change(cx, move |w| w.put(&moved));
    let ran = first.typed();
    window.click("run-script", cx);
    window.wait("refused", cx, |cx| {
        cx.read(|cx| {
            let rows = workspace.read(cx).batch_states(cx);
            rows.iter().any(|r| matches!(r.0, Msg::BatchStale))
        })
    });
    assert_eq!(first.typed(), ran);
    window.act(cx, |window, cx| {
        workspace.update(cx, |this, cx| this.close_test_batch(window, cx))
    });
    change(cx, move |w| w.put(&kept));
    window.click(("expand", 0usize), cx);
    cx.read(|cx| assert_eq!(workspace.read(cx).expanded_lines(cx), 256));
    window.act(cx, |window, _| {
        assert!(window.try_find(("expand", 1usize)).is_none())
    });
    window.click(("filter", 3usize), cx);
    window.act(cx, |window, _| {
        assert!(window.try_find(("expand", 0usize)).is_none())
    });
    window.act(cx, |window, cx| {
        workspace.update(cx, |this, cx| {
            this.test_batch(vec![a], "batch-wait", window, cx);
        });
    });
    window.wait("partial output", cx, |cx| {
        cx.read(|cx| workspace.read(cx).received_partial(cx))
    });
    window.click("cancel-batch", cx);
    cx.read(|cx| assert_eq!(workspace.read(cx).batch_states(cx)[0].3, "partial"));
    cx.read(|cx| {
        assert!(matches!(
            workspace.read(cx).batch_states(cx)[0].0,
            Msg::BatchCancelled
        ))
    });
    let mut pending = None;
    window.act(cx, |window, cx| {
        pending = Some(workspace.update(cx, |this, cx| {
            this.test_batch(vec![b], "batch-wait", window, cx)
        }))
    });
    window.wait("second running", cx, |_| {
        second.typed().ends_with("batch-wait")
    });
    window.act(cx, |window, cx| {
        workspace.update(cx, |this, cx| this.close_test_batch(window, cx))
    });
    window.wait("released pending tab", cx, |_| {
        pending.as_ref().expect("pending tab").upgrade().is_none()
    });
    window.act(cx, |_, cx| {
        store(cx)
            .update(cx, |store, cx| {
                store.set_password(Some(Secret::new("p")), cx)
            })
            .detach()
    });
    window.act(cx, |_, cx| {
        store(cx).update(cx, |store, cx| store.lock(cx)).detach()
    });
    window.wait("released output", cx, |_| {
        view.as_ref().expect("results tab").upgrade().is_none()
    });
}

#[gpui_kit::test]
fn snippet_batch_confirmation(cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    let window = open(cx);
    let server = Server::start();
    let host = known_host(&server, cx, |_| {});
    change(cx, move |w| {
        w.put(&Snippet {
            id: SnippetId::new(),
            label: "check".into(),
            package: String::new(),
            script: "check {{name=sample}}".into(),
        })
    });
    window.act(cx, |win, cx| {
        window
            .workspace
            .update(cx, |this, cx| this.batch(&[Item::Host(host)], win, cx))
    });
    window.click(("pick", 0usize), cx);
    window.click("review", cx);
    assert!(server.typed().is_empty());
    window.click("run-script", cx);
    window.wait("confirmed exec", cx, |_| server.typed() == "check sample");
}
