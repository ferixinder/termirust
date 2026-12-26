//! Uses the whole window without a screen.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use gpui_kit::test::TestWindowExt as _;
use gpui_kit::{AnyWindowHandle, App, AppContext as _, TestAppContext, WindowOptions};
use termirust_vault::{DeviceKeys, Result, Secret};
use zeroize::Zeroizing;

use crate::store::{State, data, store};
use crate::workspace::Workspace;
use crate::{i18n, settings, store, terminal_view, theme, workspace};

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

struct Window {
    handle: AnyWindowHandle,
    _dir: tempfile::TempDir,
}

fn open(cx: &mut TestAppContext) -> Window {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().to_owned();
    cx.update(|cx| {
        gpui_kit::init(cx);
        settings::init(Some(path), cx);
        i18n::init(cx);
        theme::init(cx);
        store::init(Arc::new(MemoryKeys::default()), cx);
        terminal_view::init(cx);
        workspace::init(cx);
        gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
            cx.new(|cx| Workspace::new(window, cx))
        })
        .detach();
    });
    cx.run_until_parked();
    let handle = cx.update(|cx| cx.windows()[0]);
    Window { handle, _dir: dir }
}

impl Window {
    fn click(&self, id: &'static str, cx: &mut TestAppContext) {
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

    fn shows(&self, id: &'static str, cx: &mut TestAppContext) -> bool {
        let mut shown = false;
        self.act(cx, |window, _| shown = window.try_find(id).is_some());
        shown
    }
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
    cx.update(|cx| store(cx).update(cx, |store, cx| store.lock(cx)))
        .expect("locked");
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
}
