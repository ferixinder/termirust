// Otherwise Windows opens a console next to the app.
#![windows_subsystem = "windows"]

// The macros re-exported by gpui-kit refer to the framework as `gpui`.
extern crate gpui_kit as gpui;

mod assets;
mod backups;
mod browser;
mod choices;
mod connect;
mod credential_editors;
mod deletion;
mod dial;
mod editor;
mod explorer;
mod files_view;
mod form;
mod host_editor;
mod i18n;
mod imports;
mod instance;
mod layout;
mod line;
mod mosh;
mod network_editors;
mod pane;
mod question;
mod recording;
mod settings;
mod settings_page;
mod setup;
mod shortcuts;
mod shortcuts_page;
mod sign_in;
mod store;
mod sync;
mod sync_page;
mod system;
mod templates;
mod terminal_view;
#[cfg(test)]
mod tests;
mod theme;
mod tunnels;
mod unlock;
mod updates;
mod variables;
mod workspace;

use std::sync::Arc;

use gpui::component::TitleBar;
use gpui::*;

use crate::workspace::Workspace;

/// Keeps Windows from loading libraries out of the current directory or `PATH`, where
/// another program could have placed them.
#[cfg(windows)]
#[allow(unsafe_code)]
fn restrict_library_search() {
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, SetDefaultDllDirectories,
    };
    // SAFETY: the function takes a flag and has no other requirements.
    let done = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) };
    assert_ne!(done, 0, "the library search path could not be restricted");
}

fn main() {
    #[cfg(windows)]
    restrict_library_search();
    let dir = settings::data_dir();
    let Some(instance) = instance::start(dir.as_deref()) else {
        return;
    };
    gpui_kit::application()
        .with_assets(assets::AppAssets)
        .run(move |cx| {
            instance.listen(cx);
            gpui_kit::init(cx);
            settings::init(dir, cx);
            i18n::init(cx);
            theme::init(cx);
            store::init(Arc::new(termirust_vault::OsKeychain::default()), cx);
            let connect = || Box::new(termirust_sync_client::Https::default()) as _;
            sync::init(Arc::new(connect), cx);
            tunnels::init(cx);
            shortcuts::init(cx);
            updates::init(updates::Source::github(), cx);
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::centered(None, size(px(1200.), px(760.)), cx)),
                window_min_size: Some(size(px(720.), px(440.))),
                ..TitleBar::window_options()
            };
            gpui_kit::open_window(options, cx, |window, cx| {
                window.set_window_title("termirust");
                cx.new(|cx| Workspace::new(window, cx))
            })
            .detach_and_log_err(cx);
        });
}
