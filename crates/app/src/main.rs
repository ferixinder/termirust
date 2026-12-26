#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// The macros re-exported by gpui-kit refer to the framework as `gpui`.
extern crate gpui_kit as gpui;

mod assets;
mod i18n;
mod terminal_view;
mod theme;
mod workspace;

use gpui::component::TitleBar;
use gpui::*;

use crate::workspace::Workspace;

fn main() {
    gpui_kit::application()
        .with_assets(assets::AppAssets)
        .run(|cx| {
            gpui_kit::init(cx);
            i18n::init(cx);
            theme::init(cx);
            terminal_view::init(cx);
            workspace::init(cx);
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
