use gpui::*;
use termirust_i18n::{I18n, Locale, Msg};

struct Current(I18n);

impl Global for Current {}

pub fn init(cx: &mut App) {
    cx.set_global(Current(I18n::new(Locale::system())));
}

pub fn set_locale(locale: Locale, cx: &mut App) {
    cx.set_global(Current(I18n::new(locale)));
    cx.refresh_windows();
}

pub fn i18n(cx: &App) -> &I18n {
    &cx.global::<Current>().0
}

pub fn t(msg: Msg, cx: &App) -> SharedString {
    i18n(cx).text(msg).into()
}
