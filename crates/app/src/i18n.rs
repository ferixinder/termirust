use gpui::*;
use termirust_i18n::{I18n, Locale, Msg};

use crate::settings;

struct Current(I18n);

impl Global for Current {}

pub fn init(cx: &mut App) {
    let chosen = settings::settings(cx).language.as_deref();
    let locale = chosen.map_or_else(Locale::system, Locale::from_tag);
    cx.set_global(Current(I18n::new(locale)));
}

pub fn set_locale(locale: Locale, cx: &mut App) {
    settings::update(cx, |settings| settings.language = Some(locale.tag().into()));
    cx.set_global(Current(I18n::new(locale)));
    cx.refresh_windows();
}

pub fn i18n(cx: &App) -> &I18n {
    &cx.global::<Current>().0
}

pub fn t(msg: Msg, cx: &App) -> SharedString {
    i18n(cx).text(msg).into()
}
