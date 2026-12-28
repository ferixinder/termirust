//! Preferences shared by settings and first start.

use gpui::component::button::Button;
use gpui::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui::component::{Selectable as _, h_flex};
use gpui::*;
use termirust_i18n::{Locale, Msg};

use crate::i18n::{i18n, set_locale, t};
use crate::settings::{self, settings};
use crate::theme::{self, ThemeChoice};
use crate::updates::updates;

fn choice(id: impl Into<ElementId>, label: SharedString, selected: bool) -> Button {
    Button::new(id).outline().label(label).selected(selected)
}

fn choices(buttons: impl IntoIterator<Item = Button>) -> Div {
    h_flex().flex_wrap().gap_2().children(buttons)
}

pub fn themes(cx: &App) -> Div {
    let label = |value: ThemeChoice, cx: &App| match value {
        ThemeChoice::System => t(Msg::ThemeSystem, cx),
        ThemeChoice::Light => t(Msg::ThemeLight, cx),
        ThemeChoice::Dark => t(Msg::ThemeDark, cx),
        _ => value.name().into(),
    };
    h_flex().child(
        Button::new("theme")
            .outline()
            .label(label(theme::choice(cx), cx))
            .dropdown_menu(move |menu, _, cx| {
                ThemeChoice::ALL.into_iter().fold(menu, |menu, value| {
                    menu.item(
                        PopupMenuItem::new(label(value, cx))
                            .checked(theme::choice(cx) == value)
                            .on_click(move |_, _, cx| theme::set_choice(value, cx)),
                    )
                })
            }),
    )
}

pub fn languages(cx: &App) -> Div {
    let current = i18n(cx).locale();
    choices(Locale::ALL.map(|value| {
        let id = ("language", value as usize);
        choice(id, value.name().into(), current == value)
            .on_click(move |_, _, cx| set_locale(value, cx))
    }))
}

pub fn right_click(cx: &App) -> Div {
    let current = settings(cx).right_click_menu;
    choices(
        [
            (false, Msg::RightClickCopyPaste),
            (true, Msg::RightClickMenu),
        ]
        .map(|(menu, label)| {
            let id = ("right-click", usize::from(menu));
            choice(id, t(label, cx), current == menu).on_click(move |_, _, cx| {
                settings::update(cx, |s| s.right_click_menu = menu);
                cx.refresh_windows();
            })
        }),
    )
}

/// `change` gets whether the preference is off, as the settings store it.
fn on_off(id: &'static str, off: bool, change: fn(bool, &mut App), cx: &App) -> Div {
    choices([(false, Msg::On), (true, Msg::Off)].map(|(value, label)| {
        choice((id, usize::from(value)), t(label, cx), off == value).on_click(move |_, _, cx| {
            change(value, cx);
            cx.refresh_windows();
        })
    }))
}

pub fn completion(cx: &App) -> Div {
    let off = settings(cx).disable_completion;
    let change = |off, cx: &mut App| settings::update(cx, |s| s.disable_completion = off);
    on_off("completion", off, change, cx)
}

pub fn update_check(cx: &App) -> Div {
    let off = settings(cx).disable_update_check;
    let change = |off, cx: &mut App| {
        settings::update(cx, |s| s.disable_update_check = off);
        updates(cx).update(cx, |updates, cx| updates.check_if_wanted(cx));
    };
    on_off("update-check", off, change, cx)
}
