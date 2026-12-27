//! Building blocks for the edit forms.

use gpui::component::input::{Input, InputState, Textarea, TextareaState};
use gpui::component::searchable_list::{SearchableListItem, SearchableVec};
use gpui::component::select::{Select, SelectState};
use gpui::component::{ActiveTheme as _, IndexPath, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;

use crate::i18n::t;

/// One entry of a drop-down list.
#[derive(Clone)]
pub struct Choice<T> {
    pub value: T,
    pub title: SharedString,
}

impl<T: Clone + PartialEq> SearchableListItem for Choice<T> {
    type Value = T;

    fn title(&self) -> SharedString {
        self.title.clone()
    }

    fn value(&self) -> &T {
        &self.value
    }
}

pub type Choices<T> = SelectState<SearchableVec<Choice<T>>>;

/// A drop-down list. `none` is the title of the entry that selects nothing.
pub fn choices<T: Clone + PartialEq + 'static>(
    items: impl IntoIterator<Item = (T, String)>,
    none: SharedString,
    selected: Option<T>,
    window: &mut Window,
    cx: &mut App,
) -> Entity<Choices<Option<T>>> {
    let mut entries = vec![Choice {
        value: None,
        title: none,
    }];
    entries.extend(items.into_iter().map(|(value, title)| Choice {
        value: Some(value),
        title: title.into(),
    }));
    // Saving the form must not turn a proxy that is gone into no proxy at all.
    if !entries.iter().any(|entry| entry.value == selected) {
        entries.push(Choice {
            value: selected.clone(),
            title: t(Msg::MissingEntry, cx),
        });
    }
    list(entries, &selected, window, cx)
}

/// A drop-down list in which something is always selected.
pub fn options<T: Clone + PartialEq + 'static>(
    items: impl IntoIterator<Item = (T, String)>,
    selected: &T,
    window: &mut Window,
    cx: &mut App,
) -> Entity<Choices<T>> {
    let entries = items.into_iter().map(|(value, title)| Choice {
        value,
        title: title.into(),
    });
    list(entries.collect(), selected, window, cx)
}

fn list<T: Clone + PartialEq + 'static>(
    entries: Vec<Choice<T>>,
    selected: &T,
    window: &mut Window,
    cx: &mut App,
) -> Entity<Choices<T>> {
    let index = entries
        .iter()
        .position(|entry| entry.value == *selected)
        .unwrap_or(0);
    let searchable = entries.len() > 8;
    cx.new(|cx| {
        let index = Some(IndexPath::default().row(index));
        SelectState::new(SearchableVec::new(entries), index, window, cx).searchable(searchable)
    })
}

pub fn chosen<T: Clone + PartialEq + 'static>(
    choices: &Entity<Choices<Option<T>>>,
    cx: &App,
) -> Option<T> {
    choices.read(cx).selected_value().cloned().flatten()
}

pub fn picked<T: Clone + PartialEq + 'static>(choices: &Entity<Choices<T>>, cx: &App) -> Option<T> {
    choices.read(cx).selected_value().cloned()
}

pub fn text(value: &str, window: &mut Window, cx: &mut App) -> Entity<InputState> {
    let value = value.to_owned();
    cx.new(|cx| InputState::new(window, cx).default_value(value))
}

pub fn password(value: &str, window: &mut Window, cx: &mut App) -> Entity<InputState> {
    let value = value.to_owned();
    cx.new(|cx| {
        InputState::new(window, cx)
            .masked(true)
            .default_value(value)
    })
}

pub fn area(value: &str, window: &mut Window, cx: &mut App) -> Entity<TextareaState> {
    let value = value.to_owned();
    cx.new(|cx| TextareaState::new(window, cx).default_value(value))
}

pub fn value(input: &Entity<InputState>, cx: &App) -> String {
    input.read(cx).value().trim().to_owned()
}

/// A label with a control below it.
pub fn field(label: Msg, control: impl IntoElement, cx: &App) -> Div {
    v_flex()
        .flex_1()
        .min_w_0()
        .gap_1()
        .child(
            div()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .child(t(label, cx)),
        )
        .child(control)
}

pub fn input(label: Msg, state: &Entity<InputState>, cx: &App) -> Div {
    field(label, Input::new(state).aria_label(t(label, cx)), cx)
}

pub fn password_input(label: Msg, state: &Entity<InputState>, cx: &App) -> Div {
    let control = Input::new(state).mask_toggle().aria_label(t(label, cx));
    field(label, control, cx)
}

pub fn textarea(label: Msg, state: &Entity<TextareaState>, height: f32, cx: &App) -> Div {
    let control = Textarea::new(state)
        .h(px(height))
        .aria_label(t(label, cx))
        .font_family(cx.theme().mono_font_family.clone())
        .text_sm();
    field(label, control, cx)
}

pub fn select<T: Clone + PartialEq + 'static>(
    label: Msg,
    state: &Entity<Choices<T>>,
    cx: &App,
) -> Div {
    let control = Select::new(state).accessibility_label(t(label, cx));
    field(label, control, cx)
}

pub fn row(children: impl IntoIterator<Item = Div>) -> Div {
    h_flex().w_full().items_start().gap_3().children(children)
}

/// A titled block of fields.
pub fn section(title: Msg, hint: Option<Msg>, cx: &App) -> Div {
    let theme = cx.theme();
    v_flex()
        .w_full()
        .gap_3()
        .pt_4()
        .border_t_1()
        .border_color(theme.border)
        .child(
            v_flex()
                .gap_1()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(t(title, cx)),
                )
                .when_some(hint, |this, hint| {
                    this.child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(t(hint, cx)),
                    )
                }),
        )
}

/// The heading with buttons that all detail pages share.
pub fn frame(
    title: SharedString,
    subtitle: Option<SharedString>,
    buttons: impl IntoIterator<Item = AnyElement>,
    error: Option<SharedString>,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    v_flex()
        .size_full()
        .child(
            h_flex()
                .flex_shrink_0()
                .h(px(56.))
                .px_6()
                .gap_2()
                .border_b_1()
                .border_color(theme.border)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .truncate()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(title),
                        )
                        .when_some(subtitle, |this, subtitle| {
                            this.child(
                                div()
                                    .truncate()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(subtitle),
                            )
                        }),
                )
                .children(buttons),
        )
        .when_some(error, |this, error| {
            this.child(
                div()
                    .id("form-error")
                    .flex_shrink_0()
                    .px_6()
                    .py_2()
                    .text_sm()
                    .bg(theme.danger.opacity(0.12))
                    .text_color(theme.danger)
                    .child(error)
                    .test_support(),
            )
        })
}

/// A page with a scrolling form.
pub fn page(
    id: &'static str,
    title: SharedString,
    subtitle: Option<SharedString>,
    buttons: impl IntoIterator<Item = AnyElement>,
    error: Option<SharedString>,
    content: impl IntoIterator<Item = AnyElement>,
    cx: &App,
) -> Div {
    frame(title, subtitle, buttons, error, cx).child(
        div().id(id).flex_1().min_h_0().overflow_y_scroll().child(
            v_flex()
                .max_w(px(680.))
                .px_6()
                .py_5()
                .gap_5()
                .children(content),
        ),
    )
}
