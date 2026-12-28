//! The first start: a few preferences before anything else, all with a sensible default.

use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::{ActiveTheme as _, Disableable as _, Icon, Sizable as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;

use crate::choices;
use crate::i18n::t;
use crate::settings;
use crate::sign_in::{Outcome, Purpose, SignInForm};
use crate::sync::{error_text, sync};
use crate::sync_page::render_pairing;
use crate::updates::updates;

pub struct Done;

pub struct Setup {
    fonts: Entity<crate::form::Choices<Option<String>>>,
    focus: FocusHandle,
    sign_in: Option<Entity<SignInForm>>,
    _sync: Subscription,
}

impl EventEmitter<Done> for Setup {}

impl Setup {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        Self {
            fonts: choices::fonts(window, cx),
            focus,
            sign_in: None,
            _sync: cx.observe(&sync(cx), |_, _, cx| cx.notify()),
        }
    }

    fn open_sign_in(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let form = cx.new(|cx| SignInForm::new(Purpose::SignIn, "", window, cx));
        cx.subscribe_in(&form, window, |this, _, _: &Outcome, window, cx| {
            this.sign_in = None;
            this.focus.focus(window, cx);
            cx.notify();
        })
        .detach();
        self.sign_in = Some(form);
        cx.notify();
    }

    /// Whoever has a server gets everything from there at once.
    fn render_server(&self, cx: &Context<Self>) -> Div {
        let state = sync(cx).read(cx);
        let is_on = state.status.is_some();
        let hint = match is_on {
            true => Msg::SetupServerDone,
            false => Msg::SetupServerHint,
        };
        let open = Button::new("setup-server")
            .outline()
            .label(t(Msg::SignIn, cx))
            .on_click(cx.listener(|this, _, window, cx| this.open_sign_in(window, cx)));
        let buttons = div().when(!is_on && self.sign_in.is_none(), |this| this.child(open));
        let form = self.sign_in.as_ref().filter(|_| !is_on);
        preference(Msg::SetupServer, Some(hint), buttons, cx)
            .map(|this| match &state.pairing {
                Some(pairing) => this.child(render_pairing(pairing, cx)),
                None => this.children(form.cloned()),
            })
            // Everything is here, but this computer could not send anything yet.
            .when_some(state.error.as_ref().filter(|_| is_on), |this, error| {
                let error = error_text(error, cx);
                this.child(div().text_sm().text_color(cx.theme().danger).child(error))
            })
    }

    fn finish(&mut self, cx: &mut Context<Self>) {
        // There can be a question left to answer.
        if sync(cx).read(cx).busy {
            return;
        }
        settings::update(cx, |s| s.setup_pending = false);
        // Nobody was asked before the user could say no.
        updates(cx).update(cx, |updates, cx| updates.check_if_wanted(cx));
        cx.emit(Done);
    }
}

fn preference(title: Msg, hint: Option<Msg>, buttons: Div, cx: &App) -> Div {
    let theme = cx.theme();
    v_flex()
        .gap_2()
        .py_4()
        .border_t_1()
        .border_color(theme.border)
        .child(
            h_flex()
                .flex_wrap()
                .justify_between()
                .gap_3()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(t(title, cx)),
                )
                .child(buttons),
        )
        .when_some(hint, |this, hint| {
            this.child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(t(hint, cx)),
            )
        })
}

impl Render for Setup {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let muted = theme.muted_foreground;
        let preferences = [
            (Msg::SettingsLanguage, None, choices::languages(cx)),
            (Msg::SettingsAppearance, None, choices::themes(cx)),
            (Msg::Terminal, None, choices::terminal(&self.fonts, cx)),
            (
                Msg::RightClick,
                Some(Msg::RightClickHint),
                choices::right_click(cx),
            ),
            (
                Msg::Autocomplete,
                Some(Msg::CompletionHint),
                choices::completion(cx),
            ),
            (
                Msg::Updates,
                Some(Msg::UpdatesHint),
                choices::update_check(cx),
            ),
        ]
        .map(|(title, hint, buttons)| preference(title, hint, buttons, cx));
        div()
            .id("setup")
            .size_full()
            .overflow_y_scroll()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                // A key still held from the page before does not count.
                let is_enter = event.keystroke.key == "enter" && !event.is_held;
                if is_enter && this.focus.is_focused(window) {
                    this.finish(cx);
                }
            }))
            .child(
                v_flex()
                    .min_h_full()
                    .items_center()
                    .justify_center()
                    .px_6()
                    .py_8()
                    .child(
                        v_flex()
                            .w_full()
                            .max_w(px(560.))
                            .child(
                                Icon::new(IconName::SquareTerminal)
                                    .large()
                                    .text_color(theme.primary),
                            )
                            .child(
                                div()
                                    .mt_4()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(t(Msg::SetupTitle, cx)),
                            )
                            .child(
                                div()
                                    .mt_1()
                                    .mb_5()
                                    .text_sm()
                                    .text_color(muted)
                                    .child(t(Msg::SetupHint, cx)),
                            )
                            .child(self.render_server(cx))
                            .children(preferences)
                            .child(
                                h_flex().pt_2().child(
                                    Button::new("setup-done")
                                        .primary()
                                        .label(t(Msg::SetupDone, cx))
                                        .disabled(sync(cx).read(cx).busy)
                                        .on_click(cx.listener(|this, _, _, cx| this.finish(cx))),
                                ),
                            ),
                    ),
            )
    }
}
