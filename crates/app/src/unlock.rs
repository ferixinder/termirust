//! What is shown while the vault is not open.

use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::input::{InputEvent, InputState};
use gpui::component::{ActiveTheme as _, Icon, Sizable as _, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::Secret;

use crate::editor::vault_error;
use crate::form::{password, password_input};
use crate::i18n::t;
use crate::store::{State, store};

pub struct Unlock {
    password: Entity<InputState>,
    busy: bool,
    error: Option<SharedString>,
    _enter: Subscription,
}

impl Unlock {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let password = password("", window, cx);
        password.update(cx, |input, cx| input.focus(window, cx));
        Self {
            _enter: cx.subscribe_in(&password, window, |this, _, event, window, cx| {
                if let InputEvent::PressEnter { .. } = event {
                    this.unlock(window, cx);
                }
            }),
            password,
            busy: false,
            error: None,
        }
    }

    fn unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let password = Secret::new(self.password.read(cx).value());
        let unlocked = store(cx).update(cx, |store, cx| store.unlock(password, cx));
        self.busy = true;
        self.error = None;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let result = unlocked.await;
            // On success the workspace has already replaced this page.
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                this.error = result.err().map(|err| vault_error(&err, cx));
                this.password.update(cx, |input, cx| {
                    input.set_value("", window, cx);
                    input.focus(window, cx);
                });
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for Unlock {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (title, body, locked) = match &store(cx).read(cx).state {
            State::Opening | State::Open(_) => return div().size_full(),
            State::Locked(_) => (Msg::UnlockTitle, None, true),
            State::Failed(err) => (Msg::VaultFailed, Some(vault_error(err, cx)), false),
        };
        let theme = cx.theme();
        v_flex().size_full().items_center().justify_center().child(
            v_flex()
                .w(px(320.))
                .gap_4()
                .child(
                    Icon::new(IconName::LockKeyhole)
                        .large()
                        .text_color(theme.primary),
                )
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(t(title, cx)),
                )
                .children(body.map(|body| {
                    div()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(body)
                }))
                .when(locked, |this| {
                    this.child(password_input(Msg::MasterPassword, &self.password, cx))
                        .children(
                            self.error
                                .clone()
                                .map(|error| div().text_sm().text_color(theme.danger).child(error)),
                        )
                        .child(
                            Button::new("unlock")
                                .primary()
                                .label(t(Msg::Unlock, cx))
                                .loading(self.busy)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.unlock(window, cx);
                                })),
                        )
                }),
        )
    }
}
