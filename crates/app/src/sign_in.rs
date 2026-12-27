//! The form for the user name and password that open the synced vault on a new computer.

use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::input::{InputEvent, InputState};
use gpui::component::spinner::Spinner;
use gpui::component::{ActiveTheme as _, Disableable as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_sync_client::{check_password, generate_password};
use zeroize::Zeroizing;

use crate::form::{input, password, password_input, text, value};
use crate::i18n::t;
use crate::sync::{Command, error_text, send, sync};
use crate::sync_page::{card, scope_choice, small};

#[derive(Clone, Copy, PartialEq)]
pub enum Purpose {
    /// This computer is new and takes over what the server has.
    SignIn,
    /// Sets the password for computers that come later.
    Set,
    /// The same, because one that knows the password so far was removed.
    AfterRemoval,
}

pub enum Outcome {
    Done,
    Cancelled,
}

pub struct SignInForm {
    purpose: Purpose,
    address: Entity<InputState>,
    name: Entity<InputState>,
    password: Entity<InputState>,
    /// Shown until the form is gone, because it has to be written down.
    suggested: Option<Zeroizing<String>>,
    /// Whether the answer to this form is still missing.
    is_sent: bool,
    /// Whether the last error belongs to this form.
    has_answer: bool,
    error: Option<SharedString>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<Outcome> for SignInForm {}

impl SignInForm {
    /// `user` is the name so far.
    pub fn new(purpose: Purpose, user: &str, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let address = text("", window, cx);
        let name = text(user, window, cx);
        let password = password("", window, cx);
        let first = match purpose {
            Purpose::SignIn => &address,
            _ if user.is_empty() => &name,
            _ => &password,
        };
        first.update(cx, |input, cx| input.focus(window, cx));
        let mut subscriptions: Vec<_> = [&address, &name, &password]
            .map(|input| {
                cx.subscribe(input, |this: &mut Self, _, event, cx| match event {
                    InputEvent::PressEnter { .. } => this.submit(cx),
                    InputEvent::Change => this.check_suggested(cx),
                    _ => {}
                })
            })
            .into();
        subscriptions.push(cx.observe(&sync(cx), |this, _, cx| this.on_sync(cx)));
        Self {
            purpose,
            address,
            name,
            password,
            suggested: None,
            is_sent: false,
            has_answer: false,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    fn on_sync(&mut self, cx: &mut Context<Self>) {
        let state = sync(cx).read(cx);
        if self.is_sent && !state.busy {
            self.is_sent = false;
            self.has_answer = true;
            // Once the computer is connected, an error is about something later.
            let is_in = self.purpose == Purpose::SignIn && state.status.is_some();
            if state.error.is_none() || is_in {
                cx.emit(Outcome::Done);
            }
            self.check_suggested(cx);
        }
        cx.notify();
    }

    /// Nobody must write down another password than the one that is set.
    fn check_suggested(&mut self, cx: &mut Context<Self>) {
        let typed = self.password.read(cx).value();
        let is_other = |suggested: &mut Zeroizing<String>| suggested.as_str() != typed.as_str();
        // While it is sent, the suggested one counts.
        if !self.is_sent && self.suggested.take_if(is_other).is_some() {
            cx.notify();
        }
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        if sync(cx).read(cx).busy {
            return;
        }
        let name = value(&self.name, cx);
        // As typed: a space can belong to it.
        let password = Zeroizing::new(self.password.read(cx).value().to_string());
        self.error = None;
        self.has_answer = false;
        cx.notify();
        let command = match self.purpose {
            Purpose::SignIn => Command::SignIn {
                address: value(&self.address, cx),
                name,
                password,
            },
            Purpose::Set | Purpose::AfterRemoval => {
                let status = sync(cx).read(cx).status.as_ref();
                let origin = status
                    .map(|status| status.origin.clone())
                    .unwrap_or_default();
                if let Err(err) = check_password(&name, &origin, &password) {
                    self.error = Some(error_text(&err, cx));
                    return;
                }
                Command::SetPassword { name, password }
            }
        };
        self.is_sent = true;
        send(command, cx);
    }

    fn suggest(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match generate_password() {
            Ok(password) => {
                self.password.update(cx, |input, cx| {
                    input.set_value(password.to_string(), window, cx);
                });
                self.suggested = Some(password);
                self.error = None;
            }
            Err(err) => self.error = Some(error_text(&err, cx)),
        }
        cx.notify();
    }
}

impl Render for SignInForm {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let state = sync(cx).read(cx);
        let (busy, is_new) = (state.busy, self.purpose == Purpose::SignIn);
        let answer = state.error.as_ref().filter(|_| self.has_answer);
        let error = answer.map(|err| error_text(err, cx));
        let error = self.error.clone().or(error);
        let (hint, label) = match self.purpose {
            Purpose::SignIn => (Msg::SignInHint, Msg::SignIn),
            Purpose::Set => (Msg::SignInSetHint, Msg::SignInSet),
            Purpose::AfterRemoval => (Msg::SignInRemovedHint, Msg::SignInSet),
        };
        let suggested = self.suggested.as_ref().map(|password| {
            let copied = password.clone();
            card(cx)
                .child(
                    div()
                        .text_sm()
                        .font_family(cx.theme().mono_font_family.clone())
                        .child(password.to_string()),
                )
                .child(small(t(Msg::SignInSuggestedHint, cx), cx))
                .child(
                    h_flex().child(
                        Button::new("sign-in-copy")
                            .outline()
                            .label(t(Msg::ShortcutCopy, cx))
                            .on_click(move |_, _, cx| {
                                let item = ClipboardItem::new_string(copied.to_string());
                                cx.write_to_clipboard(item);
                            }),
                    ),
                )
        });
        v_flex()
            .w_full()
            .gap_3()
            .child(div().text_sm().child(t(hint, cx)))
            .when(is_new, |this| {
                this.child(input(Msg::SignInAddress, &self.address, cx))
            })
            .child(input(Msg::SignInName, &self.name, cx))
            .child(password_input(Msg::SignInPassword, &self.password, cx))
            .when(is_new, |this| this.children(scope_choice(cx)))
            .children(suggested)
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        Button::new("sign-in-submit")
                            .primary()
                            .label(t(label, cx))
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, _, cx| this.submit(cx))),
                    )
                    .when(!is_new, |this| {
                        this.child(
                            Button::new("sign-in-suggest")
                                .outline()
                                .label(t(Msg::SignInSuggest, cx))
                                .disabled(busy)
                                .on_click(
                                    cx.listener(|this, _, window, cx| this.suggest(window, cx)),
                                ),
                        )
                    })
                    .child(
                        Button::new("sign-in-cancel")
                            .ghost()
                            .label(t(
                                if is_new {
                                    Msg::Cancel
                                } else {
                                    Msg::SignInLater
                                },
                                cx,
                            ))
                            .disabled(self.is_sent)
                            .on_click(cx.listener(|_, _, _, cx| cx.emit(Outcome::Cancelled))),
                    ),
            )
            .when(self.is_sent, |this| {
                this.child(
                    h_flex()
                        .gap_2()
                        .child(Spinner::new())
                        .child(small(t(Msg::SignInWorking, cx), cx)),
                )
            })
            .children(error.map(|error| {
                div()
                    .id("sign-in-error")
                    .text_sm()
                    .text_color(cx.theme().danger)
                    .child(error)
                    .test_support()
            }))
            .child(small(
                t(
                    if is_new {
                        Msg::SignInOld
                    } else {
                        Msg::SignInWarning
                    },
                    cx,
                ),
                cx,
            ))
    }
}
