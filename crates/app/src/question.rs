//! Asks the user something a connection needs to know.

use async_channel::Sender;
use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariant, ButtonVariants as _};
use gpui::component::checkbox::Checkbox;
use gpui::component::input::{Input, InputEvent, InputState};
use gpui::component::{ActiveTheme as _, Icon, Sizable as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_ssh::{Endpoint, HostKeyPrompt, HostKeyStatus, Peer};
use termirust_vault::Secret;

use crate::connect::{Question, Wanted};
use crate::i18n::{i18n, t};

/// The question is over. What the user wants to keep comes with it.
pub struct Answered(pub Option<Keep>);

pub enum Keep {
    HostKey {
        endpoint: Endpoint,
        key: String,
    },
    Login {
        peer: Peer,
        wanted: Wanted,
        answer: Secret,
    },
}

struct Entry {
    label: SharedString,
    input: Entity<InputState>,
    masked: bool,
}

struct Login {
    peer: Peer,
    wanted: Wanted,
    instructions: SharedString,
    entries: Vec<Entry>,
    keep: bool,
    reply: Sender<Vec<Secret>>,
}

enum Kind {
    HostKey {
        prompt: Box<HostKeyPrompt>,
        reply: Sender<bool>,
    },
    Login(Login),
}

pub struct QuestionView {
    pub(crate) allow_remember: bool,
    kind: Kind,
    focus: FocusHandle,
    _enter: Vec<Subscription>,
}

impl EventEmitter<Answered> for QuestionView {}

impl Focusable for QuestionView {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        match &self.kind {
            Kind::Login(Login { entries, .. }) if !entries.is_empty() => {
                entries[0].input.read(cx).focus_handle(cx)
            }
            _ => self.focus.clone(),
        }
    }
}

/// The name of the current user on this computer, which is often the same on a server.
fn local_username() -> String {
    let name = if cfg!(windows) { "USERNAME" } else { "USER" };
    std::env::var(name).unwrap_or_default()
}

impl QuestionView {
    pub fn new(question: Question, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let kind = match question {
            Question::HostKey { prompt, reply } => Kind::HostKey {
                prompt: Box::new(prompt),
                reply,
            },
            Question::Login {
                peer,
                wanted,
                instructions,
                fields,
                reply,
            } => {
                let (label, text) = match wanted {
                    Wanted::Username => (Msg::Username, local_username()),
                    Wanted::Password | Wanted::Answers => (Msg::Password, String::new()),
                    Wanted::Passphrase => (Msg::KeyPassphrase, String::new()),
                };
                let entries = fields.into_iter().map(|field| {
                    let input = cx.new(|cx| {
                        InputState::new(window, cx)
                            .masked(field.masked)
                            .default_value(text.clone())
                    });
                    let given = field.label.trim();
                    Entry {
                        label: if given.is_empty() {
                            t(label, cx)
                        } else {
                            given.to_owned().into()
                        },
                        input,
                        masked: field.masked,
                    }
                });
                Kind::Login(Login {
                    peer,
                    wanted,
                    instructions: instructions.into(),
                    entries: entries.collect(),
                    keep: false,
                    reply,
                })
            }
        };
        let enter = match &kind {
            Kind::HostKey { .. } => Vec::new(),
            Kind::Login(login) => login
                .entries
                .iter()
                .enumerate()
                .map(|(index, entry)| {
                    cx.subscribe_in(&entry.input, window, move |this, _, event, window, cx| {
                        if let InputEvent::PressEnter { .. } = event {
                            this.on_enter(index, window, cx);
                        }
                    })
                })
                .collect(),
        };
        Self {
            allow_remember: true,
            kind,
            focus: cx.focus_handle(),
            _enter: enter,
        }
    }

    fn on_enter(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Kind::Login(login) = &self.kind else {
            return;
        };
        match login.entries.get(index + 1) {
            Some(next) => {
                let next = next.input.clone();
                next.update(cx, |input, cx| input.focus(window, cx));
            }
            None => self.accept(cx),
        }
    }

    fn accept(&mut self, cx: &mut Context<Self>) {
        let keep = match &self.kind {
            Kind::HostKey { prompt, reply } => {
                // Fails only when the connection is gone already.
                let _ = reply.try_send(true);
                Some(Keep::HostKey {
                    endpoint: prompt.peer.endpoint.clone(),
                    key: prompt.openssh_key.clone(),
                })
            }
            Kind::Login(login) => {
                let answers: Vec<_> = login
                    .entries
                    .iter()
                    .map(|entry| Secret::new(entry.input.read(cx).value()))
                    .collect();
                if login.wanted == Wanted::Username
                    && answers.iter().any(|a| a.expose().trim().is_empty())
                {
                    return;
                }
                let kept = login.keep.then(|| answers.first().cloned()).flatten();
                let _ = login.reply.try_send(answers);
                kept.map(|answer| Keep::Login {
                    peer: login.peer.clone(),
                    wanted: login.wanted,
                    answer,
                })
            }
        };
        cx.emit(Answered(keep));
    }

    fn refuse(&mut self, cx: &mut Context<Self>) {
        match &self.kind {
            Kind::HostKey { reply, .. } => reply.close(),
            Kind::Login(login) => login.reply.close(),
        };
        cx.emit(Answered(None));
    }

    fn render_host_key(&self, prompt: &HostKeyPrompt, cx: &mut Context<Self>) -> Div {
        let old = match &prompt.status {
            HostKeyStatus::Changed { known_fingerprints } => Some(known_fingerprints.join("\n")),
            _ => None,
        };
        let changed = old.is_some();
        let (title, text, accept) = if changed {
            (
                Msg::HostKeyChanged,
                Msg::HostKeyChangedHint,
                Msg::HostKeyReplace,
            )
        } else {
            (Msg::HostKeyNew, Msg::HostKeyNewHint, Msg::HostKeyTrust)
        };
        let theme = cx.theme();
        let fact = |label: Msg, value: String| {
            v_flex().gap_1().child(small(t(label, cx), cx)).child(
                div()
                    .text_sm()
                    .font_family(theme.mono_font_family.clone())
                    .child(value),
            )
        };
        let Endpoint { host, port } = &prompt.peer.endpoint;
        let color = if changed { theme.danger } else { theme.primary };
        v_flex()
            .gap_4()
            .child(
                Icon::new(IconName::FingerprintPattern)
                    .large()
                    .text_color(color),
            )
            .child(heading(t(title, cx)))
            .child(
                div()
                    .text_sm()
                    .when(changed, |this| this.text_color(theme.danger))
                    .child(t(text, cx)),
            )
            .child(fact(Msg::Address, format!("{host}:{port}")))
            .child(fact(
                Msg::HostKeyFingerprint,
                format!("{}\n{}", prompt.key_type, prompt.fingerprint),
            ))
            .children(old.map(|old| fact(Msg::HostKeyOld, old)))
            .child(self.render_buttons(accept, changed, cx))
    }

    fn render_login(&self, login: &Login, cx: &mut Context<Self>) -> Div {
        let host = &login.peer.endpoint.host;
        let place = if login.peer.username.is_empty() {
            host.clone()
        } else {
            format!("{}@{host}", login.peer.username)
        };
        let title = i18n(cx).text_with(Msg::LoginTo, "host", place);
        let theme = cx.theme();
        v_flex()
            .gap_4()
            .child(Icon::new(IconName::User).large().text_color(theme.primary))
            .child(heading(title.into()))
            .when(!login.instructions.is_empty(), |this| {
                this.child(
                    div()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(login.instructions.clone()),
                )
            })
            .children(login.entries.iter().map(|entry| {
                let input = Input::new(&entry.input)
                    .when(entry.masked, |this| this.mask_toggle())
                    .aria_label(entry.label.clone());
                v_flex()
                    .gap_1()
                    .child(small(entry.label.clone(), cx))
                    .child(input)
            }))
            // One-time codes are worthless afterwards.
            .when(
                self.allow_remember && login.wanted != Wanted::Answers,
                |this| {
                    this.child(
                        Checkbox::new("keep")
                            .checked(login.keep)
                            .label(t(Msg::LoginKeep, cx))
                            .on_change(cx.listener(|this, checked: &bool, _, cx| {
                                if let Kind::Login(login) = &mut this.kind {
                                    login.keep = *checked;
                                    cx.notify();
                                }
                            })),
                    )
                },
            )
            .child(self.render_buttons(Msg::Continue, false, cx))
    }

    fn render_buttons(&self, accept: Msg, dangerous: bool, cx: &mut Context<Self>) -> Div {
        let variant = if dangerous {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Primary
        };
        h_flex()
            .gap_2()
            .child(
                Button::new("answer")
                    .with_variant(variant)
                    .label(t(accept, cx))
                    .on_click(cx.listener(|this, _, _, cx| this.accept(cx))),
            )
            .child(
                Button::new("refuse")
                    .outline()
                    .label(t(Msg::Cancel, cx))
                    .on_click(cx.listener(|this, _, _, cx| this.refuse(cx))),
            )
    }
}

fn heading(text: SharedString) -> Div {
    div()
        .text_lg()
        .font_weight(FontWeight::SEMIBOLD)
        .child(text)
}

fn small(text: SharedString, cx: &App) -> Div {
    div()
        .text_xs()
        .text_color(cx.theme().muted_foreground)
        .child(text)
}

impl Render for QuestionView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match &self.kind {
            Kind::HostKey { prompt, .. } => self.render_host_key(prompt, cx),
            Kind::Login(login) => self.render_login(login, cx),
        };
        v_flex()
            .id("question")
            .size_full()
            .track_focus(&self.focus)
            .overflow_y_scroll()
            .child(
                v_flex()
                    .min_h_full()
                    .items_center()
                    .justify_center()
                    .p_6()
                    .child(content.w_full().max_w(px(460.))),
            )
    }
}
