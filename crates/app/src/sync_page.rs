//! The part of the settings about syncing with other computers.

use gpui::component::button::{Button, ButtonVariant, ButtonVariants as _};
use gpui::component::input::InputState;
use gpui::component::spinner::Spinner;
use gpui::component::{
    ActiveTheme as _, Disableable as _, Selectable as _, WindowExt as _, h_flex, v_flex,
};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_sync_client::{
    Choice, Conflict, Device, Draft, Fault, Id, Kind, Problem, Status, Value,
};

use crate::form::{field, input, password, password_input, section, text, value};
use crate::i18n::{i18n, t};
use crate::recording::local_time;
use crate::sign_in::{Outcome, Purpose, SignInForm};
use crate::store::{data, store};
use crate::sync::{Command, Found, Pairing, Sync, error_text, news_text, send, sync};

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Create,
    Join,
    Recover,
    Endpoint,
}

/// A way into syncing that the user has begun.
struct Form {
    way: Way,
    code: Entity<InputState>,
    /// Where the server is now, for a recovery code from before.
    address: Entity<InputState>,
    secrets: bool,
    draft: Option<Draft>,
}

pub struct SyncPage {
    form: Option<Form>,
    sign_in: Option<Entity<SignInForm>>,
    error: Option<SharedString>,
    /// A computer that may know the password. Once it is gone, a new one is asked for.
    leaving: Option<Id>,
    _sync: Subscription,
}

impl SyncPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            form: None,
            sign_in: None,
            error: None,
            leaving: None,
            _sync: cx.observe_in(&sync(cx), window, |this, _, window, cx| {
                this.on_sync(window, cx);
                cx.notify();
            }),
        }
    }

    fn on_sync(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let state = sync(cx).read(cx);
        let Some(status) = &state.status else {
            self.leaving = None;
            return;
        };
        let is_gone = |id: &mut Id| status.devices.iter().all(|device| device.id != *id);
        let is_free = !state.busy && self.sign_in.is_none() && self.form.is_none();
        if is_free && self.leaving.take_if(is_gone).is_some() {
            self.open_sign_in(Purpose::AfterRemoval, window, cx);
        }
    }

    fn begin(&mut self, way: Way, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        let code = match way {
            // Nothing in these can open anything.
            Way::Join | Way::Endpoint => text("", window, cx),
            Way::Create | Way::Recover => password("", window, cx),
        };
        code.update(cx, |code, cx| code.focus(window, cx));
        self.form = Some(Form {
            way,
            code,
            // Hidden, in case the recovery code is pasted here.
            address: password("", window, cx),
            // Without them the other computers could not connect.
            secrets: true,
            draft: None,
        });
        cx.notify();
    }

    fn open_sign_in(&mut self, purpose: Purpose, window: &mut Window, cx: &mut Context<Self>) {
        let status = sync(cx).read(cx).status.as_ref();
        let user = status.and_then(|status| status.signin.as_ref());
        let user = user
            .and_then(|signin| signin.name.clone())
            .unwrap_or_default();
        let form = cx.new(|cx| SignInForm::new(purpose, &user, window, cx));
        cx.subscribe(&form, |this, form, _: &Outcome, cx| {
            if this.sign_in.as_ref() == Some(&form) {
                this.sign_in = None;
                cx.notify();
            }
        })
        .detach();
        self.form = None;
        self.error = None;
        self.sign_in = Some(form);
        cx.notify();
    }

    fn close(&mut self, cx: &mut Context<Self>) {
        self.form = None;
        self.error = None;
        sync(cx).update(cx, |sync, cx| sync.forget_found(cx));
        cx.notify();
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if sync(cx).read(cx).busy {
            return;
        }
        let Some(form) = &mut self.form else { return };
        self.error = None;
        cx.notify();
        let code = value(&form.code, cx);
        match form.way {
            Way::Create => match Draft::new(&code, form.secrets) {
                Ok(draft) => {
                    form.draft = Some(draft);
                    form.code = password("", window, cx);
                    form.code.update(cx, |code, cx| code.focus(window, cx));
                }
                Err(_) => self.error = Some(t(Msg::SyncErrorCode, cx)),
            },
            Way::Join => {
                send(Command::Join(code), cx);
                self.form = None;
            }
            Way::Endpoint => {
                send(Command::Endpoint(code), cx);
                self.form = None;
            }
            Way::Recover => {
                let address = value(&form.address, cx);
                send(Command::Recover(code, address), cx);
                self.form = None;
            }
        }
    }

    fn confirm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = &mut self.form else { return };
        // Gone while it is being checked, so a second click does nothing.
        let Some(draft) = form.draft.take() else {
            return;
        };
        let typed = value(&form.code, cx);
        self.error = None;
        let done = store(cx).update(cx, |store, cx| {
            store.with_vault(cx, move |vault| {
                let result = draft.confirm(&typed, vault);
                Ok::<_, termirust_vault::Error>((draft, result))
            })
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = done.await;
            let _ = this.update_in(cx, |this, window, cx| {
                match result {
                    Ok((_, Ok(()))) => {
                        sync(cx).update(cx, |sync, cx| sync.set_up(cx));
                        // The other computers come in with it.
                        this.open_sign_in(Purpose::Set, window, cx);
                    }
                    Ok((draft, Err(err))) => {
                        if let Some(form) = &mut this.form {
                            form.draft = Some(draft);
                        }
                        this.error = Some(error_text(&err, cx));
                    }
                    Err(err) => {
                        this.form = None;
                        this.error = Some(error_text(&err.into(), cx));
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn secrets_choice(&self, secrets: bool, cx: &Context<Self>) -> Div {
        let buttons = [(true, Msg::On), (false, Msg::Off)].map(|(on, label)| {
            Button::new(("sync-secrets-choice", usize::from(on)))
                .outline()
                .label(t(label, cx))
                .selected(secrets == on)
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(form) = &mut this.form {
                        form.secrets = on;
                        cx.notify();
                    }
                }))
        });
        field(Msg::SyncSecrets, h_flex().gap_2().children(buttons), cx)
            .child(small(t(Msg::SyncSecretsHint, cx), cx))
    }

    fn render_form(&self, form: &Form, cx: &Context<Self>) -> Div {
        let cancel = Button::new("sync-cancel")
            .ghost()
            .label(t(Msg::Cancel, cx))
            .on_click(cx.listener(|this, _, _, cx| this.close(cx)));
        if let Some(draft) = &form.draft {
            let code = draft.recovery_code().to_owned();
            let copy = Button::new("sync-copy")
                .outline()
                .label(t(Msg::ShortcutCopy, cx))
                .on_click(move |_, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(code.clone()));
                });
            let place = i18n(cx).text_with(Msg::SyncOrigin, "origin", draft.origin().to_owned());
            return v_flex()
                .gap_3()
                .child(div().text_sm().child(place))
                .child(div().text_sm().child(t(Msg::SyncRecoveryHint, cx)))
                .child(code_box(draft.recovery_code().to_owned(), cx))
                .child(h_flex().child(copy))
                .child(password_input(Msg::SyncRecoveryRepeat, &form.code, cx))
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("sync-confirm")
                                .primary()
                                .label(t(Msg::SyncStart, cx))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.confirm(window, cx);
                                })),
                        )
                        .child(cancel),
                );
        }
        let (hint, label) = match form.way {
            Way::Create => (Msg::SyncCreateHint, Msg::SyncSetupCode),
            Way::Join => (Msg::SyncJoinHint, Msg::SyncInvitation),
            Way::Recover => (Msg::SyncRecoverHint, Msg::SyncRecoveryCode),
            Way::Endpoint => (Msg::SyncEndpointHint, Msg::SyncEndpointCode),
        };
        let code = match form.way {
            Way::Join | Way::Endpoint => input(label, &form.code, cx),
            _ => password_input(label, &form.code, cx),
        };
        v_flex()
            .gap_3()
            .child(div().text_sm().child(t(hint, cx)))
            .child(code)
            .when(form.way == Way::Create, |this| {
                this.child(self.secrets_choice(form.secrets, cx))
            })
            .when(form.way == Way::Recover, |this| {
                let hint = small(t(Msg::SyncRecoverMoved, cx), cx);
                this.child(password_input(Msg::SyncEndpointCode, &form.address, cx).child(hint))
            })
            .when(form.way != Way::Endpoint, |this| {
                this.children(scope_choice(cx))
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("sync-submit")
                            .primary()
                            .label(t(Msg::Continue, cx))
                            .disabled(sync(cx).read(cx).busy)
                            .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
                    )
                    .child(cancel),
            )
    }

    fn render_off(&self, busy: bool, cx: &Context<Self>) -> Div {
        let ways = [
            (Way::Create, Msg::SyncCreate),
            (Way::Join, Msg::SyncJoin),
            (Way::Recover, Msg::SyncRecover),
        ]
        .map(|(way, label)| {
            Button::new(("sync-way", way as usize))
                .outline()
                .label(t(label, cx))
                .disabled(busy)
                .on_click(cx.listener(move |this, _, window, cx| this.begin(way, window, cx)))
        });
        let sign_in = Button::new("sync-sign-in")
            .primary()
            .label(t(Msg::SignIn, cx))
            .disabled(busy)
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_sign_in(Purpose::SignIn, window, cx);
            }));
        h_flex().flex_wrap().gap_2().child(sign_in).children(ways)
    }

    fn render_found(&self, found: Found, busy: bool, cx: &Context<Self>) -> Div {
        let text = match found.records {
            Some(count) => i18n(cx).text_with(Msg::SyncFound, "count", count).into(),
            None => t(Msg::SyncFoundUnreadable, cx),
        };
        let is_newer = found.fault == Some(Fault::Newer);
        let lost = found.fault.map(|_| match (found.records, is_newer) {
            (_, true) => Msg::SyncFoundNewer,
            (Some(_), false) => Msg::SyncFoundPart,
            (None, false) => Msg::SyncFoundReplaced,
        });
        let restore = |id: &'static str, label: Msg, secrets: bool| {
            Button::new(id)
                .primary()
                .label(t(label, cx))
                .disabled(busy)
                .on_click(move |_, _, cx| send(Command::Restore(found.id, secrets), cx))
        };
        let buttons = match found.records {
            Some(_) => vec![restore("sync-restore", Msg::SyncRestore, false)],
            // An update can still read it.
            None if is_newer => Vec::new(),
            None => vec![
                restore("sync-restore", Msg::SyncRestoreWithout, false),
                restore("sync-restore-secrets", Msg::SyncRestoreWith, true).outline(),
            ],
        };
        v_flex()
            .gap_3()
            .child(div().text_sm().child(text))
            .children(lost.map(|msg| warning(t(msg, cx), cx)))
            .child(warning(t(Msg::SyncFoundOld, cx), cx))
            .child(
                h_flex().gap_2().children(buttons).child(
                    Button::new("sync-cancel")
                        .ghost()
                        .label(t(Msg::Cancel, cx))
                        // Once it has begun, it cannot be taken back.
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, _, cx| this.close(cx))),
                ),
            )
    }

    fn render_on(&self, state: &Sync, cx: &Context<Self>) -> Div {
        let Some(status) = &state.status else {
            return div();
        };
        let mut line = i18n(cx).text_with(Msg::SyncOrigin, "origin", status.origin.clone());
        if let Some(synced) = state.synced {
            let time = local_time(synced.as_second().unsigned_abs());
            let synced = i18n(cx).text_with(Msg::SyncLast, "time", time);
            line = format!("{line} · {synced}");
        }
        let secrets = [(true, Msg::On), (false, Msg::Off)].map(|(on, label)| {
            Button::new(("sync-secrets", usize::from(on)))
                .outline()
                .label(t(label, cx))
                .selected(status.secrets == on)
                .disabled(state.busy || state.problem.is_some())
                .on_click(move |_, _, cx| send(Command::Secrets(on), cx))
        });
        // The password has its own place above, and is no computer.
        let password = status.signin.as_ref().map(|signin| signin.device);
        let devices = status.devices.iter().enumerate();
        let devices = devices.filter(|(_, device)| Some(device.id) != password);
        let devices = devices.map(|(index, device)| self.render_device(index, device, state, cx));
        let devices: Vec<_> = devices.collect();
        let conflicts = status.conflicts.iter().enumerate();
        let conflicts: Vec<_> = conflicts
            .map(|(index, conflict)| render_conflict(index, conflict, cx))
            .collect();
        let news: Vec<_> = status.news.iter().map(|news| news_text(news, cx)).collect();
        v_flex()
            .gap_4()
            .child(div().text_sm().child(line))
            .when(!news.is_empty(), |this| {
                this.child(
                    card(cx)
                        .children(news.into_iter().map(|text| warning(text, cx)))
                        .child(small(t(Msg::SyncNewsHint, cx), cx))
                        .child(
                            h_flex().child(
                                Button::new("sync-news")
                                    .outline()
                                    .label(t(Msg::SyncNewsSeen, cx))
                                    .on_click(|_, _, cx| {
                                        sync(cx).update(cx, |sync, cx| sync.forget_news(cx));
                                    }),
                            ),
                        ),
                )
            })
            .children(
                state
                    .problem
                    .as_ref()
                    .map(|problem| render_problem(problem, state.busy, cx)),
            )
            .when(state.too_large > 0, |this| {
                let text = i18n(cx).text_with(Msg::SyncTooLarge, "count", state.too_large);
                this.child(warning(text.into(), cx))
            })
            .when(!conflicts.is_empty(), |this| {
                this.child(
                    field(Msg::SyncConflicts, v_flex().gap_2().children(conflicts), cx)
                        .child(small(t(Msg::SyncConflictsHint, cx), cx)),
                )
            })
            .child(
                field(Msg::SyncSecrets, h_flex().gap_2().children(secrets), cx)
                    .child(small(t(Msg::SyncSecretsHint, cx), cx)),
            )
            .child(render_scope(status, state, cx))
            .child(self.render_password(status, state, cx))
            .child(field(
                Msg::SyncDevices,
                v_flex().gap_2().children(devices),
                cx,
            ))
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        Button::new("sync-invite")
                            .outline()
                            .label(t(Msg::SyncInvite, cx))
                            .disabled(state.busy || state.problem.is_some())
                            .on_click(|_, _, cx| send(Command::Invite, cx)),
                    )
                    .child(
                        Button::new("sync-now")
                            .ghost()
                            .label(t(Msg::SyncNow, cx))
                            .on_click(|_, _, cx| send(Command::Sync, cx)),
                    )
                    .child(
                        Button::new("sync-endpoint")
                            .ghost()
                            .label(t(Msg::SyncEndpoint, cx))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.begin(Way::Endpoint, window, cx);
                            })),
                    )
                    .child(
                        Button::new("sync-off")
                            .ghost()
                            .label(t(Msg::SyncTurnOff, cx))
                            .on_click(|_, window, cx| {
                                ask(
                                    Msg::SyncTurnOff,
                                    Msg::SyncTurnOffHint,
                                    |_, cx| sync(cx).update(cx, |sync, cx| sync.turn_off(cx)),
                                    window,
                                    cx,
                                );
                            }),
                    ),
            )
    }

    /// About the user name and password for new computers.
    fn render_password(&self, status: &Status, state: &Sync, cx: &Context<Self>) -> Div {
        let text = match &status.signin {
            Some(signin) => {
                let name = signin.name.clone().unwrap_or_else(|| "?".into());
                i18n(cx).text_with(Msg::SignInIsSet, "name", name).into()
            }
            None => t(Msg::SignInIsNot, cx),
        };
        let is_set = status.signin.is_some();
        let label = match is_set {
            true => Msg::SignInChange,
            false => Msg::SignInSet,
        };
        let disabled = state.busy || state.problem.is_some();
        let buttons = h_flex()
            .gap_2()
            .child(
                Button::new("password-set")
                    .outline()
                    .label(t(label, cx))
                    .disabled(disabled)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_sign_in(Purpose::Set, window, cx);
                    })),
            )
            .when(is_set || status.is_signin_unfinished, |this| {
                this.child(
                    Button::new("password-off")
                        .ghost()
                        .label(t(Msg::SignInTurnOff, cx))
                        .disabled(disabled)
                        .on_click(|_, window, cx| {
                            ask(
                                Msg::SignInTurnOff,
                                Msg::SignInTurnOffHint,
                                |_, cx| send(Command::NoPassword, cx),
                                window,
                                cx,
                            );
                        }),
                )
            });
        field(Msg::SignInTitle, div().text_sm().child(text), cx)
            .gap_2()
            .when(status.is_signin_unfinished, |this| {
                this.child(warning(t(Msg::SignInUnfinished, cx), cx))
            })
            .when(status.is_removing, |this| {
                this.child(warning(t(Msg::SignInRemoving, cx), cx))
            })
            .child(buttons)
    }

    fn render_device(
        &self,
        index: usize,
        device: &Device,
        state: &Sync,
        cx: &Context<Self>,
    ) -> Div {
        let mut name = device.name.clone();
        if device.is_this {
            name = format!("{name} · {}", t(Msg::SyncThisDevice, cx));
        }
        let id = device.id;
        let is_signin = device.is_signin;
        if is_signin {
            name = format!("{} ({name})", t(Msg::SignInDevice, cx));
        }
        let signin = state.status.as_ref().and_then(|s| s.signin.as_ref());
        let page = cx.entity().downgrade();
        let has_password = signin.is_some() && !is_signin;
        card(cx).child(
            h_flex()
                .gap_3()
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(div().text_sm().child(name))
                        .child(
                            small(device.fingerprint.clone().into(), cx)
                                .font_family(cx.theme().mono_font_family.clone()),
                        ),
                )
                .when(!device.is_this, |this| {
                    this.child(
                        Button::new(("sync-remove", index))
                            .ghost()
                            .label(t(Msg::SyncRemove, cx))
                            .disabled(state.busy)
                            .on_click(move |_, window, cx| {
                                let page = page.clone();
                                let (question, hint) = match is_signin {
                                    true => (Msg::SignInTurnOff, Msg::SignInTurnOffHint),
                                    false => (Msg::SyncRemoveQuestion, Msg::SyncRemoveHint),
                                };
                                ask(
                                    question,
                                    hint,
                                    move |_, cx| {
                                        send(Command::Remove(vec![id]), cx);
                                        let _ = page.update(cx, |page, _| {
                                            page.leaving = has_password.then_some(id);
                                        });
                                    },
                                    window,
                                    cx,
                                );
                            }),
                    )
                }),
        )
    }
}

pub fn small(text: SharedString, cx: &App) -> Div {
    div()
        .text_xs()
        .text_color(cx.theme().muted_foreground)
        .child(text)
}

fn warning(text: SharedString, cx: &App) -> Div {
    div().text_sm().text_color(cx.theme().warning).child(text)
}

pub fn card(cx: &App) -> Div {
    let theme = cx.theme();
    v_flex()
        .w_full()
        .gap_2()
        .p_3()
        .rounded(theme.radius)
        .border_1()
        .border_color(theme.border)
}

fn code_box(code: String, cx: &App) -> Div {
    // One long word would not break into lines.
    let lines: Vec<_> = code
        .as_bytes()
        .chunks(48)
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect();
    card(cx)
        .gap_0()
        .text_sm()
        .font_family(cx.theme().mono_font_family.clone())
        .children(lines)
}

fn scope_buttons(picked: bool, then: fn(bool, &mut Window, &mut App)) -> impl Fn(&App) -> Div {
    move |cx| {
        let buttons = [(false, Msg::SyncScopeAll), (true, Msg::SyncScopePicked)];
        let buttons = buttons.map(|(value, label)| {
            Button::new(("sync-scope", usize::from(value)))
                .outline()
                .label(t(label, cx))
                .selected(picked == value)
                .on_click(move |_, window, cx| then(value, window, cx))
        });
        field(
            Msg::SyncScope,
            h_flex().flex_wrap().gap_2().children(buttons),
            cx,
        )
        .child(small(t(Msg::SyncScopeHint, cx), cx))
    }
}

/// What happens with the hosts that are here already, before this computer connects.
pub fn scope_choice(cx: &App) -> Option<Div> {
    let picked = sync(cx).read(cx).picked;
    let pick = |picked, _: &mut Window, cx: &mut App| {
        sync(cx).update(cx, |sync, cx| sync.pick(picked, cx));
    };
    (!data(cx).hosts.is_empty()).then(|| scope_buttons(picked, pick)(cx))
}

fn render_scope(status: &Status, state: &Sync, cx: &App) -> Div {
    let hosts = data(cx).hosts.iter();
    let count = hosts
        .filter(|host| status.here.contains(&host.id.uuid()))
        .count();
    let pick = |picked: bool, window: &mut Window, cx: &mut App| {
        if picked {
            return sync(cx).update(cx, |sync, cx| sync.pick(true, cx));
        }
        if sync(cx).read(cx).picked {
            let then = |_: &mut Window, cx: &mut App| {
                sync(cx).update(cx, |sync, cx| sync.pick(false, cx));
            };
            let (question, hint) = (Msg::SyncScopeQuestion, Msg::SyncScopeAllHint);
            ask(question, hint, then, window, cx);
        }
    };
    scope_buttons(state.picked, pick)(cx).when(count > 0, |this| {
        let text = i18n(cx).text_with(Msg::SyncHereCount, "count", count);
        this.child(div().text_sm().child(text))
    })
}

pub fn ask(
    title: Msg,
    hint: Msg,
    then: impl Fn(&mut Window, &mut App) + Clone + 'static,
    window: &mut Window,
    cx: &mut App,
) {
    window.open_alert_dialog(cx, move |dialog, _, cx| {
        let then = then.clone();
        dialog
            .title(t(title, cx))
            .description(t(hint, cx))
            .ok_text(t(Msg::Continue, cx))
            .ok_variant(ButtonVariant::Danger)
            .cancel_text(t(Msg::Cancel, cx))
            .show_cancel(true)
            .on_ok(move |_, window, cx| {
                then(window, cx);
                true
            })
    });
}

fn render_problem(problem: &Problem, busy: bool, cx: &App) -> Div {
    let name = problem.author.as_ref().map(|author| author.name.clone());
    let text = i18n(cx).text_with(
        match problem.fault {
            Fault::Unusable => Msg::SyncProblemUnusable,
            Fault::Newer => Msg::SyncProblemNewer,
            Fault::Differs => Msg::SyncProblemDiffers,
        },
        "name",
        name.unwrap_or_else(|| "?".into()),
    );
    let button =
        |id: &'static str, label: Msg| Button::new(id).outline().label(t(label, cx)).disabled(busy);
    let first = if problem.fault == Fault::Differs {
        button("sync-accept", Msg::SyncAccept).on_click(|_, _, cx| send(Command::Accept, cx))
    } else {
        button("sync-repair", Msg::SyncRepair).on_click(|_, window, cx| {
            ask(
                Msg::SyncRepair,
                Msg::SyncRepairHint,
                |_, cx| send(Command::Repair, cx),
                window,
                cx,
            );
        })
    };
    let author = problem.author.as_ref().filter(|author| !author.is_this);
    let remove = author.map(|author| {
        let id = author.id;
        button("sync-remove-author", Msg::SyncRemove).on_click(move |_, window, cx| {
            ask(
                Msg::SyncRemoveQuestion,
                Msg::SyncRepairHint,
                move |_, cx| send(Command::Remove(vec![id]), cx),
                window,
                cx,
            );
        })
    });
    card(cx)
        .child(warning(text.into(), cx))
        .when(problem.skipped > 0, |this| {
            let skipped = i18n(cx).text_with(Msg::SyncSkipped, "count", problem.skipped);
            this.child(small(skipped.into(), cx))
        })
        .child(h_flex().gap_2().child(first).children(remove))
}

/// Enough to recognize a record. Never a secret.
fn describe(value: Option<&Value>, cx: &App) -> SharedString {
    let Some(value) = value else {
        return t(Msg::SyncDeleted, cx);
    };
    let (label, detail) = match value {
        Value::Host(host) => (&host.label, host.address.clone()),
        Value::Group(group) => (&group.label, String::new()),
        Value::Identity(identity) => (&identity.label, identity.username.clone()),
        Value::SshKey(key) => (&key.label, String::new()),
        Value::KnownHost(known) => (&known.address, String::new()),
        Value::Proxy(proxy) => (&proxy.label, proxy.address.clone()),
        Value::Forward(forward) => (
            &forward.label,
            format!("{}:{}", forward.bind_address, forward.bind_port),
        ),
        Value::Snippet(snippet) => (&snippet.label, snippet.package.clone()),
        Value::Device(device) => (&device.name, String::new()),
    };
    let parts = [label.as_str(), &detail];
    let parts = parts.into_iter().filter(|part| !part.is_empty());
    parts.collect::<Vec<_>>().join(" · ").into()
}

fn render_conflict(index: usize, conflict: &Conflict, cx: &App) -> Div {
    let kind = match conflict.kind {
        Kind::Host => Msg::NavHosts,
        Kind::Group => Msg::Group,
        Kind::Identity => Msg::Identities,
        Kind::SshKey => Msg::Keys,
        Kind::KnownHost => Msg::NavKnownHosts,
        Kind::Proxy => Msg::Proxies,
        Kind::Forward => Msg::Forwards,
        Kind::Snippet => Msg::NavSnippets,
        Kind::Device => Msg::SyncDevices,
    };
    let (id, shown) = (conflict.id, conflict.print());
    let can_have_both = conflict.mine.is_some() && conflict.theirs.is_some();
    let buttons = [
        (Choice::Mine, Msg::SyncKeepMine),
        (Choice::Theirs, Msg::SyncKeepTheirs),
        (Choice::Both, Msg::SyncKeepBoth),
    ];
    let buttons = buttons
        .into_iter()
        .enumerate()
        .filter(|(_, (choice, _))| can_have_both || *choice != Choice::Both)
        .map(|(which, (choice, label))| {
            Button::new(("sync-conflict", 3 * index + which))
                .outline()
                .label(t(label, cx))
                .on_click(move |_, _, cx| {
                    sync(cx).update(cx, |sync, cx| sync.resolve(id, shown, choice, cx));
                })
        });
    let side = |label: Msg, value: Option<&Value>| {
        h_flex()
            .gap_2()
            .child(small(t(label, cx), cx).w(px(110.)))
            .child(div().text_sm().child(describe(value, cx)))
    };
    let (mine, theirs) = (conflict.mine.as_ref(), conflict.theirs.as_ref());
    let looks_same = describe(mine, cx) == describe(theirs, cx);
    card(cx)
        .child(small(t(kind, cx), cx))
        .when(looks_same, |this| {
            this.child(small(t(Msg::SyncDetails, cx), cx))
        })
        .child(side(Msg::SyncMine, mine))
        .child(side(Msg::SyncTheirs, theirs))
        .child(h_flex().flex_wrap().gap_2().children(buttons))
}

pub fn render_pairing(pairing: &Pairing, cx: &App) -> Div {
    let answer = |id: &'static str, label: Msg, matches: bool| {
        Button::new(id)
            .label(t(label, cx))
            .on_click(move |_, _, cx| {
                sync(cx).update(cx, |sync, cx| sync.answer(matches, cx));
            })
    };
    let cancel = || answer("sync-stop", Msg::Cancel, false).ghost();
    match pairing {
        Pairing::Waiting => v_flex().gap_3().child(
            h_flex()
                .gap_2()
                .child(Spinner::new())
                .child(div().text_sm().child(t(Msg::SyncWaiting, cx)))
                .child(cancel()),
        ),
        Pairing::Code(code) => {
            let copied = code.clone();
            v_flex()
                .gap_3()
                .child(div().text_sm().child(t(Msg::SyncInvitationHint, cx)))
                .child(code_box(code.clone(), cx))
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("sync-copy")
                                .outline()
                                .label(t(Msg::ShortcutCopy, cx))
                                .on_click(move |_, _, cx| {
                                    let item = ClipboardItem::new_string(copied.clone());
                                    cx.write_to_clipboard(item);
                                }),
                        )
                        .child(cancel()),
                )
        }
        Pairing::Elsewhere(origin) => {
            let text = i18n(cx).text_with(Msg::SignInElsewhere, "origin", origin.clone());
            v_flex().gap_3().child(div().text_sm().child(text)).child(
                h_flex()
                    .gap_2()
                    .child(answer("sign-in-go-on", Msg::Continue, true).primary())
                    .child(cancel()),
            )
        }
        Pairing::Digits(digits) => v_flex()
            .gap_3()
            .child(div().text_sm().child(t(Msg::SyncDigitsHint, cx)))
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .font_family(cx.theme().mono_font_family.clone())
                    .child(format!("{} {}", &digits[..3], &digits[3..])),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(answer("sync-same", Msg::SyncDigitsSame, true).primary())
                    .child(answer("sync-different", Msg::SyncDigitsDifferent, false).outline()),
            ),
    }
}

impl Render for SyncPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let cx = &*cx;
        let entity = sync(cx);
        let state = entity.read(cx);
        let is_on = state.status.is_some();
        let error = self
            .error
            .clone()
            .or_else(|| state.error.as_ref().map(|err| error_text(err, cx)))
            // The form has a place of its own for it.
            .filter(|_| self.sign_in.is_none());
        let busy = state.busy && state.pairing.is_none();
        let sign_in = self.sign_in.clone();
        let found = state.found.filter(|_| !is_on);
        section(Msg::Sync, Some(Msg::SyncHint), cx)
            .child(if let Some(pairing) = &state.pairing {
                render_pairing(pairing, cx)
            } else if let Some(form) = &sign_in {
                div().child(form.clone())
            } else if let Some(form) = &self.form {
                self.render_form(form, cx)
            } else if let Some(found) = found {
                self.render_found(found, busy, cx)
            } else if is_on {
                self.render_on(state, cx)
            } else {
                self.render_off(busy, cx)
            })
            .when(busy && sign_in.is_none(), |this| {
                this.child(h_flex().child(Spinner::new()))
            })
            .children(error.map(|error| {
                div()
                    .id("sync-error")
                    .text_sm()
                    .text_color(cx.theme().danger)
                    .child(error)
                    .test_support()
            }))
    }
}
