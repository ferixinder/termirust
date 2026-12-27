//! Appearance, language, master password and import.

use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::input::InputState;
use gpui::component::{ActiveTheme as _, Disableable as _, Selectable as _, h_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::{Locale, Msg};
use termirust_vault::{Error, Secret};

use crate::backups::Backups;
use crate::editor::vault_error;
use crate::form::{page, password, password_input, row, section};
use crate::i18n::{i18n, set_locale, t};
use crate::imports::Source;
use crate::store::{State, data, store};
use crate::theme::{self, ThemeChoice};
use crate::updates::{Status, updates};

pub enum SettingsEvent {
    Import(Source),
    Shortcuts,
}

pub struct SettingsPage {
    backups: Entity<Backups>,
    current: Entity<InputState>,
    new: Entity<InputState>,
    repeat: Entity<InputState>,
    has_password: bool,
    /// While the vault is encrypted again.
    busy: bool,
    error: Option<SharedString>,
    done: Option<Msg>,
    _store: Subscription,
    _updates: Subscription,
}

impl EventEmitter<SettingsEvent> for SettingsPage {}

impl SettingsPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            backups: cx.new(|_| Backups::default()),
            current: password("", window, cx),
            new: password("", window, cx),
            repeat: password("", window, cx),
            has_password: data(cx).has_password,
            busy: false,
            error: None,
            done: None,
            _store: cx.observe(&store(cx), |this, store, cx| {
                this.has_password = store.read(cx).data.has_password;
                cx.notify();
            }),
            _updates: cx.observe(&updates(cx), |_, _, cx| cx.notify()),
        }
    }

    fn change_password(&mut self, remove: bool, window: &mut Window, cx: &mut Context<Self>) {
        let [current, new, repeat] =
            [&self.current, &self.new, &self.repeat].map(|input| input.read(cx).value());
        self.done = None;
        self.error = None;
        cx.notify();
        if !remove {
            let problem = if new.is_empty() {
                Some(Msg::PasswordEmpty)
            } else if new != repeat {
                Some(Msg::PasswordMismatch)
            } else {
                None
            };
            if let Some(problem) = problem {
                self.error = Some(t(problem, cx));
                return;
            }
        }
        let verified = if self.has_password {
            store(cx).update(cx, |store, cx| {
                store.verify_password(Secret::new(current), cx)
            })
        } else {
            Task::ready(Ok(true))
        };
        self.busy = true;
        cx.spawn_in(window, async move |this, cx| {
            let result = match verified.await {
                Ok(true) => {
                    let password = (!remove).then(|| Secret::new(new));
                    let changed = store_task(cx, password);
                    match changed {
                        Ok(changed) => changed.await,
                        // The app is closing.
                        Err(_) => return,
                    }
                }
                Ok(false) => Err(Error::WrongPassword),
                Err(err) => Err(err),
            };
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(()) => {
                        for input in [&this.current, &this.new, &this.repeat] {
                            input.update(cx, |input, cx| input.set_value("", window, cx));
                        }
                        this.done = Some(if remove {
                            Msg::PasswordRemoved
                        } else {
                            Msg::PasswordSet
                        });
                    }
                    Err(err) => this.error = Some(vault_error(&err, cx)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn render_right_click(&self, cx: &mut Context<Self>) -> Div {
        let current = crate::settings::settings(cx).right_click_menu;
        let choices = [
            (false, Msg::RightClickCopyPaste),
            (true, Msg::RightClickMenu),
        ]
        .map(|(menu, label)| {
            Button::new(("right-click", usize::from(menu)))
                .outline()
                .label(t(label, cx))
                .selected(current == menu)
                .on_click(move |_, _, cx| {
                    crate::settings::update(cx, |s| s.right_click_menu = menu);
                    cx.refresh_windows();
                })
        });
        section(Msg::RightClick, Some(Msg::RightClickHint), cx)
            .child(h_flex().flex_wrap().gap_2().children(choices))
    }

    fn render_completion(&self, cx: &mut Context<Self>) -> Div {
        let disabled = crate::settings::settings(cx).disable_completion;
        let toggles = [(false, Msg::On), (true, Msg::Off)].map(|(off, label)| {
            Button::new(("completion", usize::from(off)))
                .outline()
                .label(t(label, cx))
                .selected(disabled == off)
                .on_click(move |_, _, cx| {
                    crate::settings::update(cx, |s| s.disable_completion = off);
                    cx.refresh_windows();
                })
        });
        let clear = Button::new("clear-history")
            .ghost()
            .label(t(Msg::ClearHistory, cx))
            .on_click(cx.listener(|_, _, window, cx| {
                let cleared = store(cx).update(cx, |store, cx| store.history(None, cx));
                cx.spawn_in(window, async move |_, cx| {
                    use gpui::component::{WindowExt as _, notification::Notification};
                    let result = cleared.await;
                    let _ = cx.update(|window, cx| {
                        let note = match result {
                            Ok(()) => Notification::success(t(Msg::HistoryCleared, cx)),
                            Err(err) => Notification::error(vault_error(&err, cx)),
                        };
                        window.push_notification(note, cx);
                    });
                })
                .detach();
            }));
        section(Msg::Autocomplete, Some(Msg::CompletionHint), cx)
            .child(h_flex().flex_wrap().gap_2().children(toggles).child(clear))
    }

    fn render_updates(&self, cx: &mut Context<Self>) -> Div {
        let disabled = crate::settings::settings(cx).disable_update_check;
        let toggles = [(false, Msg::On), (true, Msg::Off)].map(|(off, label)| {
            Button::new(("update-check", usize::from(off)))
                .outline()
                .label(t(label, cx))
                .selected(disabled == off)
                .on_click(move |_, _, cx| {
                    crate::settings::update(cx, |s| s.disable_update_check = off);
                    if !off {
                        updates(cx).update(cx, |updates, cx| updates.check(cx));
                    }
                    cx.refresh_windows();
                })
        });
        let status = updates(cx).read(cx).status;
        let check = Button::new("check-updates")
            .ghost()
            .label(t(Msg::UpdateCheck, cx))
            .loading(status == Status::Checking)
            .on_click(|_, _, cx| updates(cx).update(cx, |updates, cx| updates.check(cx)));
        let open = match status {
            Status::Available(version) => Some(
                Button::new("open-update")
                    .primary()
                    .label(t(Msg::UpdateOpen, cx))
                    .on_click(move |_, _, cx| cx.open_url(&version.page())),
            ),
            _ => None,
        };
        let version = env!("CARGO_PKG_VERSION");
        let mut text = i18n(cx).text_with(Msg::UpdateInstalled, "version", version);
        let result = match status {
            Status::Unknown | Status::Checking => None,
            Status::Current => Some(t(Msg::UpdateNone, cx)),
            Status::Failed => Some(t(Msg::UpdateFailed, cx)),
            Status::Available(version) => Some(
                i18n(cx)
                    .text_with(Msg::UpdateAvailable, "version", version.to_string())
                    .into(),
            ),
        };
        if let Some(result) = result {
            text = format!("{text} · {result}");
        }
        section(Msg::Updates, Some(Msg::UpdatesHint), cx)
            .child(div().text_sm().child(text))
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_2()
                    .children(toggles)
                    .child(check)
                    .children(open),
            )
    }

    fn render_security(&self, cx: &mut Context<Self>) -> Div {
        let set = if self.has_password {
            Msg::PasswordChange
        } else {
            Msg::PasswordAdd
        };
        let change = Button::new("set-password")
            .outline()
            .label(t(set, cx))
            .loading(self.busy)
            .on_click(cx.listener(|this, _, window, cx| this.change_password(false, window, cx)));
        let remove = Button::new("remove-password")
            .ghost()
            .label(t(Msg::PasswordRemove, cx))
            .disabled(self.busy)
            .on_click(cx.listener(|this, _, window, cx| this.change_password(true, window, cx)));
        let lock = Button::new("lock")
            .ghost()
            .label(t(Msg::Lock, cx))
            .disabled(self.busy)
            .on_click(cx.listener(|this, _, _, cx| {
                let locked = store(cx).update(cx, |store, cx| store.lock(cx));
                this.error = None;
                cx.spawn(async move |this, cx| {
                    if let Err(err) = locked.await {
                        let _ = this.update(cx, |this, cx| {
                            this.error = Some(vault_error(&err, cx));
                            cx.notify();
                        });
                    }
                })
                .detach();
            }));
        section(Msg::MasterPassword, Some(Msg::MasterPasswordHint), cx)
            .when(self.has_password, |this| {
                this.child(password_input(Msg::PasswordCurrent, &self.current, cx))
            })
            .child(row([
                password_input(Msg::PasswordNew, &self.new, cx),
                password_input(Msg::PasswordRepeat, &self.repeat, cx),
            ]))
            .child(
                h_flex()
                    .gap_2()
                    .child(change)
                    .when(self.has_password, |this| this.child(remove).child(lock))
                    .when_some(self.done, |this, done| {
                        this.child(
                            div()
                                .text_sm()
                                .text_color(cx.theme().muted_foreground)
                                .child(t(done, cx)),
                        )
                    }),
            )
    }
}

fn store_task(
    cx: &mut AsyncWindowContext,
    password: Option<Secret>,
) -> Result<Task<termirust_vault::Result<()>>> {
    cx.update(|_, cx| store(cx).update(cx, |store, cx| store.set_password(password, cx)))
}

impl Render for SettingsPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let choice = theme::choice(cx);
        let themes = [
            (ThemeChoice::System, Msg::ThemeSystem),
            (ThemeChoice::Light, Msg::ThemeLight),
            (ThemeChoice::Dark, Msg::ThemeDark),
        ]
        .map(|(value, label)| {
            Button::new(("theme", value as usize))
                .outline()
                .label(t(label, cx))
                .selected(choice == value)
                .on_click(move |_, _, cx| theme::set_choice(value, cx))
        });
        let locale = i18n(cx).locale();
        let languages = Locale::ALL.map(|value| {
            Button::new(("language", value as usize))
                .outline()
                .label(value.name())
                .selected(locale == value)
                .on_click(move |_, _, cx| set_locale(value, cx))
        });
        let mut content = vec![
            // The line below the heading is enough.
            section(Msg::SettingsAppearance, None, cx)
                .border_t_0()
                .pt_0()
                .child(h_flex().gap_2().children(themes))
                .into_any_element(),
            section(Msg::SettingsLanguage, None, cx)
                .child(h_flex().gap_2().children(languages))
                .into_any_element(),
            section(Msg::Shortcuts, None, cx)
                .child(
                    h_flex().child(
                        Button::new("open-shortcuts")
                            .outline()
                            .label(t(Msg::ShortcutsCustomize, cx))
                            .on_click(cx.listener(|_, _, _, cx| cx.emit(SettingsEvent::Shortcuts))),
                    ),
                )
                .into_any_element(),
        ];
        content.push(self.render_right_click(cx).into_any_element());
        content.push(self.render_updates(cx).into_any_element());
        if matches!(store(cx).read(cx).state, State::Open(_)) {
            content.push(self.render_completion(cx).into_any_element());
            content.push(self.render_security(cx).into_any_element());
            content.push(self.backups.clone().into_any_element());
            let imports = [
                (Source::Termius, Msg::ImportTermius),
                (Source::OpenSsh, Msg::ImportOpenssh),
                (Source::Putty, Msg::ImportPutty),
                (Source::Csv, Msg::ImportCsv),
            ]
            .map(|(source, label)| {
                Button::new(("import", source as usize))
                    .outline()
                    .label(t(label, cx))
                    .on_click(
                        cx.listener(move |_, _, _, cx| cx.emit(SettingsEvent::Import(source))),
                    )
            });
            content.push(
                section(Msg::SettingsImport, Some(Msg::ImportTermiusHint), cx)
                    .child(h_flex().flex_wrap().gap_2().children(imports))
                    .into_any_element(),
            );
        }
        page(
            "settings",
            t(Msg::NavSettings, cx),
            None,
            [],
            self.error.clone(),
            content,
            cx,
        )
    }
}
