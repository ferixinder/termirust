//! Appearance, language, master password and import.

use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::input::InputState;
use gpui::component::{ActiveTheme as _, Disableable as _, h_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::{Error, Secret};

use crate::backups::Backups;
use crate::choices;
use crate::editor::vault_error;
use crate::form::{page, password, password_input, row, section};
use crate::i18n::{i18n, t};
use crate::imports::Source;
use crate::store::{State, data, store};
use crate::sync_page::SyncPage;
use crate::updates::{Status, Version, updates};

pub enum SettingsEvent {
    Import(Source),
    Shortcuts,
}

pub struct SettingsPage {
    fonts: Entity<crate::form::Choices<Option<String>>>,
    backups: Entity<Backups>,
    sync: Entity<SyncPage>,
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
        let mut names = cx.text_system().all_font_names();
        names.sort();
        names.dedup();
        let fonts = crate::form::choices(
            names.into_iter().map(|n| (n.clone(), n)),
            t(Msg::FontDefault, cx),
            crate::settings::settings(cx).terminal_font.clone(),
            window,
            cx,
        );
        cx.observe(&fonts, |_, fonts, cx| {
            let name = crate::form::chosen(&fonts, cx);
            if name != crate::settings::settings(cx).terminal_font {
                crate::settings::update(cx, |s| s.terminal_font = name);
                cx.refresh_windows();
            }
        })
        .detach();
        Self {
            fonts,
            backups: cx.new(|_| Backups::default()),
            sync: cx.new(|cx| SyncPage::new(window, cx)),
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

    fn render_completion(&self, cx: &mut Context<Self>) -> Div {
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
            .child(choices::completion(cx).child(clear))
    }

    fn render_updates(&self, cx: &mut Context<Self>) -> Div {
        let updates = updates(cx);
        let (status, next) = (updates.read(cx).status, updates.read(cx).next());
        let check = Button::new("check-updates")
            .ghost()
            .label(t(Msg::UpdateCheck, cx))
            .loading(matches!(status, Status::Checking | Status::Installing(_)))
            .on_click({
                let updates = updates.clone();
                move |_, _, cx| updates.update(cx, |updates, cx| updates.check(cx))
            });
        let next = next.map(|next| {
            Button::new("update-next")
                .primary()
                .label(t(next, cx))
                .on_click(move |_, _, cx| updates.update(cx, |updates, cx| updates.go_on(cx)))
        });
        let version = env!("CARGO_PKG_VERSION");
        let mut text = i18n(cx).text_with(Msg::UpdateInstalled, "version", version);
        let about = |msg, version: Version| {
            let text = i18n(cx).text_with(msg, "version", version.to_string());
            Some(text.into())
        };
        let result = match status {
            Status::Unknown | Status::Checking => None,
            Status::Current => Some(t(Msg::UpdateNone, cx)),
            Status::Failed => Some(t(Msg::UpdateFailed, cx)),
            Status::Available(version) => about(Msg::UpdateAvailable, version),
            Status::Installing(version) => about(Msg::UpdateInstalling, version),
            Status::Installed(version) => about(Msg::UpdateReady, version),
            Status::InstallFailed(version) => about(Msg::UpdateInstallFailed, version),
        };
        if let Some(result) = result {
            text = format!("{text} · {result}");
        }
        section(Msg::Updates, Some(Msg::UpdatesHint), cx)
            .child(div().text_sm().child(text))
            .child(choices::update_check(cx).child(check).children(next))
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
        let mut content = vec![
            // The line below the heading is enough.
            section(Msg::SettingsAppearance, None, cx)
                .border_t_0()
                .pt_0()
                .child(choices::themes(cx))
                .into_any_element(),
            section(Msg::SettingsLanguage, None, cx)
                .child(choices::languages(cx))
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
        let right_click = section(Msg::RightClick, Some(Msg::RightClickHint), cx);
        content.push(
            right_click
                .child(choices::right_click(cx))
                .into_any_element(),
        );
        content.push(self.render_updates(cx).into_any_element());
        if matches!(store(cx).read(cx).state, State::Open(_)) {
            content
                .push(crate::form::select(Msg::TerminalFont, &self.fonts, cx).into_any_element());
            content.push(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("smaller")
                            .label("−")
                            .on_click(|_, _, cx| crate::settings::zoom(-1, cx)),
                    )
                    .child(
                        crate::settings::settings(cx)
                            .terminal_size
                            .unwrap_or(14)
                            .to_string(),
                    )
                    .child(
                        Button::new("larger")
                            .label("+")
                            .on_click(|_, _, cx| crate::settings::zoom(1, cx)),
                    )
                    .child(
                        Button::new("reset-size")
                            .label(t(Msg::FontReset, cx))
                            .on_click(|_, _, cx| crate::settings::zoom(0, cx)),
                    )
                    .into_any_element(),
            );
            content.push(self.render_completion(cx).into_any_element());
            content.push(self.render_security(cx).into_any_element());
            content.push(self.sync.clone().into_any_element());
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
