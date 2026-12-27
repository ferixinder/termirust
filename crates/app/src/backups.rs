//! The file is chosen before asking for the backup password.

use std::path::PathBuf;

use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::input::InputState;
use gpui::component::{ActiveTheme as _, Disableable as _, h_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::{BackupError, Restored, Secret, Vault};

use crate::editor::vault_error;
use crate::form::{password, password_input, row, section};
use crate::i18n::{i18n, t};
use crate::imports::pick_file;
use crate::store::store;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Export,
    Restore,
}

struct Form {
    path: PathBuf,
    mode: Mode,
    password: Entity<InputState>,
    repeat: Entity<InputState>,
}

#[derive(Default)]
pub struct Backups {
    form: Option<Form>,
    busy: bool,
    error: Option<SharedString>,
    done: Option<Outcome>,
}

enum Outcome {
    Saved,
    Restored(Restored),
}

fn validate(mode: Mode, password: &Secret, repeat: &Secret) -> Result<(), Msg> {
    if password.is_empty() {
        Err(Msg::BackupEmpty)
    } else if mode == Mode::Export && password != repeat {
        Err(Msg::PasswordMismatch)
    } else {
        Ok(())
    }
}

fn run(vault: &Vault, mode: Mode, path: PathBuf, password: Secret) -> Result<Outcome, BackupError> {
    match mode {
        Mode::Export => vault.export(&password, &path).map(|()| Outcome::Saved),
        Mode::Restore => vault.import(&password, &path).map(Outcome::Restored),
    }
}

fn error(err: BackupError, cx: &App) -> SharedString {
    t(
        match err {
            BackupError::EmptyPassword => Msg::BackupEmpty,
            BackupError::NotABackup => Msg::BackupInvalid,
            BackupError::Unreadable => Msg::BackupUnreadable,
            BackupError::NewerFormat => Msg::BackupNewer,
            BackupError::TooLarge => Msg::BackupLarge,
            BackupError::Io(_) => Msg::BackupIo,
            BackupError::Vault(err) => return vault_error(&err, cx),
        },
        cx,
    )
}

impl Backups {
    fn pick(&mut self, mode: Mode, window: &mut Window, cx: &mut Context<Self>) {
        self.busy = true;
        self.done = None;
        self.error = None;
        cx.notify();
        let picked = match mode {
            Mode::Restore => pick_file(cx),
            Mode::Export => {
                let dir = std::env::home_dir().unwrap_or_default();
                let picked = cx.prompt_for_new_path(&dir, Some("termirust.backup"));
                cx.background_spawn(async move {
                    match picked.await {
                        Ok(Ok(path)) => Ok(path),
                        _ => Err(()),
                    }
                })
            }
        };
        cx.spawn_in(window, async move |this, cx| {
            let result = picked.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(Some(path)) => {
                        this.form = Some(Form {
                            path,
                            mode,
                            password: password("", window, cx),
                            repeat: password("", window, cx),
                        })
                    }
                    Ok(None) => {}
                    Err(()) => this.error = Some(t(Msg::FilePickerFailed, cx)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = self.form.take() else { return };
        let pass = Secret::new(form.password.read(cx).value());
        let repeat = Secret::new(form.repeat.read(cx).value());
        self.error = None;
        cx.notify();
        if let Err(msg) = validate(form.mode, &pass, &repeat) {
            self.error = Some(t(msg, cx));
            self.form = Some(Form {
                password: password("", window, cx),
                repeat: password("", window, cx),
                ..form
            });
            return;
        }
        // Drop both inputs, including their undo history, before work starts.
        let Form { mode, path, .. } = form;
        self.busy = true;
        let work = store(cx).update(cx, |store, cx| {
            store.with_vault(cx, move |vault| run(vault, mode, path, pass))
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match result {
                    Ok(done) => this.done = Some(done),
                    Err(err) => this.error = Some(error(err, cx)),
                }
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for Backups {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut content = section(Msg::Backups, Some(Msg::BackupHint), cx);
        if let Some(form) = &self.form {
            let mut fields = vec![password_input(Msg::BackupPassword, &form.password, cx)];
            let label = if form.mode == Mode::Export {
                fields.push(password_input(Msg::PasswordRepeat, &form.repeat, cx));
                Msg::BackupExport
            } else {
                Msg::BackupRestore
            };
            content = content
                .child(
                    div()
                        .text_sm()
                        .child(form.path.to_string_lossy().into_owned()),
                )
                .child(row(fields))
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("backup-submit")
                                .primary()
                                .label(t(label, cx))
                                .on_click(
                                    cx.listener(|this, _, window, cx| this.submit(window, cx)),
                                ),
                        )
                        .child(
                            Button::new("backup-cancel")
                                .ghost()
                                .label(t(Msg::Cancel, cx))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.form = None;
                                    this.error = None;
                                    cx.notify();
                                })),
                        ),
                );
        } else {
            let actions = [
                (Mode::Export, Msg::BackupExport),
                (Mode::Restore, Msg::BackupRestore),
            ]
            .map(|(mode, label)| {
                Button::new(("backup", mode as usize))
                    .outline()
                    .disabled(self.busy)
                    .label(t(label, cx))
                    .on_click(cx.listener(move |this, _, window, cx| this.pick(mode, window, cx)))
            });
            content = content.child(h_flex().gap_2().children(actions).when(self.busy, |row| {
                row.child(gpui::component::spinner::Spinner::new())
            }));
        }
        if let Some(done) = &self.done {
            let message = match done {
                Outcome::Saved => t(Msg::BackupSaved, cx),
                Outcome::Restored(restored) => [
                    i18n(cx).text_with(Msg::BackupAdded, "count", restored.added),
                    i18n(cx).text_with(Msg::BackupExisting, "count", restored.existing),
                ]
                .join(" · ")
                .into(),
            };
            content = content.child(div().text_sm().child(message));
        }
        content.when_some(self.error.clone(), |content, message| {
            content.child(div().text_sm().text_color(cx.theme().danger).child(message))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Mode, Msg, Secret, validate};

    #[test]
    fn only_export_needs_confirmation() {
        let blank = Secret::default();
        let pass = Secret::new(" example ");
        assert_eq!(
            validate(Mode::Restore, &blank, &blank),
            Err(Msg::BackupEmpty)
        );
        assert_eq!(
            validate(Mode::Export, &pass, &blank),
            Err(Msg::PasswordMismatch)
        );
        assert_eq!(validate(Mode::Restore, &pass, &blank), Ok(()));
        assert_eq!(validate(Mode::Export, &pass, &pass), Ok(()));
    }
}
