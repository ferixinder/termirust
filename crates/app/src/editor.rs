//! What the detail pages have in common.

use gpui::component::WindowExt as _;
use gpui::component::button::{Button, ButtonVariant, ButtonVariants as _};
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::{
    Error, ForwardId, GroupId, HostId, IdentityId, KeyId, KnownHostId, LogId, ProxyId, Result,
    SnippetId, TemplateId, Writer,
};

use crate::i18n::{i18n, t};
use crate::store::{Data, store};

/// Something that can be selected in the side panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Item {
    Host(HostId),
    Group(GroupId),
    Identity(IdentityId),
    Key(KeyId),
    Snippet(SnippetId),
    KnownHost(KnownHostId),
    Forward(ForwardId),
    Proxy(ProxyId),
    Log(LogId),
    Template(TemplateId),
}

pub enum EditorEvent {
    Saved(Item),
    Closed,
    Connect(HostId),
    /// Shows the files of a host.
    Files(HostId),
    /// Types a snippet into the terminal used last.
    Run(SnippetId),
    Batch(SnippetId),
    /// Opens the saved tabs and splits of a template.
    OpenTemplate(TemplateId),
}

pub trait Editor: Render + EventEmitter<EditorEvent> {
    fn set_error(&mut self, error: Option<SharedString>);

    /// [`Data::print`] of the version that the user knows about: what the form was filled
    /// with, or what they were warned that saving replaces. `None` for new entries.
    fn seen(&mut self) -> Option<&mut Option<u64>> {
        None
    }
}

pub fn vault_error(err: &Error, cx: &App) -> SharedString {
    let msg = match err {
        Error::Locked => Msg::VaultErrorLocked,
        Error::WrongPassword | Error::EmptyPassword => Msg::VaultErrorWrongPassword,
        Error::DeviceKeyMissing => Msg::VaultErrorKeyMissing,
        Error::Damaged => Msg::VaultErrorDamaged,
        Error::NewerFormat => Msg::VaultErrorNewer,
        Error::Keychain(_) => Msg::VaultErrorKeychain,
        Error::NotFound | Error::Database(_) | Error::Io(_) | Error::Random => {
            return i18n(cx)
                .text_with(Msg::VaultErrorOther, "error", err.to_string())
                .into();
        }
    };
    t(msg, cx)
}

/// Stores changes made in an editor and reports the result to the workspace.
///
/// An entry can have changed since it was opened, for example through syncing. Saving the
/// form would then silently undo that, so the user is told first.
pub fn commit<E: Editor>(
    editor: &mut E,
    cx: &mut Context<E>,
    event: EditorEvent,
    change: impl FnOnce(&Writer<'_>) -> Result<()> + Send + 'static,
) {
    let saved = match event {
        EditorEvent::Saved(item) => Some(item),
        _ => None,
    };
    let seen = editor.seen().and_then(|seen| *seen);
    let change = move |w: &Writer<'_>| {
        let print = || Data::editable(w).map(|data| saved.map(|item| data.print(item)));
        let now = print()?;
        if saved.is_some() && seen.is_some() && now != seen {
            return Ok((false, now));
        }
        change(w)?;
        Ok((true, print()?))
    };
    let stored = store(cx).update(cx, |store, cx| store.change(cx, change));
    cx.spawn(async move |this, cx| {
        let result = stored.await;
        let _ = this.update(cx, |this, cx| {
            match result {
                Ok((is_stored, print)) => {
                    // Saving again replaces exactly this version, and none that comes later.
                    if let Some(seen) = this.seen() {
                        *seen = print;
                    }
                    if is_stored {
                        cx.emit(event);
                    } else {
                        this.set_error(Some(t(Msg::ErrorChanged, cx)));
                    }
                }
                Err(err) => this.set_error(Some(vault_error(&err, cx))),
            }
            cx.notify();
        });
    })
    .detach();
}

/// Shows an error above the form.
pub fn reject<E: Editor>(editor: &mut E, msg: Msg, cx: &mut Context<E>) {
    editor.set_error(Some(t(msg, cx)));
    cx.notify();
}

pub fn save_button<E: Editor>(cx: &Context<E>, save: fn(&mut E, &mut Context<E>)) -> AnyElement {
    Button::new("save")
        .primary()
        .label(t(Msg::Save, cx))
        .on_click(cx.listener(move |this, event: &ClickEvent, _, cx| {
            // The second half of a double click must not confirm what the first one asks.
            if event.click_count() < 2 {
                save(this, cx);
            }
        }))
        .into_any_element()
}

/// Asks before deleting.
pub fn delete_button<E: Editor>(
    cx: &Context<E>,
    delete: fn(&mut E, &mut Context<E>),
) -> AnyElement {
    let editor = cx.entity();
    Button::new("delete")
        .ghost()
        .label(t(Msg::Delete, cx))
        .on_click(move |_, window, cx| {
            let editor = editor.clone();
            window.open_alert_dialog(cx, move |dialog, _, cx| {
                let editor = editor.clone();
                dialog
                    .title(t(Msg::DeleteQuestion, cx))
                    .description(t(Msg::DeleteHint, cx))
                    .ok_text(t(Msg::Delete, cx))
                    .ok_variant(ButtonVariant::Danger)
                    .cancel_text(t(Msg::Cancel, cx))
                    .show_cancel(true)
                    .on_ok(move |_, _, cx| {
                        editor.update(cx, delete);
                        true
                    })
            });
        })
        .into_any_element()
}

macro_rules! editor {
    ($name:ident $(, $seen:ident)?) => {
        impl EventEmitter<EditorEvent> for $name {}

        impl Editor for $name {
            fn set_error(&mut self, error: Option<SharedString>) {
                self.error = error;
            }

            $(fn seen(&mut self) -> Option<&mut Option<u64>> {
                Some(&mut self.$seen)
            })?
        }
    };
}

pub(crate) use editor;

/// A name for the heading, or the text for new records.
pub fn heading(name: &str, is_new: bool, new: Msg, cx: &App) -> SharedString {
    if is_new {
        t(new, cx)
    } else {
        name.to_owned().into()
    }
}

pub fn buttons<E: Editor>(
    is_new: bool,
    save: fn(&mut E, &mut Context<E>),
    delete: fn(&mut E, &mut Context<E>),
    cx: &Context<E>,
) -> Vec<AnyElement> {
    let mut buttons = Vec::new();
    if !is_new {
        buttons.push(delete_button(cx, delete));
    }
    buttons.push(save_button(cx, save));
    buttons
}
