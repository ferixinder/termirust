//! Forms for logins, keys, snippets and known hosts.

use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::input::{InputState, TextareaState};
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::{Identity, IdentityId, KeyId, KnownHost, Secret, Snippet, SnippetId, SshKey};

use crate::editor::{
    Editor, EditorEvent, Item, buttons, commit, delete_button, editor, heading, reject,
};
use crate::form::{
    Choices, area, choices, chosen, field, input, page, password, password_input, row, select,
    text, textarea, value,
};
use crate::i18n::{i18n, t};
use crate::store::data;

pub struct IdentityEditor {
    identity: Identity,
    is_new: bool,
    seen: Option<u64>,
    error: Option<SharedString>,
    label: Entity<InputState>,
    username: Entity<InputState>,
    password: Entity<InputState>,
    key: Entity<Choices<Option<KeyId>>>,
}

editor!(IdentityEditor, seen);

impl IdentityEditor {
    pub fn new(identity: Option<Identity>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let is_new = identity.is_none();
        let identity = identity.unwrap_or_else(|| Identity {
            id: IdentityId::new(),
            label: String::new(),
            username: String::new(),
            password: None,
            key: None,
        });
        let keys: Vec<_> = data(cx)
            .keys
            .iter()
            .map(|k| (k.id, k.label.clone()))
            .collect();
        let secret = identity.password.as_ref().map_or("", Secret::expose);
        let label = text(&identity.label, window, cx);
        if is_new {
            label.update(cx, |input, cx| input.focus(window, cx));
        }
        let seen = (!is_new).then(|| data(cx).print(Item::Identity(identity.id)));
        Self {
            seen,
            label,
            username: text(&identity.username, window, cx),
            password: password(secret, window, cx),
            key: choices(keys, t(Msg::None, cx), identity.key, window, cx),
            identity,
            is_new,
            error: None,
        }
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let username = value(&self.username, cx);
        let label = match value(&self.label, cx) {
            label if label.is_empty() => username.clone(),
            label => label,
        };
        if label.is_empty() {
            return reject(self, Msg::ErrorName, cx);
        }
        let password = self.password.read(cx).value();
        self.identity = Identity {
            id: self.identity.id,
            label,
            username,
            password: (!password.is_empty()).then(|| Secret::new(password)),
            key: chosen(&self.key, cx),
        };
        self.is_new = false;
        let identity = self.identity.clone();
        let event = EditorEvent::Saved(Item::Identity(identity.id));
        commit(self, cx, event, move |w| w.put(&identity));
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        if data(cx).identity_uses(self.identity.id) > 0 {
            return reject(self, Msg::ErrorIdentityInUse, cx);
        }
        let id = self.identity.id.uuid();
        commit(self, cx, EditorEvent::Closed, move |w| {
            w.delete::<Identity>(id)
        });
    }
}

impl Render for IdentityEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let uses = data(cx).identity_uses(self.identity.id);
        let subtitle = i18n(cx).text_with(Msg::UsedByCount, "count", uses);
        let content = [
            input(Msg::Name, &self.label, cx),
            row([
                input(Msg::Username, &self.username, cx),
                password_input(Msg::Password, &self.password, cx),
            ]),
            select(Msg::Key, &self.key, cx),
        ];
        page(
            "identity-form",
            heading(&self.identity.label, self.is_new, Msg::IdentityNew, cx),
            (!self.is_new).then(|| subtitle.into()),
            buttons(self.is_new, Self::save, Self::delete, cx),
            self.error.clone(),
            content.map(Div::into_any_element),
            cx,
        )
    }
}

use crate::store::store;
use termirust_ssh::key_tools::{self, Kind};

mod install;
type Generated = (Secret, Secret, String, (String, String));
pub struct KeyEditor {
    install: Option<install::Install>,
    pub generate: bool,
    kind: Entity<Choices<Kind>>,
    confirm: Entity<InputState>,
    working: Option<Task<()>>,
    public: Option<(String, String)>,
    key: SshKey,
    is_new: bool,
    seen: Option<u64>,
    error: Option<SharedString>,
    label: Entity<InputState>,
    private: Entity<TextareaState>,
    passphrase: Entity<InputState>,
    certificate: Entity<TextareaState>,
    /// Whether the private key is shown. It stays hidden until the user asks for it.
    revealed: bool,
}

editor!(KeyEditor, seen);

/// Far above any real key file.
const MAX_KEY_FILE: u64 = 1024 * 1024;

impl KeyEditor {
    pub fn new(key: Option<SshKey>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let is_new = key.is_none();
        let key = key.unwrap_or_else(|| SshKey {
            id: KeyId::new(),
            label: String::new(),
            private: Secret::default(),
            passphrase: None,
            public: String::new(),
            certificate: None,
        });
        let passphrase = key.passphrase.as_ref().map_or("", Secret::expose);
        let label = text(&key.label, window, cx);
        if is_new {
            label.update(cx, |input, cx| input.focus(window, cx));
        }
        let seen = (!is_new).then(|| data(cx).print(Item::Key(key.id)));
        cx.observe(&store(cx), |this, store, cx| {
            if !store.read(cx).is_open() {
                this.working = None;
                this.install = None;
            }
        })
        .detach();
        if !is_new {
            Self::derive(key.clone(), cx);
        }
        Self {
            generate: false,
            working: None,
            install: None,
            public: None,
            kind: crate::form::options(
                [
                    (Kind::Ed25519, t(Msg::KeyEd, cx).to_string()),
                    (Kind::Rsa, t(Msg::KeyRsa, cx).to_string()),
                    (Kind::P256, t(Msg::KeyEc, cx).to_string()),
                ],
                &Kind::Ed25519,
                window,
                cx,
            ),
            confirm: password("", window, cx),
            seen,
            label,
            private: area("", window, cx),
            passphrase: password(passphrase, window, cx),
            certificate: area(key.certificate.as_deref().unwrap_or(""), window, cx),
            key,
            is_new,
            error: None,
            revealed: is_new,
        }
    }

    fn derive(key: SshKey, cx: &mut Context<Self>) {
        let source = key.clone();
        let task = cx.background_spawn(async move {
            key_tools::public(
                source.private.expose(),
                source.passphrase.as_ref().map(Secret::expose),
                &source.label,
            )
        });
        cx.spawn(async move |this, cx| {
            let public = task.await;
            let _ = this.update(cx, |this, cx| {
                if this.key.private == key.private
                    && this.key.label == key.label
                    && this.key.passphrase == key.passphrase
                {
                    this.public = public;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn generate_key(&mut self, cx: &mut Context<Self>) {
        if self.working.is_some() {
            return;
        }
        let label = value(&self.label, cx);
        if label.is_empty() {
            return reject(self, Msg::ErrorName, cx);
        }
        let pass = Secret::new(self.passphrase.read(cx).value());
        if self.confirm.read(cx).value() != pass.expose() {
            return reject(self, Msg::KeyMismatch, cx);
        }
        let kind = crate::form::picked(&self.kind, cx).unwrap_or(Kind::Ed25519);
        let task = cx.background_spawn(async move {
            let pem = key_tools::generate(kind, pass.expose())?;
            let public = key_tools::public(pem.expose(), None, &label)?;
            Some((Secret::new(pem.expose()), pass, label, public))
        });
        self.await_generation(task, cx);
    }

    pub(crate) fn await_generation(
        &mut self,
        task: Task<Option<Generated>>,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.working = Some(cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                this.working = None;
                if !store(cx).read(cx).is_open() {
                    return;
                }
                let Some((private, pass, label, public)) = result else {
                    return reject(this, Msg::KeyFailed, cx);
                };
                this.key.private = private;
                this.key.passphrase = (!pass.is_empty()).then_some(pass);
                this.key.label = label;
                this.key.public = public.0.clone();
                this.public = Some(public);
                this.is_new = false;
                this.generate = false;
                this.revealed = false;
                let key = this.key.clone();
                commit(this, cx, EditorEvent::Saved(Item::Key(key.id)), move |w| {
                    w.put(&key)
                });
            });
        }));
        cx.notify();
    }

    fn load_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: None,
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = picked.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            let read = cx
                .background_spawn(async move {
                    if std::fs::metadata(&path)?.len() > MAX_KEY_FILE {
                        return Err(std::io::ErrorKind::FileTooLarge.into());
                    }
                    std::fs::read_to_string(&path)
                })
                .await;
            let _ = this.update_in(cx, |this, window, cx| match read {
                Ok(content) => {
                    this.error = None;
                    this.revealed = true;
                    this.private
                        .update(cx, |input, cx| input.set_value(content, window, cx));
                    if value(&this.label, cx).is_empty() {
                        let name = name.unwrap_or_default();
                        this.label
                            .update(cx, |input, cx| input.set_value(name, window, cx));
                    }
                    cx.notify();
                }
                Err(_) => reject(this, Msg::ErrorKeyFile, cx),
            });
        })
        .detach();
    }

    fn reveal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let private = self.key.private.expose().to_owned();
        self.private
            .update(cx, |input, cx| input.set_value(private, window, cx));
        self.revealed = true;
        cx.notify();
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let label = value(&self.label, cx);
        if label.is_empty() {
            return reject(self, Msg::ErrorName, cx);
        }
        let private = if self.revealed {
            let text = self.private.read(cx).value();
            if !text.contains("PRIVATE KEY") && !text.starts_with("PuTTY-User-Key-File") {
                return reject(self, Msg::ErrorKeyFormat, cx);
            }
            // OpenSSH refuses keys whose last line is not ended.
            Secret::new(format!("{}\n", text.trim()))
        } else {
            self.key.private.clone()
        };
        let passphrase = self.passphrase.read(cx).value();
        let certificate = self.certificate.read(cx).value().trim().to_owned();
        let changed = private != self.key.private;
        self.key = SshKey {
            id: self.key.id,
            label,
            private,
            passphrase: (!passphrase.is_empty()).then(|| Secret::new(passphrase)),
            public: if changed {
                String::new()
            } else {
                self.key.public.clone()
            },
            certificate: (!certificate.is_empty()).then_some(certificate),
        };
        self.is_new = false;
        self.revealed = false;
        self.public = None;
        Self::derive(self.key.clone(), cx);
        let key = self.key.clone();
        commit(self, cx, EditorEvent::Saved(Item::Key(key.id)), move |w| {
            w.put(&key)
        });
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        let id = self.key.id;
        if data(cx).identities.iter().any(|i| i.key == Some(id)) {
            return reject(self, Msg::ErrorKeyInUse, cx);
        }
        commit(self, cx, EditorEvent::Closed, move |w| {
            w.delete::<SshKey>(id.uuid())
        });
    }
}

impl Render for KeyEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.install.is_some() {
            return self.install_page(cx);
        }
        if self.generate {
            let mut actions = Vec::new();
            let mut content = vec![
                input(Msg::Name, &self.label, cx),
                select(Msg::KeyType, &self.kind, cx),
                row([
                    password_input(Msg::KeyPassphrase, &self.passphrase, cx),
                    password_input(Msg::KeyConfirm, &self.confirm, cx),
                ]),
            ];
            if self.working.is_some() {
                content = vec![div().child(t(Msg::KeyWorking, cx))];
            } else {
                actions.push(
                    Button::new("generate-key")
                        .primary()
                        .label(t(Msg::KeyGenerate, cx))
                        .on_click(cx.listener(|this, _, _, cx| this.generate_key(cx)))
                        .into_any_element(),
                );
            }
            return page(
                "generate-form",
                t(Msg::KeyGenerate, cx),
                Some(t(Msg::KeyHint, cx)),
                actions,
                self.error.clone(),
                content.into_iter().map(Div::into_any_element),
                cx,
            );
        }
        let load = Button::new("load-key")
            .outline()
            .label(t(Msg::KeyLoadFile, cx))
            .on_click(cx.listener(|this, _, window, cx| this.load_file(window, cx)));
        let private = if self.revealed {
            textarea(Msg::KeyPrivate, &self.private, 180., cx)
        } else {
            let show = Button::new("show-key")
                .outline()
                .label(t(Msg::KeyShow, cx))
                .on_click(cx.listener(|this, _, window, cx| this.reveal(window, cx)));
            field(Msg::KeyPrivate, div().flex().child(show), cx)
        };
        let mut content = vec![
            input(Msg::Name, &self.label, cx),
            private,
            div().flex().child(load),
            password_input(Msg::KeyPassphrase, &self.passphrase, cx),
        ];
        if let Some((line, fp)) = &self.public {
            let copy = line.clone();
            let public = div()
                .text_xs()
                .font_family(crate::variables::terminal_family(cx))
                .whitespace_nowrap()
                .child(line.clone());
            content.push(field(
                Msg::HostKeyFingerprint,
                div()
                    .text_xs()
                    .font_family(crate::variables::terminal_family(cx))
                    .child(fp.clone()),
                cx,
            ));
            let public = div()
                .flex()
                .gap_2()
                .child(
                    div()
                        .id("key-line")
                        .flex_1()
                        .min_w_0()
                        .overflow_x_scroll()
                        .child(public),
                )
                .child(
                    Button::new("copy-public")
                        .outline()
                        .label(t(Msg::ShortcutCopy, cx))
                        .on_click(move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(copy.clone()))
                        }),
                );
            content.push(field(Msg::KeyPublic, public, cx));
            content.push(
                div().flex().child(
                    Button::new("install-key")
                        .outline()
                        .label(t(Msg::KeyInstall, cx))
                        .on_click(cx.listener(|this, _, window, cx| this.install(window, cx))),
                ),
            );
        } else if !self.key.public.is_empty() {
            // Only shown. A key is never sent to a server unless it was derived from this one.
            let public = div()
                .text_xs()
                .font_family(crate::variables::terminal_family(cx))
                .child(self.key.public.clone());
            content.push(field(Msg::KeyPublic, public, cx));
        }
        content.push(textarea(Msg::KeyCertificate, &self.certificate, 76., cx));
        page(
            "key-form",
            heading(&self.key.label, self.is_new, Msg::KeyNew, cx),
            None,
            buttons(self.is_new, Self::save, Self::delete, cx),
            self.error.clone(),
            content.into_iter().map(Div::into_any_element),
            cx,
        )
    }
}

pub struct SnippetEditor {
    snippet: Snippet,
    is_new: bool,
    seen: Option<u64>,
    error: Option<SharedString>,
    label: Entity<InputState>,
    package: Entity<InputState>,
    script: Entity<TextareaState>,
}

editor!(SnippetEditor, seen);

impl SnippetEditor {
    pub fn new(snippet: Option<Snippet>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let is_new = snippet.is_none();
        let snippet = snippet.unwrap_or_else(|| Snippet {
            id: SnippetId::new(),
            label: String::new(),
            package: String::new(),
            script: String::new(),
        });
        let label = text(&snippet.label, window, cx);
        if is_new {
            label.update(cx, |input, cx| input.focus(window, cx));
        }
        let seen = (!is_new).then(|| data(cx).print(Item::Snippet(snippet.id)));
        Self {
            seen,
            label,
            package: text(&snippet.package, window, cx),
            script: area(&snippet.script, window, cx),
            snippet,
            is_new,
            error: None,
        }
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let label = value(&self.label, cx);
        if label.is_empty() {
            return reject(self, Msg::ErrorName, cx);
        }
        self.snippet = Snippet {
            id: self.snippet.id,
            label,
            package: value(&self.package, cx),
            script: self.script.read(cx).value().to_string(),
        };
        self.is_new = false;
        let snippet = self.snippet.clone();
        let event = EditorEvent::Saved(Item::Snippet(snippet.id));
        commit(self, cx, event, move |w| w.put(&snippet));
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        let id = self.snippet.id.uuid();
        commit(self, cx, EditorEvent::Closed, move |w| {
            w.delete::<Snippet>(id)
        });
    }
}

impl Render for SnippetEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = [
            row([
                input(Msg::Name, &self.label, cx),
                input(Msg::SnippetPackage, &self.package, cx),
            ]),
            textarea(Msg::SnippetScript, &self.script, 280., cx),
        ];
        let mut buttons = buttons(self.is_new, Self::save, Self::delete, cx);
        if !self.is_new {
            let id = self.snippet.id;
            let run = Button::new("run")
                .outline()
                .label(t(Msg::Run, cx))
                .on_click(cx.listener(move |_, _, _, cx| cx.emit(EditorEvent::Run(id))));
            buttons.insert(1, run.into_any_element());
            buttons.insert(
                2,
                Button::new("run-hosts")
                    .label(t(Msg::RunHosts, cx))
                    .on_click(cx.listener(move |_, _, _, cx| cx.emit(EditorEvent::Batch(id))))
                    .into_any_element(),
            );
        }
        page(
            "snippet-form",
            heading(&self.snippet.label, self.is_new, Msg::SnippetNew, cx),
            None,
            buttons,
            self.error.clone(),
            content.map(Div::into_any_element),
            cx,
        )
    }
}

pub struct KnownHostView {
    known: KnownHost,
    error: Option<SharedString>,
}

editor!(KnownHostView);

impl KnownHostView {
    pub fn new(known: KnownHost) -> Self {
        Self { known, error: None }
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        let id = self.known.id.uuid();
        commit(self, cx, EditorEvent::Closed, move |w| {
            w.delete::<KnownHost>(id)
        });
    }
}

impl Render for KnownHostView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let key = div().text_sm().child(self.known.key.clone());
        page(
            "known-host",
            format!("{}:{}", self.known.address, self.known.port).into(),
            Some(t(Msg::KnownHostHint, cx)),
            [delete_button(cx, Self::delete)],
            self.error.clone(),
            [field(Msg::KeyPublic, key, cx).into_any_element()],
            cx,
        )
    }
}
