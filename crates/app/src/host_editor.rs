//! The form for hosts and groups, which share their connection settings.

use gpui::component::button::Button;
use gpui::component::input::{InputState, TextareaState};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::{
    Group, GroupId, Host, HostId, Identity, IdentityId, KeyId, ProxyId, Secret, Settings,
    SnippetId, group_chain,
};

use crate::editor::{Editor, EditorEvent, Item, commit, delete_button, reject, save_button};
use crate::form::{
    Choices, area, choices, chosen, input, page, password, password_input, row, section, select,
    text, textarea, value,
};
use crate::i18n::{i18n, t};
use crate::network_editors::proxy_name;
use crate::store::{Data, data};

enum Target {
    Host(Host),
    Group(Group),
}

pub struct HostEditor {
    target: Target,
    is_new: bool,
    error: Option<SharedString>,
    label: Entity<InputState>,
    address: Entity<InputState>,
    group: Entity<Choices<Option<GroupId>>>,
    tags: Entity<InputState>,
    notes: Entity<TextareaState>,
    port: Entity<InputState>,
    /// A shared login, or `None` for the fields below.
    identity: Entity<Choices<Option<IdentityId>>>,
    username: Entity<InputState>,
    password: Entity<InputState>,
    key: Entity<Choices<Option<KeyId>>>,
    jump_host: Entity<Choices<Option<HostId>>>,
    proxy: Entity<Choices<Option<ProxyId>>>,
    agent_forwarding: Entity<Choices<Option<bool>>>,
    legacy_algorithms: Entity<Choices<Option<bool>>>,
    log_sessions: Entity<Choices<Option<bool>>>,
    keepalive: Entity<InputState>,
    snippet: Entity<Choices<Option<SnippetId>>>,
    environment: Entity<TextareaState>,
}

impl EventEmitter<EditorEvent> for HostEditor {}

impl Editor for HostEditor {
    fn set_error(&mut self, error: Option<SharedString>) {
        self.error = error;
    }
}

impl HostEditor {
    pub fn new_host(group: Option<GroupId>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let host = Host {
            id: HostId::new(),
            label: String::new(),
            address: String::new(),
            group,
            tags: Vec::new(),
            notes: String::new(),
            settings: Settings::default(),
        };
        Self::new(Target::Host(host), true, window, cx)
    }

    pub fn new_group(parent: Option<GroupId>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let group = Group {
            id: GroupId::new(),
            label: String::new(),
            parent,
            settings: Settings::default(),
        };
        Self::new(Target::Group(group), true, window, cx)
    }

    pub fn host(host: Host, window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::new(Target::Host(host), false, window, cx)
    }

    pub fn group(group: Group, window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::new(Target::Group(group), false, window, cx)
    }

    fn new(target: Target, is_new: bool, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (label, address, tags, notes, group, settings) = match &target {
            Target::Host(h) => (
                &h.label,
                h.address.as_str(),
                h.tags.join(", "),
                h.notes.as_str(),
                h.group,
                &h.settings,
            ),
            Target::Group(g) => (&g.label, "", String::new(), "", g.parent, &g.settings),
        };
        let all = data(cx);
        let own = settings.identity.and_then(|id| all.identity(id));
        // Logins without a name belong to this host and are edited right here.
        let (shared, own) = match own {
            Some(identity) if !identity.label.is_empty() => (Some(identity.id), None),
            own => (None, own.cloned()),
        };
        let groups: Vec<_> = all
            .groups
            .iter()
            .filter(|g| match &target {
                // A group cannot be moved into itself.
                Target::Group(this) => !group_chain(Some(g.id), |id| all.group(id))
                    .iter()
                    .any(|outer| outer.id == this.id),
                Target::Host(_) => true,
            })
            .map(|g| (g.id, all.group_path(Some(g.id))))
            .collect();
        let identities: Vec<_> = all
            .identities
            .iter()
            .filter(|i| !i.label.is_empty())
            .map(|i| (i.id, i.label.clone()))
            .collect();
        let keys: Vec<_> = all.keys.iter().map(|k| (k.id, k.label.clone())).collect();
        let hosts: Vec<_> = all
            .hosts
            .iter()
            .filter(|h| !matches!(&target, Target::Host(this) if this.id == h.id))
            .map(|h| (h.id, h.name().to_owned()))
            .collect();
        let snippets: Vec<_> = all
            .snippets
            .iter()
            .map(|s| (s.id, s.label.clone()))
            .collect();

        let proxies: Vec<_> = all.proxies.iter().map(|p| (p.id, proxy_name(p))).collect();

        let switch = [(true, t(Msg::On, cx)), (false, t(Msg::Off, cx))]
            .map(|(value, title)| (value, title.to_string()));
        let inherited = t(Msg::Inherited, cx);
        let own = own.as_ref();
        let secret = own
            .and_then(|i| i.password.as_ref())
            .map_or("", Secret::expose);
        let environment: Vec<_> = settings
            .environment
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        let number = |n: Option<u32>| n.map(|n| n.to_string()).unwrap_or_default();

        let editor = Self {
            label: text(label, window, cx),
            address: text(address, window, cx),
            group: choices(groups, t(Msg::None, cx), group, window, cx),
            tags: text(&tags, window, cx),
            notes: area(notes, window, cx),
            port: text(&number(settings.port.map(u32::from)), window, cx),
            identity: choices(identities, t(Msg::LoginOwn, cx), shared, window, cx),
            username: text(own.map_or("", |i| &i.username), window, cx),
            password: password(secret, window, cx),
            key: choices(keys, inherited.clone(), own.and_then(|i| i.key), window, cx),
            jump_host: choices(
                hosts,
                inherited.clone(),
                settings.jump_hosts.as_ref().and_then(|j| j.last().copied()),
                window,
                cx,
            ),
            proxy: choices(proxies, inherited.clone(), settings.proxy, window, cx),
            agent_forwarding: choices(
                switch.clone(),
                inherited.clone(),
                settings.agent_forwarding,
                window,
                cx,
            ),
            log_sessions: choices(
                switch.clone(),
                inherited.clone(),
                settings.log_sessions,
                window,
                cx,
            ),
            legacy_algorithms: choices(
                switch,
                inherited.clone(),
                settings.legacy_algorithms,
                window,
                cx,
            ),
            keepalive: text(&number(settings.keepalive_seconds), window, cx),
            snippet: choices(snippets, inherited, settings.startup_snippet, window, cx),
            environment: area(&environment.join("\n"), window, cx),
            target,
            is_new,
            error: None,
        };
        // The fields below depend on it.
        cx.observe(&editor.identity, |_, _, cx| cx.notify())
            .detach();
        let first = match &editor.target {
            Target::Host(_) => &editor.address,
            Target::Group(_) => &editor.label,
        };
        if is_new {
            first.update(cx, |input, cx| input.focus(window, cx));
        }
        editor.show_inherited(window, cx);
        editor
    }

    /// Shows what empty fields inherit.
    fn show_inherited(&self, window: &mut Window, cx: &mut Context<Self>) {
        let all = data(cx);
        let outer =
            Settings::default().inherit(group_chain(self.outer_group(), |id| all.group(id)));
        let login = outer.identity.and_then(|id| all.identity(id));
        let username = login.map(|i| i.username.clone()).unwrap_or_default();
        let hints = [
            (&self.port, outer.port.unwrap_or(22).to_string()),
            (&self.username, username),
            (
                &self.keepalive,
                outer.keepalive_seconds.unwrap_or(30).to_string(),
            ),
        ];
        for (input, hint) in hints {
            input.update(cx, |input, cx| input.set_placeholder(hint, window, cx));
        }
    }

    fn outer_group(&self) -> Option<GroupId> {
        match &self.target {
            Target::Host(host) => host.group,
            Target::Group(group) => group.parent,
        }
    }

    /// Imported hosts can have several in a row, of which the page shows the last one. They
    /// stay as they are until another one is chosen.
    fn jump_hosts(&self, cx: &App) -> Option<Vec<HostId>> {
        let chosen = chosen(&self.jump_host, cx)?;
        let old = self.old_settings().jump_hosts.clone();
        let old = old.filter(|hosts| hosts.last() == Some(&chosen));
        Some(old.unwrap_or_else(|| vec![chosen]))
    }

    fn old_settings(&self) -> &Settings {
        match &self.target {
            Target::Host(host) => &host.settings,
            Target::Group(group) => &group.settings,
        }
    }

    /// The login that only this host or group uses.
    fn own_identity<'a>(&self, all: &'a Data) -> Option<&'a Identity> {
        self.old_settings()
            .identity
            .and_then(|id| all.identity(id))
            .filter(|i| i.label.is_empty() && all.identity_uses(i.id) <= 1)
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let port = value(&self.port, cx);
        let port = match (port.is_empty(), port.parse::<u16>()) {
            (true, _) => None,
            (false, Ok(port)) if port > 0 => Some(port),
            _ => return reject(self, Msg::ErrorPort, cx),
        };
        let keepalive = value(&self.keepalive, cx);
        let keepalive_seconds = match (keepalive.is_empty(), keepalive.parse::<u32>()) {
            (true, _) => None,
            (false, Ok(seconds)) => Some(seconds),
            _ => return reject(self, Msg::ErrorNumber, cx),
        };
        let mut environment = Vec::new();
        for line in self.environment.read(cx).value().lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match line.split_once('=') {
                Some((name, value)) if !name.trim().is_empty() => {
                    environment.push((name.trim().to_owned(), value.to_owned()));
                }
                _ => return reject(self, Msg::ErrorEnvironment, cx),
            }
        }

        let own = self.own_identity(data(cx)).map(|i| i.id);
        let shared = chosen(&self.identity, cx);
        let mut login = None;
        if shared.is_none() {
            let password = self.password.read(cx).value();
            let identity = Identity {
                id: own.unwrap_or_else(IdentityId::new),
                label: String::new(),
                username: value(&self.username, cx),
                password: (!password.is_empty()).then(|| Secret::new(password)),
                key: chosen(&self.key, cx),
            };
            if !identity.username.is_empty()
                || identity.password.is_some()
                || identity.key.is_some()
            {
                login = Some(identity);
            }
        }
        let settings = Settings {
            port,
            identity: shared.or(login.as_ref().map(|i| i.id)),
            jump_hosts: self.jump_hosts(cx),
            proxy: chosen(&self.proxy, cx),
            agent_forwarding: chosen(&self.agent_forwarding, cx),
            legacy_algorithms: chosen(&self.legacy_algorithms, cx),
            log_sessions: chosen(&self.log_sessions, cx),
            keepalive_seconds,
            startup_snippet: chosen(&self.snippet, cx),
            environment,
        };
        let unused = own.filter(|_| login.is_none());

        let label = value(&self.label, cx);
        let group = chosen(&self.group, cx);
        match &mut self.target {
            Target::Host(host) => {
                let address = value(&self.address, cx);
                if address.is_empty() || address.contains(char::is_whitespace) {
                    return reject(self, Msg::ErrorAddress, cx);
                }
                let tags = value(&self.tags, cx);
                let host_new = Host {
                    id: host.id,
                    label,
                    address,
                    group,
                    tags: tags
                        .split(',')
                        .map(|tag| tag.trim().to_owned())
                        .filter(|tag| !tag.is_empty())
                        .collect(),
                    notes: self.notes.read(cx).value().to_string(),
                    settings,
                };
                *host = host_new.clone();
                commit(cx, EditorEvent::Saved(Item::Host(host_new.id)), move |w| {
                    if let Some(login) = login {
                        w.put(&login)?;
                    }
                    if let Some(id) = unused {
                        w.delete::<Identity>(id.uuid())?;
                    }
                    w.put(&host_new)
                });
            }
            Target::Group(group_old) => {
                if label.is_empty() {
                    return reject(self, Msg::ErrorName, cx);
                }
                let group_new = Group {
                    id: group_old.id,
                    label,
                    parent: group,
                    settings,
                };
                *group_old = group_new.clone();
                commit(
                    cx,
                    EditorEvent::Saved(Item::Group(group_new.id)),
                    move |w| {
                        if let Some(login) = login {
                            w.put(&login)?;
                        }
                        if let Some(id) = unused {
                            w.delete::<Identity>(id.uuid())?;
                        }
                        w.put(&group_new)
                    },
                );
            }
        }
        self.is_new = false;
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        let all = data(cx);
        let own = self.own_identity(all).map(|i| i.id);
        match &self.target {
            Target::Host(host) => {
                let id = host.id;
                let forwards: Vec<_> = all
                    .forwards
                    .iter()
                    .filter(|f| f.host == id)
                    .map(|f| f.id)
                    .collect();
                commit(cx, EditorEvent::Closed, move |w| {
                    if let Some(own) = own {
                        w.delete::<Identity>(own.uuid())?;
                    }
                    for forward in forwards {
                        w.delete::<termirust_vault::Forward>(forward.uuid())?;
                    }
                    w.delete::<Host>(id.uuid())
                });
            }
            Target::Group(group) => {
                let (id, parent) = (group.id, group.parent);
                // The content moves one level up instead of being deleted with the group.
                let mut hosts: Vec<_> = all.hosts.clone();
                hosts.retain(|h| h.group == Some(id));
                let mut groups: Vec<_> = all.groups.clone();
                groups.retain(|g| g.parent == Some(id));
                commit(cx, EditorEvent::Closed, move |w| {
                    for mut host in hosts {
                        host.group = parent;
                        w.put(&host)?;
                    }
                    for mut group in groups {
                        group.parent = parent;
                        w.put(&group)?;
                    }
                    if let Some(own) = own {
                        w.delete::<Identity>(own.uuid())?;
                    }
                    w.delete::<Group>(id.uuid())
                });
            }
        }
    }

    fn title(&self, cx: &App) -> SharedString {
        match &self.target {
            Target::Host(_) if self.is_new => t(Msg::HostNew, cx),
            Target::Group(_) if self.is_new => t(Msg::GroupNew, cx),
            Target::Host(host) => host.name().to_owned().into(),
            Target::Group(group) => group.label.clone().into(),
        }
    }

    fn subtitle(&self, cx: &App) -> Option<SharedString> {
        if self.is_new {
            return None;
        }
        match &self.target {
            Target::Host(host) => {
                let all = data(cx);
                let settings = all.effective(host);
                let user = settings
                    .identity
                    .and_then(|id| all.identity(id))
                    .map(|i| i.username.as_str())
                    .filter(|name| !name.is_empty());
                let user = user.map(|name| format!("{name}@")).unwrap_or_default();
                let port = settings.port.unwrap_or(22);
                Some(format!("{user}{}:{port}", host.address).into())
            }
            Target::Group(group) => {
                let count = data(cx)
                    .hosts
                    .iter()
                    .filter(|h| h.group == Some(group.id))
                    .count();
                Some(i18n(cx).text_with(Msg::HostCount, "count", count).into())
            }
        }
    }
}

impl Render for HostEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut buttons = Vec::new();
        if !self.is_new {
            buttons.push(delete_button(cx, Self::delete));
        }
        if let (Target::Host(host), false) = (&self.target, self.is_new) {
            let id = host.id;
            buttons.push(
                Button::new("files")
                    .outline()
                    .label(t(Msg::Files, cx))
                    .on_click(cx.listener(move |_, _, _, cx| cx.emit(EditorEvent::Files(id))))
                    .into_any_element(),
            );
            buttons.push(
                Button::new("connect")
                    .outline()
                    .label(t(Msg::Connect, cx))
                    .on_click(cx.listener(move |_, _, _, cx| cx.emit(EditorEvent::Connect(id))))
                    .into_any_element(),
            );
        }
        buttons.push(save_button(cx, Self::save));

        let is_host = matches!(self.target, Target::Host(_));
        let own_login = chosen(&self.identity, cx).is_none();
        let general = if is_host {
            vec![
                row([
                    input(Msg::Address, &self.address, cx),
                    input(Msg::Port, &self.port, cx).flex_none().w(px(110.)),
                ]),
                row([
                    input(Msg::Name, &self.label, cx),
                    select(Msg::Group, &self.group, cx),
                ]),
            ]
        } else {
            vec![
                row([
                    input(Msg::Name, &self.label, cx),
                    select(Msg::GroupParent, &self.group, cx),
                ]),
                row([
                    input(Msg::Port, &self.port, cx).flex_none().w(px(110.)),
                    div(),
                ]),
            ]
        };
        let login = section(Msg::Login, Some(Msg::LoginHint), cx)
            .child(select(Msg::Identity, &self.identity, cx))
            .when(own_login, |this| {
                this.child(row([
                    input(Msg::Username, &self.username, cx),
                    password_input(Msg::Password, &self.password, cx),
                ]))
                .child(select(Msg::Key, &self.key, cx))
            });
        let connection = section(Msg::Connection, None, cx)
            .child(row([
                select(Msg::JumpHost, &self.jump_host, cx),
                select(Msg::Proxy, &self.proxy, cx),
            ]))
            .child(row([
                select(Msg::StartupSnippet, &self.snippet, cx),
                select(Msg::LogSessions, &self.log_sessions, cx),
            ]))
            .child(row([
                select(Msg::AgentForwarding, &self.agent_forwarding, cx),
                select(Msg::LegacyAlgorithms, &self.legacy_algorithms, cx),
                input(Msg::Keepalive, &self.keepalive, cx),
            ]))
            .child(textarea(Msg::Environment, &self.environment, 76., cx));
        let mut content: Vec<_> = general.into_iter().map(Div::into_any_element).collect();
        content.push(login.into_any_element());
        content.push(connection.into_any_element());
        if is_host {
            content.push(
                section(Msg::Organisation, None, cx)
                    .child(input(Msg::Tags, &self.tags, cx))
                    .child(textarea(Msg::Notes, &self.notes, 96., cx))
                    .into_any_element(),
            );
        }
        page(
            "host-form",
            self.title(cx),
            self.subtitle(cx),
            buttons,
            self.error.clone(),
            content,
            cx,
        )
    }
}
