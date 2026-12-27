//! The form for hosts and groups, which share their connection settings.

use gpui::component::button::Button;
use gpui::component::input::{InputState, TextareaState};
use gpui::component::{Sizable as _, h_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::{
    FlowControl, Group, GroupId, Host, HostId, Identity, IdentityId, KeyId, Parity, Protocol,
    ProxyId, Secret, SerialLine, Settings, SnippetId, Writer, group_chain,
};

use crate::editor::{Editor, EditorEvent, Item, commit, delete_button, reject, save_button};
use crate::form::{
    Choices, area, choices, chosen, input, options, page, password, password_input, picked, row,
    section, select, text, textarea, value,
};
use crate::i18n::{i18n, t};
use crate::line::{TELNET_PORT, telnet_port};
use crate::network_editors::proxy_name;
use crate::store::{Data, data};

enum Target {
    Host(Host),
    Group(Group),
}

/// A [`Protocol`] without its settings.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ssh,
    Mosh,
    Telnet,
    Serial,
}

struct Port {
    path: String,
    description: String,
}

pub struct HostEditor {
    target: Target,
    is_new: bool,
    seen: Option<u64>,
    error: Option<SharedString>,
    label: Entity<InputState>,
    address: Entity<InputState>,
    protocol: Entity<Choices<Kind>>,
    baud: Entity<InputState>,
    data_bits: Entity<Choices<u8>>,
    parity: Entity<Choices<Parity>>,
    stop_bits: Entity<Choices<u8>>,
    flow_control: Entity<Choices<FlowControl>>,
    /// The serial ports of this computer, once somebody needs them.
    ports: Option<Vec<Port>>,
    group: Entity<Choices<Option<GroupId>>>,
    tags: Entity<InputState>,
    notes: Entity<TextareaState>,
    port: Entity<InputState>,
    /// A shared login, or `None` for the fields below.
    identity: Entity<Choices<Option<IdentityId>>>,
    username: Entity<InputState>,
    password: Entity<InputState>,
    key: Entity<Choices<Option<KeyId>>>,
    /// The hosts on the way. Imported hosts can have several in a row, which can only be
    /// kept or replaced here.
    jump_hosts: Entity<Choices<Option<Vec<HostId>>>>,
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

    fn seen(&mut self) -> Option<&mut Option<u64>> {
        Some(&mut self.seen)
    }
}

/// Deletes the login of an entry that is already gone, unless it has got a name or another
/// user by now.
pub fn delete_own(w: &Writer<'_>, own: Option<IdentityId>) -> termirust_vault::Result<()> {
    let is_used = |settings: &Settings| own.is_some() && settings.identity == own;
    if w.list::<Host>()?.iter().any(|h| is_used(&h.settings))
        || w.list::<Group>()?.iter().any(|g| is_used(&g.settings))
    {
        return Ok(());
    }
    let own = own.map(|id| id.uuid());
    let all = w.list::<Identity>()?;
    let mut own = all
        .iter()
        .filter(|i| Some(i.id.uuid()) == own && i.label.is_empty());
    own.try_for_each(|i| w.delete::<Identity>(i.id.uuid()))
}

impl HostEditor {
    pub fn new_host(group: Option<GroupId>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let host = Host {
            id: HostId::new(),
            label: String::new(),
            address: String::new(),
            protocol: Protocol::Ssh,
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
        let route = settings.jump_hosts.clone();
        let several = route.clone().filter(|route| route.len() != 1).map(|route| {
            let missing = t(Msg::MissingEntry, cx);
            let names = route.iter().map(|id| match all.host(*id) {
                Some(host) => host.name(),
                None => &missing,
            });
            let names = names.collect::<Vec<_>>().join(" → ");
            let direct = t(Msg::None, cx).to_string();
            (route, if names.is_empty() { direct } else { names })
        });
        let hosts: Vec<_> = all
            .ssh_hosts()
            .filter(|h| !matches!(&target, Target::Host(this) if this.id == h.id))
            .map(|h| (vec![h.id], h.name().to_owned()))
            .chain(several)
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

        let (kind, line) = match &target {
            Target::Host(host) => match host.protocol {
                Protocol::Ssh => (Kind::Ssh, SerialLine::default()),
                Protocol::Mosh => (Kind::Mosh, SerialLine::default()),
                Protocol::Telnet => (Kind::Telnet, SerialLine::default()),
                Protocol::Serial(line) => (Kind::Serial, line),
            },
            Target::Group(_) => (Kind::Ssh, SerialLine::default()),
        };
        let kinds = [
            (Kind::Ssh, "SSH".to_owned()),
            (Kind::Mosh, t(Msg::Mosh, cx).to_string()),
            (Kind::Telnet, "Telnet".to_owned()),
            (Kind::Serial, t(Msg::SerialLine, cx).to_string()),
        ];
        let parities = [
            (Parity::None, Msg::None),
            (Parity::Even, Msg::ParityEven),
            (Parity::Odd, Msg::ParityOdd),
        ]
        .map(|(parity, title)| (parity, t(title, cx).to_string()));
        let flow_controls = [
            (FlowControl::None, t(Msg::None, cx).to_string()),
            (FlowControl::Software, "XON/XOFF".to_owned()),
            (FlowControl::Hardware, "RTS/CTS".to_owned()),
        ];
        let bits = |bits: u8| (bits, bits.to_string());

        let item = match &target {
            Target::Host(host) => Item::Host(host.id),
            Target::Group(group) => Item::Group(group.id),
        };
        let mut editor = Self {
            seen: (!is_new).then(|| data(cx).print(item)),
            protocol: options(kinds, &kind, window, cx),
            baud: text(&line.baud.to_string(), window, cx),
            data_bits: options([8, 7, 6, 5].map(bits), &line.data_bits, window, cx),
            parity: options(parities, &line.parity, window, cx),
            stop_bits: options([1, 2].map(bits), &line.stop_bits, window, cx),
            flow_control: options(flow_controls, &line.flow_control, window, cx),
            ports: None,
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
            jump_hosts: choices(hosts, inherited.clone(), route, window, cx),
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
        cx.observe_in(&editor.protocol, window, |this, _, window, cx| {
            this.show_inherited(window, cx);
            this.find_ports(cx);
            cx.notify();
        })
        .detach();
        editor.find_ports(cx);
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
        let port = match self.kind(cx) {
            Kind::Telnet => TELNET_PORT,
            _ => outer.port.unwrap_or(22),
        };
        let hints = [
            (&self.port, port.to_string()),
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

    fn kind(&self, cx: &App) -> Kind {
        picked(&self.protocol, cx).unwrap_or(Kind::Ssh)
    }

    fn find_ports(&mut self, cx: &mut Context<Self>) {
        if self.ports.is_some() || self.kind(cx) != Kind::Serial {
            return;
        }
        self.ports = Some(Vec::new());
        // Drivers can take their time to answer.
        let found = cx.background_spawn(async { termirust_console::serial::ports() });
        cx.spawn(async move |this, cx| {
            let ports = found
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|port| Port {
                    path: port.path.display().to_string(),
                    description: port.description,
                });
            let ports = ports.collect();
            let _ = this.update(cx, |this, cx| {
                this.ports = Some(ports);
                cx.notify();
            });
        })
        .detach();
    }

    /// The error says what is wrong with the fields.
    fn protocol(&self, cx: &App) -> Result<Protocol, Msg> {
        Ok(match self.kind(cx) {
            Kind::Ssh => Protocol::Ssh,
            Kind::Mosh => Protocol::Mosh,
            Kind::Telnet => Protocol::Telnet,
            Kind::Serial => {
                let baud = value(&self.baud, cx).parse().ok();
                let old = SerialLine::default();
                Protocol::Serial(SerialLine {
                    baud: baud.filter(|baud| *baud > 0).ok_or(Msg::ErrorBaud)?,
                    data_bits: picked(&self.data_bits, cx).unwrap_or(old.data_bits),
                    parity: picked(&self.parity, cx).unwrap_or(old.parity),
                    stop_bits: picked(&self.stop_bits, cx).unwrap_or(old.stop_bits),
                    flow_control: picked(&self.flow_control, cx).unwrap_or(old.flow_control),
                })
            }
        })
    }

    fn outer_group(&self) -> Option<GroupId> {
        match &self.target {
            Target::Host(host) => host.group,
            Target::Group(group) => group.parent,
        }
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
        // Fields that are not shown for the protocol are left out: nobody could correct or
        // remove them.
        let kind = self.kind(cx);
        let is_ssh = matches!(kind, Kind::Ssh | Kind::Mosh);
        let shown = |input: &Entity<InputState>, shown: bool| match shown {
            true => value(input, cx),
            false => String::new(),
        };
        let port = shown(&self.port, kind != Kind::Serial);
        let port = match (port.is_empty(), port.parse::<u16>()) {
            (true, _) => None,
            (false, Ok(port)) if port > 0 => Some(port),
            _ => return reject(self, Msg::ErrorPort, cx),
        };
        let keepalive = shown(&self.keepalive, is_ssh);
        let keepalive_seconds = match (keepalive.is_empty(), keepalive.parse::<u32>()) {
            (true, _) => None,
            (false, Ok(seconds)) => Some(seconds),
            _ => return reject(self, Msg::ErrorNumber, cx),
        };
        let mut environment = Vec::new();
        for line in self.environment.read(cx).value().lines().filter(|_| is_ssh) {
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
        let shared = chosen(&self.identity, cx).filter(|_| is_ssh);
        let mut login = None;
        if is_ssh && shared.is_none() {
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
            jump_hosts: chosen(&self.jump_hosts, cx).filter(|_| is_ssh),
            proxy: chosen(&self.proxy, cx).filter(|_| is_ssh),
            agent_forwarding: chosen(&self.agent_forwarding, cx).filter(|_| is_ssh),
            legacy_algorithms: chosen(&self.legacy_algorithms, cx).filter(|_| is_ssh),
            log_sessions: chosen(&self.log_sessions, cx),
            keepalive_seconds,
            startup_snippet: chosen(&self.snippet, cx),
            environment,
        };
        let unused = own.filter(|_| login.is_none());

        let protocol = match self.protocol(cx) {
            Ok(protocol) => protocol,
            Err(msg) => return reject(self, msg, cx),
        };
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
                    protocol,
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
                commit(
                    self,
                    cx,
                    EditorEvent::Saved(Item::Host(host_new.id)),
                    move |w| {
                        if let Some(login) = login {
                            w.put(&login)?;
                        }
                        if let Some(id) = unused {
                            w.delete::<Identity>(id.uuid())?;
                        }
                        w.put(&host_new)
                    },
                );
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
                    self,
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
                // Everything is read again in there: syncing can have changed it.
                commit(self, cx, EditorEvent::Closed, move |w| {
                    let forwards = w.list::<termirust_vault::Forward>()?;
                    for forward in forwards.iter().filter(|f| f.host == id) {
                        w.delete::<termirust_vault::Forward>(forward.id.uuid())?;
                    }
                    w.delete::<Host>(id.uuid())?;
                    delete_own(w, own)
                });
            }
            Target::Group(group) => {
                let id = group.id;
                commit(self, cx, EditorEvent::Closed, move |w| {
                    // The content moves one level up instead of being deleted with the group.
                    let groups = w.list::<Group>()?;
                    let parent = groups.iter().find(|g| g.id == id).and_then(|g| g.parent);
                    for mut host in w.list::<Host>()? {
                        if host.group == Some(id) {
                            host.group = parent;
                            w.put(&host)?;
                        }
                    }
                    for mut group in groups {
                        if group.parent == Some(id) {
                            group.parent = parent;
                            w.put(&group)?;
                        }
                    }
                    w.delete::<Group>(id.uuid())?;
                    delete_own(w, own)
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
                match host.protocol {
                    Protocol::Ssh | Protocol::Mosh => {}
                    Protocol::Telnet => {
                        let port = telnet_port(host);
                        return Some(format!("Telnet · {}:{port}", host.address).into());
                    }
                    Protocol::Serial(line) => {
                        return Some(format!("{} · {}", host.address, line.baud).into());
                    }
                }
                let user = settings
                    .identity
                    .and_then(|id| all.identity(id))
                    .map(|i| i.username.as_str())
                    .filter(|name| !name.is_empty());
                let user = user.map(|name| format!("{name}@")).unwrap_or_default();
                let port = settings.port.unwrap_or(22);
                let prefix = if host.protocol == Protocol::Mosh {
                    format!("{} · ", t(Msg::Mosh, cx))
                } else {
                    String::new()
                };
                Some(format!("{prefix}{user}{}:{port}", host.address).into())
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

impl HostEditor {
    /// The serial ports to choose from.
    fn render_ports(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let ports = self.ports.as_ref().filter(|ports| !ports.is_empty())?;
        let buttons = ports.iter().enumerate().map(|(index, port)| {
            let path = port.path.clone();
            let label = format!("{path} · {}", port.description);
            Button::new(("port", index))
                .outline()
                .small()
                .label(label)
                .on_click(cx.listener(move |this, _, window, cx| {
                    let path = path.clone();
                    this.address
                        .update(cx, |input, cx| input.set_value(path, window, cx));
                }))
        });
        let buttons = h_flex().flex_wrap().gap_2().children(buttons);
        Some(buttons.into_any_element())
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
            if host.protocol == Protocol::Ssh {
                buttons.push(
                    Button::new("files")
                        .outline()
                        .label(t(Msg::Files, cx))
                        .on_click(cx.listener(move |_, _, _, cx| cx.emit(EditorEvent::Files(id))))
                        .into_any_element(),
                );
            }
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
        let kind = self.kind(cx);
        let own_login = chosen(&self.identity, cx).is_none();
        let general = if is_host {
            let protocol = select(Msg::Protocol, &self.protocol, cx)
                .flex_none()
                .w(px(130.));
            let address = if kind == Kind::Serial {
                vec![protocol, input(Msg::SerialPort, &self.address, cx)]
            } else {
                vec![
                    protocol,
                    input(Msg::Address, &self.address, cx),
                    input(Msg::Port, &self.port, cx).flex_none().w(px(110.)),
                ]
            };
            vec![
                row(address),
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
        let connection = section(
            Msg::Connection,
            (kind == Kind::Mosh).then_some(Msg::MoshHint),
            cx,
        )
        .child(row([
            select(Msg::JumpHost, &self.jump_hosts, cx),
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
        let after = |hint, cx: &App| {
            section(Msg::Connection, hint, cx).child(row([
                select(Msg::StartupSnippet, &self.snippet, cx),
                select(Msg::LogSessions, &self.log_sessions, cx),
            ]))
        };
        match kind {
            Kind::Ssh | Kind::Mosh => {
                content.push(login.into_any_element());
                content.push(connection.into_any_element());
            }
            Kind::Telnet => content.push(after(Some(Msg::TelnetHint), cx).into_any_element()),
            Kind::Serial => {
                if let Some(ports) = self.render_ports(cx) {
                    content.insert(1, ports);
                }
                let line = section(Msg::SerialLine, None, cx)
                    .child(row([
                        input(Msg::Baud, &self.baud, cx),
                        select(Msg::FlowControl, &self.flow_control, cx),
                    ]))
                    .child(row([
                        select(Msg::DataBits, &self.data_bits, cx),
                        select(Msg::Parity, &self.parity, cx),
                        select(Msg::StopBits, &self.stop_bits, cx),
                    ]));
                content.push(line.into_any_element());
                content.push(after(None, cx).into_any_element());
            }
        }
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
