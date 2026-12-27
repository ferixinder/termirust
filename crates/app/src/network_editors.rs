//! Forms for port forwards and proxies.

use gpui::component::button::Button;
use gpui::component::input::InputState;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::{Forward, ForwardId, ForwardKind, HostId, Proxy, ProxyId, ProxyKind, Secret};

use crate::editor::{Editor, EditorEvent, Item, buttons, commit, editor, heading, reject};
use crate::form::{
    Choices, choices, chosen, input, options, page, password, password_input, picked, row, select,
    text, value,
};
use crate::i18n::{i18n, t};
use crate::store::data;
use crate::tunnels::{Status, bind_address, status, tunnels};

pub struct ForwardEditor {
    forward: Forward,
    is_new: bool,
    seen: Option<u64>,
    error: Option<SharedString>,
    label: Entity<InputState>,
    host: Entity<Choices<Option<HostId>>>,
    kind: Entity<Choices<ForwardKind>>,
    bind_address: Entity<InputState>,
    bind_port: Entity<InputState>,
    target_address: Entity<InputState>,
    target_port: Entity<InputState>,
}

editor!(ForwardEditor, seen);

fn port_text(port: u16) -> String {
    if port == 0 {
        String::new()
    } else {
        port.to_string()
    }
}

fn port(input: &Entity<InputState>, cx: &App) -> Option<u16> {
    value(input, cx).parse().ok().filter(|port| *port > 0)
}

impl ForwardEditor {
    pub fn new(
        forward: Option<Forward>,
        host: Option<HostId>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let is_new = forward.is_none();
        let hosts: Vec<_> = data(cx)
            .ssh_hosts()
            .map(|h| (h.id, h.name().to_owned()))
            .collect();
        let host = forward.as_ref().map(|f| f.host).or(host);
        let forward = forward.unwrap_or_else(|| Forward {
            id: ForwardId::new(),
            label: String::new(),
            host: host.unwrap_or_else(HostId::new),
            kind: ForwardKind::Local,
            bind_address: String::new(),
            bind_port: 0,
            target_address: String::new(),
            target_port: 0,
        });
        let kinds = [
            (ForwardKind::Local, Msg::ForwardLocal),
            (ForwardKind::Remote, Msg::ForwardRemote),
            (ForwardKind::Dynamic, Msg::ForwardDynamic),
        ]
        .map(|(kind, title)| (kind, t(title, cx).to_string()));
        let kind = options(kinds, &forward.kind, window, cx);
        // Dynamic forwards have no target.
        cx.observe(&kind, |_, _, cx| cx.notify()).detach();
        cx.observe(&tunnels(cx), |_, _, cx| cx.notify()).detach();
        let bind = text(&forward.bind_address, window, cx);
        bind.update(cx, |input, cx| {
            input.set_placeholder("127.0.0.1", window, cx);
        });
        let label = text(&forward.label, window, cx);
        if is_new {
            label.update(cx, |input, cx| input.focus(window, cx));
        }
        let seen = (!is_new).then(|| data(cx).print(Item::Forward(forward.id)));
        Self {
            seen,
            label,
            host: choices(hosts, t(Msg::None, cx), host, window, cx),
            kind,
            bind_address: bind,
            bind_port: text(&port_text(forward.bind_port), window, cx),
            target_address: text(&forward.target_address, window, cx),
            target_port: text(&port_text(forward.target_port), window, cx),
            forward,
            is_new,
            error: None,
        }
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let kind = picked(&self.kind, cx).unwrap_or(self.forward.kind);
        let Some(host) = chosen(&self.host, cx) else {
            return reject(self, Msg::ErrorForwardHost, cx);
        };
        let address = value(&self.bind_address, cx);
        if bind_address(&address).is_none() {
            return reject(self, Msg::ErrorBindAddress, cx);
        }
        let Some(bind_port) = port(&self.bind_port, cx) else {
            return reject(self, Msg::ErrorPort, cx);
        };
        let (mut target_address, mut target_port) = (String::new(), 0);
        if kind != ForwardKind::Dynamic {
            target_address = value(&self.target_address, cx);
            if target_address.is_empty() || target_address.contains(char::is_whitespace) {
                return reject(self, Msg::ErrorAddress, cx);
            }
            let Some(port) = port(&self.target_port, cx) else {
                return reject(self, Msg::ErrorPort, cx);
            };
            target_port = port;
        }
        self.forward = Forward {
            id: self.forward.id,
            label: value(&self.label, cx),
            host,
            kind,
            bind_address: address,
            bind_port,
            target_address,
            target_port,
        };
        self.is_new = false;
        let forward = self.forward.clone();
        // A running one would keep its old settings.
        tunnels(cx).update(cx, |tunnels, cx| tunnels.stop(forward.id, cx));
        let event = EditorEvent::Saved(Item::Forward(forward.id));
        commit(self, cx, event, move |w| w.put(&forward));
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        let id = self.forward.id;
        tunnels(cx).update(cx, |tunnels, cx| tunnels.stop(id, cx));
        commit(self, cx, EditorEvent::Closed, move |w| {
            w.delete::<Forward>(id.uuid())
        });
    }
}

/// What a forward does, in short.
pub fn forward_summary(forward: &Forward) -> String {
    let bind = match forward.bind_address.as_str() {
        "" => format!(":{}", forward.bind_port),
        address => format!("{address}:{}", forward.bind_port),
    };
    let target = format!("{}:{}", forward.target_address, forward.target_port);
    match forward.kind {
        ForwardKind::Local => format!("{bind} → {target}"),
        ForwardKind::Remote => format!("{target} ← {bind}"),
        ForwardKind::Dynamic => format!("{bind} SOCKS"),
    }
}

impl Render for ForwardEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let id = self.forward.id;
        let mut buttons = buttons(self.is_new, Self::save, Self::delete, cx);
        let state = status(id, cx).cloned();
        if !self.is_new {
            let running = tunnels(cx).read(cx).is_running(id);
            let label = if running { Msg::Stop } else { Msg::Start };
            let toggle = Button::new("toggle-forward")
                .outline()
                .label(t(label, cx))
                .on_click(cx.listener(move |_, _, window, cx| {
                    tunnels(cx).update(cx, |tunnels, cx| tunnels.toggle(id, window, cx));
                }));
            buttons.insert(1, toggle.into_any_element());
        }
        let (subtitle, failed) = match state {
            None if self.is_new => (None, None),
            None => (Some(forward_summary(&self.forward).into()), None),
            Some(Status::Starting) => (Some(t(Msg::ForwardStarting, cx)), None),
            Some(Status::Active { address, clients }) => {
                let clients = i18n(cx).text_with(Msg::ForwardClients, "count", clients);
                (Some(format!("{address} · {clients}").into()), None)
            }
            Some(Status::Failed(error)) => (None, Some(error)),
        };
        let kind = picked(&self.kind, cx).unwrap_or(self.forward.kind);
        let content = [
            row([
                input(Msg::Name, &self.label, cx),
                select(Msg::ForwardHost, &self.host, cx),
            ]),
            select(Msg::ForwardKind, &self.kind, cx),
            row([
                input(Msg::ForwardBind, &self.bind_address, cx),
                input(Msg::Port, &self.bind_port, cx)
                    .flex_none()
                    .w(px(110.)),
            ]),
            div().when(kind != ForwardKind::Dynamic, |this| {
                this.child(row([
                    input(Msg::ForwardTarget, &self.target_address, cx),
                    input(Msg::Port, &self.target_port, cx)
                        .flex_none()
                        .w(px(110.)),
                ]))
            }),
        ];
        let title = match self.forward.label.as_str() {
            "" => forward_summary(&self.forward),
            label => label.to_owned(),
        };
        page(
            "forward-form",
            heading(&title, self.is_new, Msg::ForwardNew, cx),
            subtitle,
            buttons,
            self.error.clone().or(failed),
            content.map(Div::into_any_element),
            cx,
        )
    }
}

pub struct ProxyEditor {
    proxy: Proxy,
    is_new: bool,
    seen: Option<u64>,
    error: Option<SharedString>,
    label: Entity<InputState>,
    kind: Entity<Choices<ProxyKind>>,
    address: Entity<InputState>,
    port: Entity<InputState>,
    username: Entity<InputState>,
    password: Entity<InputState>,
    command: Entity<InputState>,
}

editor!(ProxyEditor, seen);

impl ProxyEditor {
    pub fn new(proxy: Option<Proxy>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let is_new = proxy.is_none();
        let proxy = proxy.unwrap_or_else(|| Proxy {
            id: ProxyId::new(),
            label: String::new(),
            kind: ProxyKind::Socks5,
            address: String::new(),
            port: 0,
            command: String::new(),
            username: String::new(),
            password: None,
        });
        let kinds = [
            (ProxyKind::Socks5, "SOCKS5".to_owned()),
            (ProxyKind::Http, "HTTP CONNECT".to_owned()),
            (ProxyKind::Command, t(Msg::ProxyCommand, cx).to_string()),
        ];
        let kind = options(kinds, &proxy.kind, window, cx);
        cx.observe(&kind, |_, _, cx| cx.notify()).detach();
        let secret = proxy.password.as_ref().map_or("", Secret::expose);
        let label = text(&proxy.label, window, cx);
        if is_new {
            label.update(cx, |input, cx| input.focus(window, cx));
        }
        let seen = (!is_new).then(|| data(cx).print(Item::Proxy(proxy.id)));
        Self {
            seen,
            label,
            kind,
            address: text(&proxy.address, window, cx),
            port: text(&port_text(proxy.port), window, cx),
            username: text(&proxy.username, window, cx),
            password: password(secret, window, cx),
            command: text(&proxy.command, window, cx),
            proxy,
            is_new,
            error: None,
        }
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let kind = picked(&self.kind, cx).unwrap_or(self.proxy.kind);
        let mut proxy = Proxy {
            id: self.proxy.id,
            label: value(&self.label, cx),
            kind,
            address: String::new(),
            port: 0,
            command: String::new(),
            username: String::new(),
            password: None,
        };
        if kind == ProxyKind::Command {
            proxy.command = value(&self.command, cx);
            if proxy.command.is_empty() {
                return reject(self, Msg::ErrorCommand, cx);
            }
        } else {
            proxy.address = value(&self.address, cx);
            if proxy.address.is_empty() || proxy.address.contains(char::is_whitespace) {
                return reject(self, Msg::ErrorAddress, cx);
            }
            let Some(port) = port(&self.port, cx) else {
                return reject(self, Msg::ErrorPort, cx);
            };
            proxy.port = port;
            proxy.username = value(&self.username, cx);
            let password = self.password.read(cx).value();
            proxy.password = (!password.is_empty()).then(|| Secret::new(password));
        }
        self.proxy = proxy.clone();
        self.is_new = false;
        let event = EditorEvent::Saved(Item::Proxy(proxy.id));
        commit(self, cx, event, move |w| w.put(&proxy));
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        let id = self.proxy.id;
        let all = data(cx);
        let hosts = all.hosts.iter().map(|h| &h.settings);
        let groups = all.groups.iter().map(|g| &g.settings);
        // Connecting without the proxy could reveal what it is meant to hide.
        if hosts.chain(groups).any(|s| s.proxy == Some(id)) {
            return reject(self, Msg::ErrorProxyInUse, cx);
        }
        commit(self, cx, EditorEvent::Closed, move |w| {
            w.delete::<Proxy>(id.uuid())
        });
    }
}

pub fn proxy_name(proxy: &Proxy) -> String {
    match (proxy.label.as_str(), proxy.kind) {
        ("", ProxyKind::Command) => proxy.command.clone(),
        ("", _) => format!("{}:{}", proxy.address, proxy.port),
        (label, _) => label.to_owned(),
    }
}

impl Render for ProxyEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let kind = picked(&self.kind, cx).unwrap_or(self.proxy.kind);
        let mut content = vec![row([
            input(Msg::Name, &self.label, cx),
            select(Msg::ProxyKind, &self.kind, cx),
        ])];
        let hint = if kind == ProxyKind::Command {
            content.push(input(Msg::ProxyCommand, &self.command, cx));
            Msg::ProxyCommandHint
        } else {
            content.push(row([
                input(Msg::Address, &self.address, cx),
                input(Msg::Port, &self.port, cx).flex_none().w(px(110.)),
            ]));
            content.push(row([
                input(Msg::Username, &self.username, cx),
                password_input(Msg::Password, &self.password, cx),
            ]));
            Msg::ProxyLoginHint
        };
        page(
            "proxy-form",
            heading(&proxy_name(&self.proxy), self.is_new, Msg::ProxyNew, cx),
            Some(t(hint, cx)),
            buttons(self.is_new, Self::save, Self::delete, cx),
            self.error.clone(),
            content.into_iter().map(Div::into_any_element),
            cx,
        )
    }
}
