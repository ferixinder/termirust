//! Port forwards that are running. They do not need a terminal.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use gpui::component::WindowExt as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_ssh::{Connection, Endpoint, Error, ForwardEvent};
use termirust_vault::{Forward, ForwardId, ForwardKind};

use crate::connect::error_text;
use crate::dial::{Dial, DialEvent};
use crate::i18n::t;
use crate::store::data;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Starting,
    Active { address: SocketAddr, clients: usize },
    Failed(SharedString),
}

struct Tunnel {
    status: Status,
    /// Only while the connection is being made.
    dial: Option<Subscription>,
    /// Holds the forward open.
    _task: Task<()>,
}

pub struct Tunnels {
    running: HashMap<ForwardId, Tunnel>,
}

struct Current(Entity<Tunnels>);

impl Global for Current {}

pub fn init(cx: &mut App) {
    let tunnels = cx.new(|_| Tunnels {
        running: HashMap::new(),
    });
    cx.set_global(Current(tunnels));
}

pub fn tunnels(cx: &App) -> Entity<Tunnels> {
    cx.global::<Current>().0.clone()
}

pub fn status(id: ForwardId, cx: &App) -> Option<&Status> {
    let tunnels = cx.global::<Current>().0.read(cx);
    tunnels.running.get(&id).map(|tunnel| &tunnel.status)
}

/// An empty address stands for this computer, as in OpenSSH.
pub fn bind_address(text: &str) -> Option<IpAddr> {
    match text {
        "" | "localhost" => Some(Ipv4Addr::LOCALHOST.into()),
        "*" => Some(Ipv4Addr::UNSPECIFIED.into()),
        address => address.trim_matches(['[', ']']).parse().ok(),
    }
}

async fn open(connection: &Connection, forward: &Forward) -> Result<termirust_ssh::Forward, Error> {
    let address = bind_address(&forward.bind_address).ok_or(Error::Forward)?;
    let bind = SocketAddr::new(address, forward.bind_port);
    let target = Endpoint {
        host: forward.target_address.clone(),
        port: forward.target_port,
    };
    match forward.kind {
        ForwardKind::Local => connection.forward_local(bind, target).await,
        ForwardKind::Remote => connection.forward_remote(bind, target).await,
        ForwardKind::Dynamic => connection.forward_dynamic(bind).await,
    }
}

impl Tunnels {
    pub fn is_running(&self, id: ForwardId) -> bool {
        let status = self.running.get(&id).map(|tunnel| &tunnel.status);
        matches!(status, Some(Status::Starting | Status::Active { .. }))
    }

    pub fn stop(&mut self, id: ForwardId, cx: &mut Context<Self>) {
        self.running.remove(&id);
        cx.notify();
    }

    pub fn toggle(&mut self, id: ForwardId, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_running(id) {
            self.stop(id, cx);
        } else {
            self.start(id, window, cx);
        }
    }

    fn start(&mut self, id: ForwardId, window: &mut Window, cx: &mut Context<Self>) {
        let forward = data(cx).forwards.iter().find(|f| f.id == id);
        let Some(forward) = forward.cloned() else {
            return;
        };
        let dial = cx.new(|cx| Dial::new(forward.host, window, cx));
        let shown = dial.clone();
        let this = cx.weak_entity();
        let dialog = window.open_dialog(cx, move |dialog, _, _| {
            let this = this.clone();
            dialog
                .w(px(520.))
                .child(div().h(px(380.)).child(shown.clone()))
                .on_close(move |_, _, cx| {
                    // Closing it while connecting means giving up.
                    let _ = this.update(cx, |this, cx| {
                        if this.running.get(&id).is_some_and(|t| t.dial.is_some()) {
                            this.stop(id, cx);
                        }
                    });
                })
        });
        dial.focus_handle(cx).focus(window, cx);
        let events = cx.subscribe_in(&dial, window, move |this, _, event, window, cx| {
            match event {
                DialEvent::Connected(connection) => {
                    this.run(connection.clone(), forward.clone(), cx);
                }
                DialEvent::Closed => this.stop(id, cx),
            }
            window.close_dialog_by_id(dialog, cx);
        });
        let tunnel = Tunnel {
            status: Status::Starting,
            dial: Some(events),
            _task: Task::ready(()),
        };
        self.running.insert(id, tunnel);
        cx.notify();
    }

    fn run(&mut self, connection: Connection, forward: Forward, cx: &mut Context<Self>) {
        let id = forward.id;
        let task = cx.spawn(async move |this, cx| {
            let set = |status, cx: &mut AsyncApp| {
                let _ = this.update(cx, |this: &mut Self, cx| {
                    if let Some(tunnel) = this.running.get_mut(&id) {
                        tunnel.status = status;
                        cx.notify();
                    }
                });
            };
            let failed = |err: Error, cx: &mut AsyncApp| {
                Status::Failed(cx.update(|cx| match err {
                    Error::Forward => t(Msg::ForwardFailed, cx),
                    err => t(error_text(&err), cx),
                }))
            };
            let open = match open(&connection, &forward).await {
                Ok(open) => open,
                Err(err) => {
                    let status = failed(err, cx);
                    return set(status, cx);
                }
            };
            let address = open.address();
            let active = |clients| Status::Active { address, clients };
            set(active(0), cx);
            let events = open.events();
            while let Ok(event) = events.recv().await {
                match event {
                    ForwardEvent::Active(_) => set(active(open.active_connections()), cx),
                    ForwardEvent::Error(err) => {
                        let status = failed(err, cx);
                        return set(status, cx);
                    }
                    ForwardEvent::Stopped => {
                        let status = failed(Error::Disconnected, cx);
                        return set(status, cx);
                    }
                }
            }
        });
        let tunnel = Tunnel {
            status: Status::Starting,
            dial: None,
            _task: task,
        };
        self.running.insert(id, tunnel);
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::bind_address;

    #[test]
    fn bind_addresses_default_to_this_computer() {
        let bind = |text| bind_address(text).map(|ip| ip.to_string());
        assert_eq!(bind("").as_deref(), Some("127.0.0.1"));
        assert_eq!(bind("*").as_deref(), Some("0.0.0.0"));
        assert_eq!(bind("[::1]").as_deref(), Some("::1"));
        assert_eq!(bind("example.org"), None);
    }
}
