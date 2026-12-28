use super::*;
use crate::dial::{Dial, DialEvent};
use termirust_vault::{HostId, Protocol};

pub(super) struct Install {
    hosts: Entity<Choices<Option<HostId>>>,
    dial: Option<(Entity<Dial>, Subscription)>,
    status: Option<Msg>,
    verified: Option<(HostId, String, u64)>,
}

impl KeyEditor {
    pub(crate) fn install(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let hosts = data(cx)
            .hosts
            .iter()
            .filter(|h| h.protocol == Protocol::Ssh)
            .map(|h| (h.id, format!("{} ({})", h.name(), h.address)))
            .collect::<Vec<_>>();
        let selected = (hosts.len() == 1).then(|| hosts[0].0);
        let hosts = choices(hosts, t(Msg::KeyPick, cx), selected, window, cx);
        cx.observe(&hosts, |_, _, cx| cx.notify()).detach();
        self.install = Some(Install {
            hosts,
            dial: None,
            status: None,
            verified: None,
        });
        self.error = None;
        cx.notify();
    }

    fn cancel_install(&mut self, cx: &mut Context<Self>) {
        self.install = None;
        self.working = None;
        self.error = None;
        cx.notify();
    }

    fn connect_key(
        &mut self,
        host: HostId,
        user: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let verify = user.is_some();
        let before = data(cx).print(Item::Host(host));
        let dial =
            cx.new(|cx| Dial::for_key(host, user.map(|name| (name, self.key.clone())), window, cx));
        let events = cx.subscribe_in(&dial, window, move |this, dial, event, window, cx| {
            let Some(state) = this.install.as_mut() else {
                return;
            };
            state.dial = None;
            match event {
                DialEvent::Closed => this.cancel_install(cx),
                DialEvent::Connected(connection) => {
                    let username = dial.read(cx).username.clone();
                    let version = data(cx).print(Item::Host(host));
                    if version != before {
                        state.status = Some(Msg::ErrorChanged);
                    } else if verify {
                        state.status = Some(Msg::KeyWorks);
                        state.verified = Some((host, username, version));
                    } else if let Some((line, _)) = this.public.clone() {
                        state.status = Some(Msg::KeySending);
                        let connection = connection.clone();
                        this.working = Some(cx.spawn_in(window, async move |this, cx| {
                            let result = connection.install_key(&line).await;
                            drop(connection);
                            let _ = this.update_in(cx, |this, window, cx| {
                                this.working = None;
                                let Some(state) = this.install.as_mut() else {
                                    return;
                                };
                                match result {
                                    Ok(_) if data(cx).print(Item::Host(host)) != version => {
                                        state.status = Some(Msg::ErrorChanged)
                                    }
                                    Ok(added) => {
                                        state.status = Some(match added {
                                            true => Msg::KeyVerify,
                                            false => Msg::KeyPresent,
                                        });
                                        this.connect_key(host, Some(username), window, cx);
                                    }
                                    Err(_) => state.status = Some(Msg::KeyShell),
                                }
                                cx.notify();
                            });
                        }));
                    }
                    cx.notify();
                }
            }
        });
        if let Some(state) = self.install.as_mut() {
            state.dial = Some((dial, events));
        }
        cx.notify();
    }

    fn use_key(&mut self, cx: &mut Context<Self>) {
        let Some((id, username, version)) = self.install.as_mut().and_then(|s| s.verified.take())
        else {
            return;
        };
        let key = self.key.id;
        let seen = self.seen;
        let label = self.key.label.clone();
        let change = store(cx).update(cx, |store, cx| {
            store.change(cx, move |w| {
                let all = crate::store::Data::editable(w)?;
                let Some(mut host) = all.host(id).cloned() else {
                    return Ok(false);
                };
                if all.print(Item::Host(id)) != version || Some(all.print(Item::Key(key))) != seen {
                    return Ok(false);
                }
                // Give a host-only login a name so it stays selectable after detaching it.
                if let Some(mut old) = host
                    .settings
                    .identity
                    .and_then(|id| all.identity(id))
                    .cloned()
                    && old.label.is_empty()
                    && all.identity_uses(old.id) == 1
                {
                    old.label = host.name().to_owned();
                    w.put(&old)?;
                }
                let login = Identity {
                    id: IdentityId::new(),
                    label: format!("{} · {}", host.name(), label),
                    username,
                    password: None,
                    key: Some(key),
                };
                host.settings.identity = Some(login.id);
                w.put(&login)?;
                w.put(&host)?;
                Ok(true)
            })
        });
        cx.spawn(async move |this, cx| {
            let result = change.await;
            let _ = this.update(cx, |this, cx| {
                this.cancel_install(cx);
                match result {
                    Ok(true) => cx.emit(EditorEvent::Saved(Item::Key(key))),
                    Ok(false) => reject(this, Msg::ErrorChanged, cx),
                    Err(err) => this.error = Some(crate::editor::vault_error(&err, cx)),
                }
            });
        })
        .detach();
    }

    pub(super) fn install_page(&self, cx: &Context<Self>) -> Div {
        let Some(state) = &self.install else {
            return div();
        };
        if let Some((dial, _)) = &state.dial {
            return div()
                .size_full()
                .flex()
                .flex_col()
                .children(
                    state
                        .status
                        .map(|msg| div().px_6().py_3().text_sm().child(t(msg, cx))),
                )
                .child(div().flex_1().min_h_0().child(dial.clone()));
        }
        let mut actions = vec![
            Button::new("cancel-install")
                .outline()
                .label(t(Msg::Cancel, cx))
                .on_click(cx.listener(|this, _, _, cx| this.cancel_install(cx)))
                .into_any_element(),
        ];
        let mut content = vec![div().child(self.key.label.clone())];
        if let Some(status) = state.status {
            content.push(div().child(t(status, cx)));
            if state.verified.is_some() {
                actions.push(
                    Button::new("use-key")
                        .primary()
                        .label(t(Msg::KeyUse, cx))
                        .on_click(cx.listener(|this, _, _, cx| this.use_key(cx)))
                        .into_any_element(),
                );
            }
        } else if let Some((_, fp)) = &self.public {
            content.push(field(
                Msg::HostKeyFingerprint,
                div()
                    .font_family(crate::variables::terminal_family(cx))
                    .text_xs()
                    .child(fp.clone()),
                cx,
            ));
            content.push(select(Msg::KeyHost, &state.hosts, cx));
            if let Some(host) = chosen(&state.hosts, cx) {
                actions.push(
                    Button::new("send-key")
                        .primary()
                        .label(t(Msg::KeySend, cx))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.connect_key(host, None, window, cx)
                        }))
                        .into_any_element(),
                );
            }
        } else {
            content.push(div().child(t(Msg::ErrorKeyFormat, cx)));
        }
        page(
            "install-form",
            t(Msg::KeyInstall, cx),
            Some(t(Msg::KeyInstallHint, cx)),
            actions,
            self.error.clone(),
            content.into_iter().map(Div::into_any_element),
            cx,
        )
    }
}
