use super::*;
use crate::{
    connect::{Asker, Trusted, route},
    form::text,
    variables::Script,
};
use gpui::component::Disableable as _;
use gpui::component::input::{Input, InputState};
use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};
use termirust_vault::{Protocol, group_chain};

struct Picker {
    workspace: WeakEntity<Workspace>,
    snippet: Option<SnippetId>,
    hosts: HashSet<HostId>,
    search: Entity<InputState>,
    timeout: Entity<InputState>,
}
fn members(item: Item, cx: &App) -> Vec<HostId> {
    let d = data(cx);
    match item {
        Item::Host(id) => {
            return d
                .host(id)
                .filter(|h| h.protocol == Protocol::Ssh)
                .map(|_| vec![id])
                .unwrap_or_default();
        }
        Item::Group(_) => {}
        _ => return vec![],
    }
    d.hosts
        .iter()
        .filter(|h| {
            h.protocol == Protocol::Ssh
                && (group_chain(h.group, |id| d.group(id))
                    .iter()
                    .any(|g| item == Item::Group(g.id)))
        })
        .map(|h| h.id)
        .collect()
}
impl Workspace {
    pub(crate) fn batch(&self, items: &[Item], window: &mut Window, cx: &mut Context<Self>) {
        let workspace = cx.weak_entity();
        let picker = cx.new(|cx: &mut Context<Picker>| {
            let search = text("", window, cx);
            cx.observe(&search, |_, _, cx| cx.notify()).detach();
            Picker {
                workspace,
                snippet: items.iter().find_map(|i| {
                    if let Item::Snippet(s) = i {
                        Some(*s)
                    } else {
                        None
                    }
                }),
                hosts: items.iter().flat_map(|i| members(*i, cx)).collect(),
                search,
                timeout: text("60", window, cx),
            }
        });
        window.open_dialog(cx, move |dialog, _, _| {
            dialog.w(px(520.)).child(picker.clone())
        });
    }
}
fn review(
    workspace: WeakEntity<Workspace>,
    snippet: SnippetId,
    hosts: Vec<HostId>,
    seconds: u64,
    window: &mut Window,
    cx: &mut App,
) {
    let Some(s) = data(cx).snippet(snippet) else {
        return;
    };
    let script = Script::parse(&s.script);
    let title = format!("{} · {} {}", s.label, hosts.len(), t(Msg::NavHosts, cx));
    script.prompt(
        Some(title.into()),
        window,
        cx,
        move |command, window, cx| {
            let _ = workspace.update(cx, |this, cx| {
                if this.is_covered() {
                    return;
                }
                let owner = cx.weak_entity();
                let results =
                    cx.new(|cx| Results::start(owner, snippet, hosts, seconds, command, cx));
                this.push_tab(Content::Batch(results), window, cx);
            });
        },
    );
}
impl Render for Picker {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let d = data(cx);
        let query = self.search.read(cx).value().to_lowercase();
        let mut entries = Vec::new();
        if self.snippet.is_none() {
            entries.extend(
                d.snippets
                    .iter()
                    .map(|s| (Item::Snippet(s.id), s.label.clone())),
            );
        } else {
            entries.extend(
                d.groups
                    .iter()
                    .map(|g| (Item::Group(g.id), format!("[{}]", d.group_path(Some(g.id))))),
            );
            entries.extend(
                d.hosts
                    .iter()
                    .filter(|h| h.protocol == Protocol::Ssh)
                    .map(|h| {
                        (
                            Item::Host(h.id),
                            format!("{}  {}  {}", h.name(), h.address, d.group_path(h.group)),
                        )
                    }),
            );
        }
        entries.retain(|(_, name)| name.to_lowercase().contains(&query));
        let n = entries.len();
        let rows = cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
            range
                .map(|i| {
                    let (item, label) = &entries[i];
                    let item = *item;
                    let ids = members(item, cx);
                    let selected = !ids.is_empty() && ids.iter().all(|id| this.hosts.contains(id));
                    Button::new(("pick", i))
                        .label(label.clone())
                        .selected(selected)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if let Item::Snippet(id) = item {
                                this.snippet = Some(id);
                                this.search
                                    .update(cx, |state, cx| state.set_value("", window, cx));
                            } else {
                                for id in &ids {
                                    if selected {
                                        this.hosts.remove(id);
                                    } else {
                                        this.hosts.insert(*id);
                                    }
                                }
                            }
                            cx.notify();
                        }))
                        .into_any_element()
                })
                .collect::<Vec<_>>()
        });
        v_flex()
            .gap_2()
            .child(t(Msg::Search, cx))
            .child(Input::new(&self.search))
            .child(uniform_list("targets", n, rows).h(px(240.)))
            .child(t(Msg::OnlySsh, cx))
            .child(t(Msg::BatchTime, cx))
            .child(Input::new(&self.timeout))
            .child(
                Button::new("review")
                    .primary()
                    .label(format!(
                        "{} ({})",
                        t(Msg::BatchReview, cx),
                        self.hosts.len()
                    ))
                    .disabled(self.hosts.is_empty() || self.snippet.is_none())
                    .on_click(cx.listener(|this, _, window, cx| {
                        let Some(id) = this.snippet else { return };
                        let Ok(seconds @ 1..=86400) = this.timeout.read(cx).value().parse::<u64>()
                        else {
                            window.push_notification(
                                Notification::info(format!("{} 1–86400", t(Msg::BatchTime, cx))),
                                cx,
                            );
                            return;
                        };
                        let hosts = data(cx)
                            .hosts
                            .iter()
                            .filter(|h| this.hosts.contains(&h.id) && h.protocol == Protocol::Ssh)
                            .map(|h| h.id)
                            .collect::<Vec<_>>();
                        if hosts.is_empty() {
                            return;
                        }
                        window.close_dialog(cx);
                        review(this.workspace.clone(), id, hosts, seconds, window, cx);
                    })),
            )
    }
}

mod results;
pub(crate) use results::Results;
