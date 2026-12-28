use super::*;
use crate::{
    connect::{Asker, Trusted, Way, route},
    form::{Choices, options, picked},
    store::Data,
    variables::Script,
};
use gpui::component::input::{Input, InputState};
use gpui::component::{Disableable as _, checkbox::Checkbox, select::Select};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use termirust_vault::{Protocol, group_chain};

/// A host and where it was when the user chose it, if it could be reached at all.
type Chosen = (HostId, Option<Way>);

struct Picker {
    workspace: WeakEntity<Workspace>,
    snippet: Option<SnippetId>,
    /// The address counts that was there when the host was chosen.
    hosts: HashMap<HostId, Option<Way>>,
    search: Entity<InputState>,
    timeout: Entity<Choices<u64>>,
}
fn system_icon(id: HostId, cx: &App) -> Icon {
    data(cx).systems.get(&id).map_or_else(
        || Icon::new(IconName::Server),
        |os| Icon::default().path(crate::assets::system_icon(*os).1),
    )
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
            let search = cx.new(|cx| InputState::new(window, cx).placeholder(t(Msg::Search, cx)));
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
                hosts: items
                    .iter()
                    .flat_map(|i| members(*i, cx))
                    .map(|id| (id, Way::new(data(cx), id)))
                    .collect(),
                search,
                timeout: options(
                    [5, 15, 30, 60, 120, 300, 600, 3600].map(|s| (s, s.to_string())),
                    &60,
                    window,
                    cx,
                ),
            }
        });
        let search = picker.read(cx).search.clone();
        window.open_dialog(cx, move |dialog, _, _| {
            dialog.w(px(520.)).child(picker.clone())
        });
        search.update(cx, |input, cx| input.focus(window, cx));
    }
}
fn review(
    workspace: WeakEntity<Workspace>,
    snippet: SnippetId,
    hosts: Vec<Chosen>,
    seconds: u64,
    window: &mut Window,
    cx: &mut App,
) {
    let Some(s) = data(cx).snippet(snippet) else {
        return;
    };
    let (label, script) = (s.label.clone().into(), Script::parse(&s.script));
    confirm(workspace, label, script, hosts, seconds, window, cx);
}
/// Shows the final command and runs it only after the user agrees.
fn confirm(
    workspace: WeakEntity<Workspace>,
    label: SharedString,
    script: Script,
    hosts: Vec<Chosen>,
    seconds: u64,
    window: &mut Window,
    cx: &mut App,
) {
    let run = if hosts.len() == 1 {
        t(Msg::BatchRunOne, cx)
    } else {
        i18n(cx)
            .text_with(Msg::BatchRun, "count", hosts.len())
            .into()
    };
    script.prompt(
        Some((label.clone(), run)),
        window,
        cx,
        move |command, window, cx| {
            let _ = workspace.update(cx, |this, cx| {
                if this.is_covered() {
                    return;
                }
                let owner = cx.weak_entity();
                let results =
                    cx.new(|cx| Results::start(owner, label, hosts, seconds, command, cx));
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
                    .map(|g| (Item::Group(g.id), d.group_path(Some(g.id)))),
            );
            entries.extend(
                d.hosts
                    .iter()
                    .filter(|h| h.protocol == Protocol::Ssh)
                    .map(|h| {
                        (
                            Item::Host(h.id),
                            [h.name(), h.address.as_str(), &d.group_path(h.group)]
                                .iter()
                                .filter(|part| !part.is_empty())
                                .copied()
                                .collect::<Vec<_>>()
                                .join(" · "),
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
                    let selected =
                        !ids.is_empty() && ids.iter().all(|id| this.hosts.contains_key(id));
                    if let Item::Snippet(id) = item {
                        return Button::new(("pick", i))
                            .label(label.clone())
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.snippet = Some(id);
                                this.search.update(cx, |state, cx| {
                                    state.set_value("", window, cx);
                                    state.focus(window, cx)
                                });
                                cx.notify();
                            }))
                            .into_any_element();
                    }
                    let icon = match item {
                        Item::Host(id) => system_icon(id, cx),
                        _ => Icon::new(IconName::Folder),
                    };
                    h_flex()
                        .h_8()
                        .w_full()
                        .gap_2()
                        .child(icon.small().text_color(cx.theme().muted_foreground))
                        .child(
                            Checkbox::new(("pick", i))
                                .label(label.clone())
                                .checked(selected)
                                .on_change(cx.listener(move |this, _: &bool, _, cx| {
                                    for id in &ids {
                                        if selected {
                                            this.hosts.remove(id);
                                        } else {
                                            this.hosts
                                                .entry(*id)
                                                .or_insert_with(|| Way::new(data(cx), *id));
                                        }
                                    }
                                    cx.notify();
                                })),
                        )
                        .into_any_element()
                })
                .collect::<Vec<_>>()
        });
        let title = self
            .snippet
            .and_then(|id| data(cx).snippet(id))
            .map_or_else(|| t(Msg::PickSnippet, cx), |s| s.label.clone().into());
        let muted = cx.theme().muted_foreground;
        v_flex()
            .gap_3()
            .child(div().text_lg().child(title))
            .child(Input::new(&self.search))
            .child(
                div()
                    .h(px(256.))
                    .flex_none()
                    .child(uniform_list("targets", n, rows).size_full()),
            )
            .child(
                h_flex()
                    .gap_2()
                    .justify_between()
                    .child(t(Msg::BatchTime, cx))
                    .child(div().w(px(120.)).child(
                        Select::new(&self.timeout).accessibility_label(t(Msg::BatchTime, cx)),
                    )),
            )
            .child(div().text_sm().text_color(muted).child(t(Msg::OnlySsh, cx)))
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
                        let Some(seconds) = picked(&this.timeout, cx) else {
                            return;
                        };
                        let hosts = data(cx)
                            .hosts
                            .iter()
                            .filter(|h| h.protocol == Protocol::Ssh)
                            .filter_map(|h| Some((h.id, this.hosts.get(&h.id)?.clone())))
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
