use super::*;
use gpui::component::input::{Input, InputEvent, InputState};
use gpui::component::menu::ContextMenuExt as _;
use gpui::component::{VirtualListScrollHandle, v_virtual_list};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;
use termirust_vault::{GroupId, group_chain};

const CARD_HEIGHT: Pixels = px(64.);
const HEADING_HEIGHT: Pixels = px(34.);
const GAP: Pixels = px(8.);

pub(super) struct Home {
    pub(super) search: Entity<InputState>,
    focus: FocusHandle,
    group: Option<GroupId>,
    paths: HashMap<GroupId, SharedString>,
    cards: Vec<Card>,
    rows: Vec<Range<usize>>,
    /// The first row of a section is higher, for its heading.
    sizes: Rc<Vec<Size<Pixels>>>,
    columns: usize,
    selected: Option<usize>,
    scroll: VirtualListScrollHandle,
}

struct Card {
    item: Item,
    section: Option<GroupId>,
    title: SharedString,
    subtitle: SharedString,
    count: Option<usize>,
    tags: Vec<SharedString>,
}

impl Home {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Workspace>) -> Self {
        let mut home = Self {
            search: cx.new(|cx| InputState::new(window, cx)),
            focus: cx.focus_handle().tab_stop(true),
            group: None,
            paths: HashMap::new(),
            cards: vec![],
            rows: vec![],
            sizes: Rc::default(),
            columns: 1,
            selected: None,
            scroll: VirtualListScrollHandle::new(),
        };
        home.rebuild(cx);
        home
    }

    pub(super) fn rebuild(&mut self, cx: &App) {
        let data = data(cx);
        let query = self.search.read(cx).value().trim().to_lowercase();
        self.group = self
            .group
            .filter(|id| data.group(*id).is_some() && query.is_empty());
        self.paths.clear();
        let mut counts = HashMap::new();
        let mut sections = HashMap::new();
        for host in &data.hosts {
            let chain = group_chain(host.group, |id| data.group(id));
            if self
                .group
                .is_some_and(|id| !chain.iter().any(|g| g.id == id))
            {
                continue;
            }
            let path = host
                .group
                .map(|id| {
                    self.paths
                        .entry(id)
                        .or_insert_with(|| data.group_path(Some(id)).into())
                        .clone()
                })
                .unwrap_or_default();
            if !query.is_empty() && !crate::explorer::matches_host(host, &path, &query) {
                continue;
            }
            for group in chain {
                *counts.entry(group.id).or_insert(0usize) += 1;
            }
            let username = data.login(host).username;
            let subtitle = if username.is_empty() {
                host.address.clone()
            } else {
                format!("{username}@{}", host.address)
            };
            sections
                .entry(host.group)
                .or_insert_with(Vec::new)
                .push(Card {
                    item: Item::Host(host.id),
                    section: host.group,
                    title: host.name().to_owned().into(),
                    subtitle: subtitle.into(),
                    count: None,
                    tags: host.tags.iter().map(|s| s.clone().into()).collect(),
                });
        }
        let selected = self
            .selected
            .and_then(|i| self.cards.get(i))
            .map(|c| c.item);
        self.cards.clear();
        if query.is_empty() {
            for group in data.groups.iter().filter(|g| g.parent == self.group) {
                self.cards.push(Card {
                    item: Item::Group(group.id),
                    section: None,
                    title: group.label.clone().into(),
                    subtitle: SharedString::default(),
                    count: Some(counts.get(&group.id).copied().unwrap_or_default()),
                    tags: vec![],
                });
            }
        }
        // The same order as in the side panel.
        let mut groups: Vec<_> = data.groups.iter().collect();
        groups.sort_by_cached_key(|g| data.group_path(Some(g.id)).to_lowercase());
        // Stable sorts retain the existing order for never-used hosts and sections.
        let recent = |card: &Card| match card.item {
            Item::Host(id) => data.uses.get(&id).map(|r| r.connected),
            _ => None,
        };
        let mut ordered: Vec<_> = std::iter::once(None)
            .chain(groups.iter().map(|g| Some(g.id)))
            .filter_map(|id| sections.remove(&id))
            .collect();
        for cards in &mut ordered {
            cards.sort_by_cached_key(|card| Reverse(recent(card)));
        }
        ordered.sort_by_key(|cards| Reverse(recent(&cards[0])));
        self.cards.extend(ordered.into_iter().flatten());
        self.selected = self.cards.iter().position(|c| Some(c.item) == selected);
        self.layout();
    }

    fn layout(&mut self) {
        self.rows.clear();
        let mut sizes = vec![];
        let mut start = 0;
        for section in self.cards.chunk_by(|a, b| {
            a.section == b.section
                && matches!(a.item, Item::Host(_)) == matches!(b.item, Item::Host(_))
        }) {
            for (i, row) in section.chunks(self.columns).enumerate() {
                let heading = if i == 0 { HEADING_HEIGHT } else { px(0.) };
                sizes.push(size(px(0.), heading + CARD_HEIGHT + GAP));
                self.rows.push(start..start + row.len());
                start += row.len();
            }
        }
        self.sizes = Rc::new(sizes);
    }
}

impl Workspace {
    #[cfg(test)]
    pub fn home_selection(&self) -> Option<Item> {
        self.home.selected.map(|i| self.home.cards[i].item)
    }

    #[cfg(test)]
    pub fn home_hosts(&self) -> Vec<HostId> {
        self.home
            .cards
            .iter()
            .filter_map(|c| match c.item {
                Item::Host(id) => Some(id),
                _ => None,
            })
            .collect()
    }

    pub(super) fn show_home(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.detail = None;
        self.home_panel = false;
        self.activate(None, window, cx);
        self.home.focus.focus(window, cx);
    }

    pub(super) fn home_input(
        &mut self,
        _: &Entity<InputState>,
        event: &InputEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            InputEvent::Change => {
                self.home.selected = None;
                self.home.rebuild(cx);
                self.home.scroll.scroll_to_item(0, ScrollStrategy::Top);
                cx.notify();
            }
            InputEvent::PressEnter { .. } => self.open_card(0, window, cx),
            _ => {}
        }
    }

    fn browse(&mut self, group: Option<GroupId>, cx: &mut Context<Self>) {
        self.home.group = group;
        self.home.selected = None;
        self.home.rebuild(cx);
        self.home.scroll.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    fn open_card(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        match self.home.cards.get(i).map(|c| c.item) {
            Some(Item::Host(id)) => self.connect(id, window, cx),
            Some(Item::Group(id)) => self.browse(Some(id), cx),
            _ => {}
        }
    }

    fn home_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let h = &mut self.home;
        if h.cards.is_empty() {
            return;
        }
        let i = h.selected.unwrap_or(0);
        let row = h.rows.partition_point(|r| r.end <= i);
        let vertical = |target: usize| {
            let r = &h.rows[target];
            (r.start + i - h.rows[row].start).min(r.end - 1)
        };
        let next = match event.keystroke.key.as_str() {
            "enter" => return self.open_card(i, window, cx),
            "left" => i.saturating_sub(1),
            "right" => (i + 1).min(h.cards.len() - 1),
            "up" => vertical(row.saturating_sub(1)),
            "down" => vertical((row + 1).min(h.rows.len() - 1)),
            _ => return,
        };
        let next = h.selected.map_or(0, |_| next);
        h.selected = Some(next);
        h.scroll.scroll_to_item(
            h.rows.partition_point(|r| r.end <= next),
            ScrollStrategy::Nearest,
        );
        cx.stop_propagation();
        cx.notify();
    }

    fn card(&self, i: usize, connected: &HashSet<HostId>, cx: &mut Context<Self>) -> AnyElement {
        let card = &self.home.cards[i];
        let theme = cx.theme();
        let host = match card.item {
            Item::Host(id) => Some(id),
            _ => None,
        };
        let icon = match host {
            None => Icon::new(IconName::Folder),
            Some(id) => data(cx).systems.get(&id).map_or_else(
                || Icon::new(IconName::Server),
                |os| Icon::default().path(crate::assets::system_icon(*os).1),
            ),
        };
        let hover = theme.muted;
        let explorer = self.explorer.downgrade();
        let selected = self.home.selected == Some(i);
        let body = v_flex()
            .id(("home-card", i))
            .test_support()
            .flex_1()
            .min_w_0()
            .h(CARD_HEIGHT)
            .p_3()
            .justify_center()
            .rounded_md()
            .border_1()
            .border_color(if selected {
                theme.primary
            } else {
                theme.border
            })
            .bg(theme.background)
            .hover(move |s| s.bg(hover))
            .cursor_pointer()
            .child(
                h_flex()
                    .w_full()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size_9()
                            .flex_shrink_0()
                            .rounded_md()
                            .bg(theme.primary.opacity(0.12))
                            .child(icon.text_color(theme.primary)),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(
                                h_flex()
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .text_sm()
                                            .child(card.title.clone()),
                                    )
                                    .child(
                                        h_flex()
                                            .max_w(relative(0.5))
                                            .gap_1()
                                            .overflow_hidden()
                                            .children(card.tags.iter().take(2).map(|tag| {
                                                div()
                                                    .min_w_0()
                                                    .truncate()
                                                    .px_1()
                                                    .rounded_sm()
                                                    .bg(theme.muted)
                                                    .text_color(theme.muted_foreground)
                                                    .text_xs()
                                                    .child(tag.clone())
                                            })),
                                    ),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(card.count.map_or_else(
                                        || card.subtitle.clone(),
                                        |n| i18n(cx).text_with(Msg::HostCount, "count", n).into(),
                                    )),
                            ),
                    )
                    .when(host.is_some_and(|id| connected.contains(&id)), |d| {
                        d.child(
                            div()
                                .id(("online", i))
                                .test_support()
                                .size_2()
                                .rounded_full()
                                .bg(theme.success),
                        )
                    }),
            )
            .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                this.home.focus.focus(window, cx);
                this.home.selected = Some(i);
                cx.notify();
                if host.is_none() || event.click_count() == 2 {
                    this.open_card(i, window, cx)
                }
            }));
        let item = card.item;
        body.context_menu(move |menu, _, cx| match explorer.upgrade() {
            Some(e) => e.read(cx).menu(Some(item), menu, &explorer, cx),
            None => menu,
        })
        .into_any_element()
    }

    fn home_rows(&self, range: Range<usize>, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let connected = self
            .tabs
            .iter()
            .filter_map(Tab::terminals)
            .flat_map(|t| t.root.leaves())
            .filter_map(|pane| {
                let pane = pane.read(cx);
                match pane.source() {
                    Source::Host(id) if pane.is_running() => Some(id),
                    _ => None,
                }
            })
            .collect();
        range
            .map(|row| {
                let indices = self.home.rows[row].clone();
                let first = &self.home.cards[indices.start];
                let heading = if matches!(first.item, Item::Group(_)) {
                    t(Msg::HomeGroups, cx)
                } else if let Some(id) = first.section {
                    self.home.paths[&id].clone()
                } else {
                    t(Msg::NavHosts, cx)
                };
                let show = indices.start == 0 || {
                    let prev = &self.home.cards[indices.start - 1];
                    prev.section != first.section
                        || matches!(prev.item, Item::Group(_))
                            != matches!(first.item, Item::Group(_))
                };
                v_flex()
                    .w_full()
                    .when(show, |row| {
                        row.child(
                            div()
                                .h(HEADING_HEIGHT)
                                .pt_2()
                                .truncate()
                                .text_sm()
                                .text_color(cx.theme().muted_foreground)
                                .child(heading),
                        )
                    })
                    .child(
                        h_flex()
                            .w_full()
                            .gap_2()
                            .children(indices.clone().map(|i| self.card(i, &connected, cx)))
                            .children(
                                (indices.len()..self.home.columns)
                                    // As wide as a card, whose padding counts too.
                                    .map(|_| div().flex_1().min_w_0().p_3().border_1()),
                            ),
                    )
                    .into_any_element()
            })
            .collect()
    }

    pub(super) fn render_home(&self, cx: &mut Context<Self>) -> AnyElement {
        let this = cx.weak_entity();
        let columns = self.home.columns;
        v_flex()
            .id("home-page")
            .test_support()
            .size_full()
            .min_w_0()
            .p_4()
            .gap_2()
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(130.))
                            .id("home-search")
                            .test_support()
                            .child(
                                Input::new(&self.home.search)
                                    .prefix(Icon::new(IconName::Search).small())
                                    .cleanable(true)
                                    .aria_label(t(Msg::Search, cx)),
                            ),
                    )
                    .child(
                        Button::new("start-host")
                            .primary()
                            .icon(IconName::Plus)
                            .label(t(Msg::HostNew, cx))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.explorer.update(cx, |explorer, cx| {
                                    explorer.select(this.home.group.map(Item::Group), cx)
                                });
                                this.create(New::Host, window, cx)
                            })),
                    )
                    .child(
                        Button::new("start-terminal")
                            .outline()
                            .icon(IconName::SquareTerminal)
                            .label(t(Msg::Terminal, cx))
                            .on_click(
                                cx.listener(|this, _, window, cx| this.new_terminal(window, cx)),
                            ),
                    )
                    .child(
                        Button::new("start-files")
                            .outline()
                            .icon(IconName::FolderTree)
                            .label(t(Msg::Files, cx))
                            .on_click(
                                cx.listener(|this, _, window, cx| {
                                    this.open_files(None, window, cx)
                                }),
                            ),
                    ),
            )
            .when_some(self.home.group, |d, id| {
                d.child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("home-back")
                                .ghost()
                                .label(t(Msg::Home, cx))
                                .on_click(cx.listener(|this, _, _, cx| this.browse(None, cx))),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .child(data(cx).group_path(Some(id))),
                        ),
                )
            })
            .when(data(cx).hosts.is_empty(), |d| {
                d.child(
                    h_flex()
                        .gap_2()
                        .flex_wrap()
                        .child(t(Msg::HostsEmptyTitle, cx))
                        .child(
                            Button::new("home-import")
                                .outline()
                                .label(t(Msg::ImportTermius, cx))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.run(Choice::Import, window, cx)
                                })),
                        ),
                )
            })
            .when(
                self.home.cards.is_empty() && !data(cx).hosts.is_empty(),
                |d| d.child(t(Msg::SearchEmpty, cx)),
            )
            .child(
                div()
                    .on_children_prepainted(move |bounds, _, cx| {
                        if let Some(b) = bounds.first() {
                            let n =
                                ((f32::from(b.size.width) + 8.) / 248.).floor().max(1.) as usize;
                            if columns != n {
                                let _ = this.update(cx, |this, cx| {
                                    this.home.columns = n;
                                    this.home.layout();
                                    cx.notify();
                                });
                            }
                        }
                    })
                    .id("home-grid")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .track_focus(&self.home.focus)
                    .on_key_down(cx.listener(Self::home_key))
                    .child(
                        v_virtual_list(
                            cx.entity(),
                            "home-rows",
                            self.home.sizes.clone(),
                            |this, range, _, cx| this.home_rows(range, cx),
                        )
                        .track_scroll(&self.home.scroll)
                        .size_full(),
                    ),
            )
            .into_any_element()
    }
}
