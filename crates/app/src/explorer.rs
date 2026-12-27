//! The side panel that lists what the vault contains.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::input::{Input, InputEvent, InputState};
use gpui::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui::component::{ActiveTheme as _, Icon, Sizable as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::{ForwardId, GroupId, HostId, SnippetId, TemplateId};

use crate::editor::Item;
use crate::i18n::t;
use crate::network_editors::{forward_summary, proxy_name};
use crate::recording::local_time;
use crate::store::{Data, data, store};
use crate::templates;
use crate::tunnels::{Status, status, tunnels};

const ROW_HEIGHT: Pixels = px(30.);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Hosts,
    Credentials,
    Snippets,
    Templates,
    Network,
    KnownHosts,
    Logs,
}

impl Section {
    pub const ALL: [Self; 7] = [
        Self::Hosts,
        Self::Credentials,
        Self::Snippets,
        Self::Templates,
        Self::Network,
        Self::KnownHosts,
        Self::Logs,
    ];

    pub fn title(self) -> Msg {
        match self {
            Self::Hosts => Msg::NavHosts,
            Self::Credentials => Msg::NavCredentials,
            Self::Snippets => Msg::NavSnippets,
            Self::Templates => Msg::NavTemplates,
            Self::Network => Msg::NavNetwork,
            Self::KnownHosts => Msg::NavKnownHosts,
            Self::Logs => Msg::NavLogs,
        }
    }

    pub fn icon(self) -> IconName {
        match self {
            Self::Hosts => IconName::Server,
            Self::Credentials => IconName::KeyRound,
            Self::Snippets => IconName::Braces,
            Self::Templates => IconName::LayoutTemplate,
            Self::Network => IconName::ArrowLeftRight,
            Self::KnownHosts => IconName::FingerprintPattern,
            Self::Logs => IconName::ScrollText,
        }
    }

    /// What can be created here.
    fn creates(self) -> &'static [New] {
        match self {
            Self::Hosts => &[New::Host, New::Group],
            Self::Credentials => &[New::Identity, New::Key],
            Self::Snippets => &[New::Snippet],
            Self::Templates => &[New::Template],
            Self::Network => &[New::Forward, New::Proxy],
            Self::KnownHosts | Self::Logs => &[],
        }
    }

    fn empty(self) -> (Msg, Msg) {
        match self {
            Self::Hosts => (Msg::HostsEmptyTitle, Msg::HostsEmptyBody),
            Self::Credentials => (Msg::CredentialsEmptyTitle, Msg::CredentialsEmptyBody),
            Self::Snippets => (Msg::SnippetsEmptyTitle, Msg::SnippetsEmptyBody),
            Self::Templates => (Msg::TemplatesEmptyTitle, Msg::TemplatesEmptyBody),
            Self::Network => (Msg::NetworkEmptyTitle, Msg::NetworkEmptyBody),
            Self::KnownHosts => (Msg::KnownHostsEmptyTitle, Msg::KnownHostsEmptyBody),
            Self::Logs => (Msg::LogsEmptyTitle, Msg::LogsEmptyBody),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum New {
    Host,
    Group,
    Identity,
    Key,
    Snippet,
    Template,
    Forward,
    Proxy,
}

impl New {
    pub const ALL: [Self; 8] = [
        Self::Host,
        Self::Group,
        Self::Identity,
        Self::Key,
        Self::Snippet,
        Self::Template,
        Self::Forward,
        Self::Proxy,
    ];
}

impl New {
    pub fn title(self) -> Msg {
        match self {
            Self::Host => Msg::HostNew,
            Self::Group => Msg::GroupNew,
            Self::Identity => Msg::IdentityNew,
            Self::Key => Msg::KeyNew,
            Self::Snippet => Msg::SnippetNew,
            Self::Template => Msg::TemplateSave,
            Self::Forward => Msg::ForwardNew,
            Self::Proxy => Msg::ProxyNew,
        }
    }

    pub fn icon(self) -> IconName {
        match self {
            Self::Host => IconName::Server,
            Self::Group => IconName::Folder,
            Self::Identity => IconName::User,
            Self::Key => IconName::KeyRound,
            Self::Snippet => IconName::Braces,
            Self::Template => IconName::LayoutTemplate,
            Self::Forward => IconName::ArrowLeftRight,
            Self::Proxy => IconName::Globe,
        }
    }
}

pub enum ExplorerEvent {
    Open(Item),
    Connect(HostId),
    Run(SnippetId),
    OpenTemplate(TemplateId),
    Toggle(ForwardId),
    New(New),
    ImportTermius,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    /// `None` for headings.
    item: Option<Item>,
    depth: usize,
    title: SharedString,
    detail: SharedString,
    /// Whether a group shows its content.
    expanded: Option<bool>,
}

pub struct Explorer {
    section: Section,
    search: Entity<InputState>,
    collapsed: HashSet<GroupId>,
    selected: Option<Item>,
    rows: Vec<Row>,
    _subscriptions: [Subscription; 3],
}

impl EventEmitter<ExplorerEvent> for Explorer {}

impl Explorer {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx));
        let subscriptions = [
            cx.observe(&store(cx), |this, _, cx| this.rebuild(cx)),
            cx.observe(&tunnels(cx), |_, _, cx| cx.notify()),
            cx.subscribe(&search, |this, _, event, cx| match event {
                InputEvent::Change => this.rebuild(cx),
                InputEvent::PressEnter { .. } => this.open_first(cx),
                _ => {}
            }),
        ];
        let mut this = Self {
            section: Section::Hosts,
            search,
            collapsed: HashSet::new(),
            selected: None,
            rows: Vec::new(),
            _subscriptions: subscriptions,
        };
        this.rebuild(cx);
        this
    }

    pub fn section(&self) -> Section {
        self.section
    }

    pub fn show(&mut self, section: Section, window: &mut Window, cx: &mut Context<Self>) {
        self.section = section;
        self.search
            .update(cx, |search, cx| search.set_value("", window, cx));
        self.rebuild(cx);
    }

    pub fn select(&mut self, item: Option<Item>, cx: &mut Context<Self>) {
        self.selected = item;
        cx.notify();
    }

    /// The group that is selected or contains the selected host.
    pub fn current_group(&self, cx: &App) -> Option<GroupId> {
        match self.selected? {
            Item::Group(id) => Some(id),
            Item::Host(id) => data(cx).hosts.iter().find(|h| h.id == id)?.group,
            _ => None,
        }
    }

    fn rebuild(&mut self, cx: &mut Context<Self>) {
        let search = self.search.read(cx).value().trim().to_lowercase();
        let data = data(cx);
        self.rows = match self.section {
            Section::Hosts if search.is_empty() => host_tree(data, &self.collapsed),
            Section::Hosts => found_hosts(data, &search),
            Section::Credentials => {
                credentials(data, &search, t(Msg::Identities, cx), t(Msg::Keys, cx))
            }
            Section::Snippets => snippets(data, &search),
            Section::Templates => template_rows(data, &search, cx),
            Section::Network => network(data, &search, t(Msg::Forwards, cx), t(Msg::Proxies, cx)),
            Section::KnownHosts => known_hosts(data, &search),
            Section::Logs => logs(data, &search),
        };
        cx.notify();
    }

    /// Connects to the first host found, or opens the first other entry.
    fn open_first(&mut self, cx: &mut Context<Self>) {
        let first = self.rows.iter().find_map(|row| match row.item {
            Some(Item::Group(_)) | None => None,
            item => item,
        });
        match first {
            Some(Item::Host(id)) => cx.emit(ExplorerEvent::Connect(id)),
            Some(item) => self.open(item, cx),
            None => {}
        }
    }

    fn open(&mut self, item: Item, cx: &mut Context<Self>) {
        self.select(Some(item), cx);
        cx.emit(ExplorerEvent::Open(item));
    }

    fn toggle(&mut self, group: GroupId, cx: &mut Context<Self>) {
        if !self.collapsed.remove(&group) {
            self.collapsed.insert(group);
        }
        self.rebuild(cx);
    }

    fn on_click(&mut self, item: Item, clicks: usize, cx: &mut Context<Self>) {
        match item {
            Item::Host(id) if clicks == 2 => cx.emit(ExplorerEvent::Connect(id)),
            Item::Group(id) if clicks == 2 => self.toggle(id, cx),
            Item::Snippet(id) if clicks == 2 => cx.emit(ExplorerEvent::Run(id)),
            Item::Template(id) if clicks == 2 => cx.emit(ExplorerEvent::OpenTemplate(id)),
            Item::Forward(id) if clicks == 2 => cx.emit(ExplorerEvent::Toggle(id)),
            item if clicks == 1 => self.open(item, cx),
            _ => {}
        }
    }

    fn render_header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let new = Button::new("new")
            .ghost()
            .small()
            .icon(IconName::Plus)
            .tooltip(t(Msg::New, cx));
        let explorer = cx.entity();
        let new = match self.section.creates() {
            [] => None,
            [only] => Some(
                new.on_click(cx.listener(|_, _, _, cx| cx.emit(ExplorerEvent::New(*only))))
                    .into_any_element(),
            ),
            several => Some(
                new.dropdown_menu(move |menu, _, cx| {
                    several.iter().fold(menu, |menu, &new| {
                        let explorer = explorer.clone();
                        menu.item(
                            PopupMenuItem::new(t(new.title(), cx))
                                .icon(new.icon())
                                .on_click(move |_, _, cx| {
                                    explorer.update(cx, |_, cx| cx.emit(ExplorerEvent::New(new)));
                                }),
                        )
                    })
                })
                .into_any_element(),
            ),
        };
        v_flex()
            .flex_shrink_0()
            .p_3()
            .gap_2()
            .child(
                h_flex()
                    .h(px(28.))
                    .justify_between()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(t(self.section.title(), cx)),
                    )
                    .children(new),
            )
            .child(
                Input::new(&self.search)
                    .small()
                    .prefix(Icon::new(IconName::Search).small())
                    .cleanable(true)
                    .aria_label(t(Msg::Search, cx)),
            )
    }

    fn render_rows(&self, range: Range<usize>, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = cx.theme();
        let (accent, radius, muted) = (theme.sidebar_accent, theme.radius, theme.muted_foreground);
        let (primary, success, danger) = (theme.primary, theme.success, theme.danger);
        range
            .filter_map(|index| self.rows.get(index).cloned().map(|row| (index, row)))
            .map(|(index, row)| {
                let Some(item) = row.item else {
                    return div()
                        .h(ROW_HEIGHT)
                        .px_4()
                        .pt_2()
                        .text_xs()
                        .text_color(muted)
                        .child(row.title)
                        .into_any_element();
                };
                let selected = self.selected == Some(item);
                let icon = match item {
                    Item::Host(_) => IconName::Server,
                    Item::Group(_) if row.expanded == Some(true) => IconName::FolderOpen,
                    Item::Group(_) => IconName::Folder,
                    Item::Identity(_) => IconName::User,
                    Item::Key(_) => IconName::KeyRound,
                    Item::Snippet(_) => IconName::Braces,
                    Item::KnownHost(_) => IconName::FingerprintPattern,
                    Item::Forward(_) => IconName::ArrowLeftRight,
                    Item::Proxy(_) => IconName::Globe,
                    Item::Log(_) => IconName::ScrollText,
                    Item::Template(_) => IconName::LayoutTemplate,
                };
                let icon_color = match item {
                    Item::Forward(id) => match status(id, cx) {
                        Some(Status::Active { .. }) => success,
                        Some(Status::Failed(_)) => danger,
                        Some(Status::Starting) => primary,
                        None => muted,
                    },
                    _ if selected => primary,
                    _ => muted,
                };
                let content = h_flex()
                    .id(("row", index))
                    .relative()
                    .h_full()
                    .pl(px(8. + 14. * row.depth as f32))
                    .pr_2()
                    .gap_2()
                    .rounded(radius)
                    .text_sm()
                    .hover(move |s| s.bg(accent))
                    .when(selected, |this| {
                        // A colored edge marks the selection.
                        this.bg(accent).child(
                            div()
                                .absolute()
                                .left_0()
                                .top(px(6.))
                                .bottom(px(6.))
                                .w(px(3.))
                                .rounded(px(2.))
                                .bg(primary),
                        )
                    })
                    .child(Icon::new(icon).small().text_color(icon_color))
                    .child(
                        div()
                            .min_w_0()
                            .flex_shrink_0()
                            .max_w_full()
                            .truncate()
                            .child(row.title),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .text_color(muted)
                            .child(row.detail),
                    )
                    .on_click(cx.listener(move |this, event: &ClickEvent, _, cx| {
                        this.on_click(item, event.click_count(), cx);
                    }));
                let content = match (item, row.expanded) {
                    (Item::Group(id), Some(expanded)) => content.child(
                        Button::new(("toggle", index))
                            .ghost()
                            .xsmall()
                            .icon(if expanded {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronRight
                            })
                            .accessibility_label(t(Msg::GroupToggle, cx))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.toggle(id, cx);
                            })),
                    ),
                    _ => content,
                };
                div()
                    .h(ROW_HEIGHT)
                    .w_full()
                    .px_2()
                    .py(px(1.))
                    .child(content)
                    .into_any_element()
            })
            .collect()
    }

    fn render_empty(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let searching = !self.search.read(cx).value().trim().is_empty();
        let (title, body) = self.section.empty();
        v_flex()
            .flex_1()
            .px_4()
            .py_6()
            .gap_2()
            .text_sm()
            .when(searching, |this| {
                this.text_color(cx.theme().muted_foreground)
                    .child(t(Msg::SearchEmpty, cx))
            })
            .when(!searching, |this| {
                this.child(div().font_weight(FontWeight::MEDIUM).child(t(title, cx)))
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(t(body, cx)),
                    )
            })
            .when(!searching && self.section == Section::Hosts, |this| {
                this.child(
                    h_flex().pt_2().child(
                        Button::new("import")
                            .outline()
                            .small()
                            .label(t(Msg::ImportTermius, cx))
                            .on_click(
                                cx.listener(|_, _, _, cx| cx.emit(ExplorerEvent::ImportTermius)),
                            ),
                    ),
                )
            })
            .when(!searching && self.section == Section::Templates, |this| {
                this.child(
                    h_flex().pt_2().child(
                        Button::new("save-template-empty")
                            .outline()
                            .small()
                            .label(t(Msg::TemplateSave, cx))
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(ExplorerEvent::New(New::Template))
                            })),
                    ),
                )
            })
    }
}

impl Render for Explorer {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let list = if self.rows.is_empty() {
            self.render_empty(cx).into_any_element()
        } else {
            let rows = cx.processor(|this, range, _, cx| this.render_rows(range, cx));
            uniform_list("rows", self.rows.len(), rows)
                .flex_1()
                .min_h_0()
                .into_any_element()
        };
        let theme = cx.theme();
        v_flex()
            .size_full()
            .bg(theme.sidebar)
            .text_color(theme.sidebar_foreground)
            .child(self.render_header(cx))
            .child(list)
    }
}

fn row(item: Item, title: &str, detail: impl Into<SharedString>) -> Row {
    Row {
        item: Some(item),
        depth: 0,
        title: title.to_owned().into(),
        detail: detail.into(),
        expanded: None,
    }
}

fn heading(title: SharedString) -> Row {
    Row {
        item: None,
        depth: 0,
        title,
        detail: SharedString::default(),
        expanded: None,
    }
}

/// All groups and hosts, with the content of each group below it.
fn host_tree(data: &Data, collapsed: &HashSet<GroupId>) -> Vec<Row> {
    // Groups with a missing parent would otherwise disappear together with their hosts.
    let known = |id: Option<GroupId>| id.filter(|id| data.group(*id).is_some());
    let mut groups: HashMap<_, Vec<_>> = HashMap::new();
    for group in &data.groups {
        groups.entry(known(group.parent)).or_default().push(group);
    }
    let mut hosts: HashMap<_, Vec<_>> = HashMap::new();
    for host in &data.hosts {
        hosts.entry(known(host.group)).or_default().push(host);
    }

    let mut rows = Vec::new();
    let add_hosts = |rows: &mut Vec<Row>, group, depth| {
        for host in hosts.get(&group).into_iter().flatten() {
            let detail = if host.label.is_empty() {
                ""
            } else {
                &host.address
            };
            rows.push(Row {
                depth,
                ..row(Item::Host(host.id), host.name(), detail.to_owned())
            });
        }
    };
    // Every group is listed once, so that a cycle cannot repeat forever.
    let mut seen = HashSet::new();
    // What is still to come: a group with its depth, or the hosts of an open group.
    enum Next<'a> {
        Group(&'a termirust_vault::Group, usize),
        Hosts(GroupId, usize),
    }
    let mut next: Vec<_> = groups.get(&None).into_iter().flatten().rev().collect();
    // Groups in a cycle hang below no root. Listing them there makes them reachable.
    let mut stack: Vec<_> = data
        .groups
        .iter()
        .rev()
        .map(|g| Next::Group(g, 0))
        .collect();
    stack.extend(next.drain(..).map(|g| Next::Group(g, 0)));
    while let Some(entry) = stack.pop() {
        let (group, depth) = match entry {
            Next::Hosts(group, depth) => {
                add_hosts(&mut rows, Some(group), depth);
                continue;
            }
            Next::Group(group, depth) => (group, depth),
        };
        if !seen.insert(group.id) {
            continue;
        }
        let expanded = !collapsed.contains(&group.id);
        rows.push(Row {
            depth,
            expanded: Some(expanded),
            ..row(Item::Group(group.id), &group.label, "")
        });
        let children = groups.get(&Some(group.id)).into_iter().flatten().rev();
        if expanded {
            stack.push(Next::Hosts(group.id, depth + 1));
            stack.extend(children.map(|g| Next::Group(g, depth + 1)));
        } else {
            // Hidden, not lost: they must not show up at the top level.
            hide(children.map(|g| g.id), &groups, &mut seen);
        }
    }
    add_hosts(&mut rows, None, 0);
    rows
}

fn hide(
    ids: impl Iterator<Item = GroupId>,
    groups: &HashMap<Option<GroupId>, Vec<&termirust_vault::Group>>,
    seen: &mut HashSet<GroupId>,
) {
    let mut stack: Vec<_> = ids.collect();
    while let Some(id) = stack.pop() {
        if seen.insert(id) {
            stack.extend(groups.get(&Some(id)).into_iter().flatten().map(|g| g.id));
        }
    }
}

fn found_hosts(data: &Data, search: &str) -> Vec<Row> {
    data.hosts
        .iter()
        .filter_map(|host| {
            let path = data.group_path(host.group);
            let text = [&host.label, &host.address, &path, &host.tags.join(" ")]
                .map(|part| part.to_lowercase())
                .join(" ");
            let found = search.split_whitespace().all(|word| text.contains(word));
            found.then(|| row(Item::Host(host.id), host.name(), path))
        })
        .collect()
}

fn credentials(
    data: &Data,
    search: &str,
    identities: SharedString,
    keys: SharedString,
) -> Vec<Row> {
    let found = |text: &str| text.to_lowercase().contains(search);
    let logins = data
        .identities
        .iter()
        .filter(|i| !i.label.is_empty() && (found(&i.label) || found(&i.username)))
        .map(|i| {
            let detail = if i.username == i.label {
                ""
            } else {
                &i.username
            };
            row(Item::Identity(i.id), &i.label, detail.to_owned())
        });
    let ssh_keys = data
        .keys
        .iter()
        .filter(|k| found(&k.label))
        .map(|k| row(Item::Key(k.id), &k.label, ""));
    with_headings([(identities, logins.collect()), (keys, ssh_keys.collect())])
}

fn network(
    data: &Data,
    search: &str,
    forward_title: SharedString,
    proxy_title: SharedString,
) -> Vec<Row> {
    let found = |text: &str| text.to_lowercase().contains(search);
    let forwards = data.forwards.iter().filter_map(|forward| {
        let summary = forward_summary(forward);
        let row = if forward.label.is_empty() {
            row(Item::Forward(forward.id), &summary, "")
        } else {
            row(Item::Forward(forward.id), &forward.label, summary)
        };
        (found(&row.title) || found(&row.detail)).then_some(row)
    });
    let proxies = data.proxies.iter().filter_map(|proxy| {
        let name = proxy_name(proxy);
        found(&name).then(|| row(Item::Proxy(proxy.id), &name, ""))
    });
    with_headings([
        (forward_title, forwards.collect()),
        (proxy_title, proxies.collect()),
    ])
}

fn logs(data: &Data, search: &str) -> Vec<Row> {
    let found = data
        .logs
        .iter()
        .filter(|log| log.name.to_lowercase().contains(search));
    found
        .map(|log| row(Item::Log(log.id), &log.name, local_time(log.started)))
        .collect()
}

fn with_headings(parts: [(SharedString, Vec<Row>); 2]) -> Vec<Row> {
    let mut rows = Vec::new();
    for (title, entries) in parts {
        if !entries.is_empty() {
            rows.push(heading(title));
            rows.extend(entries);
        }
    }
    rows
}

fn snippets(data: &Data, search: &str) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut package = "";
    for snippet in data.snippets.iter() {
        let text = format!("{} {}", snippet.label, snippet.package).to_lowercase();
        if !text.contains(search) {
            continue;
        }
        if snippet.package != package {
            package = &snippet.package;
            rows.push(heading(package.to_owned().into()));
        }
        rows.push(row(Item::Snippet(snippet.id), &snippet.label, ""));
    }
    rows
}

fn template_rows(data: &Data, search: &str, cx: &App) -> Vec<Row> {
    data.templates
        .iter()
        .filter(|template| template.label.to_lowercase().contains(search))
        .map(|template| {
            row(
                Item::Template(template.id),
                &template.label,
                templates::summary(template, cx),
            )
        })
        .collect()
}

fn known_hosts(data: &Data, search: &str) -> Vec<Row> {
    data.known_hosts
        .iter()
        .filter(|k| k.address.to_lowercase().contains(search))
        .map(|k| {
            let kind = k.key.split(' ').next().unwrap_or_default().to_owned();
            let title = match k.port {
                22 => k.address.clone(),
                port => format!("{}:{port}", k.address),
            };
            row(Item::KnownHost(k.id), &title, kind)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Data, HashSet, Row, found_hosts, host_tree};
    use termirust_vault::{Group, GroupId, Host, HostId, Protocol, Settings};

    fn group(label: &str, parent: Option<GroupId>) -> Group {
        Group {
            id: GroupId::new(),
            label: label.into(),
            parent,
            settings: Settings::default(),
        }
    }

    fn host(label: &str, group: Option<GroupId>) -> Host {
        Host {
            id: HostId::new(),
            label: label.into(),
            address: format!("{label}.example"),
            protocol: Protocol::Ssh,
            group,
            tags: vec!["blue".into()],
            notes: String::new(),
            settings: Settings::default(),
        }
    }

    fn text(rows: &[Row]) -> Vec<String> {
        let line = |r: &Row| format!("{}{}", " ".repeat(r.depth), r.title);
        rows.iter().map(line).collect()
    }

    #[test]
    fn tree_shows_everything_once() {
        let outer = group("outer", None);
        let inner = group("inner", Some(outer.id));
        // The parent of this one was deleted elsewhere.
        let lost = group("lost", Some(GroupId::new()));
        let mut a = group("a", None);
        let b = group("b", Some(a.id));
        a.parent = Some(b.id);
        let data = Data {
            hosts: vec![
                host("deep", Some(inner.id)),
                host("loop", Some(b.id)),
                host("top", None),
            ],
            groups: vec![a, b, inner.clone(), lost, outer.clone()],
            ..Data::default()
        };
        assert_eq!(
            text(&host_tree(&data, &HashSet::new())),
            [
                "lost", "outer", " inner", "  deep", "a", " b", "  loop", "top"
            ]
        );
        assert_eq!(
            text(&host_tree(&data, &HashSet::from([outer.id]))),
            ["lost", "outer", "a", " b", "  loop", "top"]
        );
    }

    #[test]
    fn search_covers_groups_and_tags() {
        let web = group("Web", None);
        let data = Data {
            hosts: vec![host("one", Some(web.id)), host("two", None)],
            groups: vec![web],
            ..Data::default()
        };
        assert_eq!(text(&found_hosts(&data, "web")), ["one"]);
        assert_eq!(text(&found_hosts(&data, "blue two")), ["two"]);
        assert!(found_hosts(&data, "red").is_empty());
    }
}
