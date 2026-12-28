//! The side panel that lists what the vault contains.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariant, ButtonVariants as _};
use gpui::component::input::{Input, InputEvent, InputState};
use gpui::component::menu::{ContextMenuExt as _, DropdownMenu as _, PopupMenu, PopupMenuItem};
use gpui::component::notification::Notification;
use gpui::component::tooltip::Tooltip;
use gpui::component::{ActiveTheme as _, Icon, Sizable as _, WindowExt as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_vault::{Error, ForwardId, GroupId, HostId, Protocol, SnippetId, TemplateId};
use uuid::Uuid;

use crate::deletion;
use crate::editor::{Item, vault_error};
use crate::i18n::{i18n, t};
use crate::network_editors::{forward_summary, proxy_name};
use crate::recording::{local_time, log_dir};
use crate::store::{Data, data, store};
use crate::sync::sync;
use crate::sync_page::ask;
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
            Self::Credentials => &[New::Identity, New::Key, New::Generate],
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
    Generate,
    Snippet,
    Template,
    Forward,
    Proxy,
}

impl New {
    pub const ALL: [Self; 9] = [
        Self::Host,
        Self::Group,
        Self::Identity,
        Self::Key,
        Self::Generate,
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
            Self::Generate => Msg::KeyGenerate,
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
            Self::Key | Self::Generate => IconName::KeyRound,
            Self::Snippet => IconName::Braces,
            Self::Template => IconName::LayoutTemplate,
            Self::Forward => IconName::ArrowLeftRight,
            Self::Proxy => IconName::Globe,
        }
    }
}

pub enum ExplorerEvent {
    Install(Item),
    Open(Item),
    Connect(HostId),
    Files(HostId),
    /// The entry that is open was deleted.
    Deleted,
    Run(SnippetId),
    Batch(Vec<Item>),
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
    selected: HashSet<Item>,
    /// The one that is open next to the panel.
    shown: Option<Item>,
    /// Where a range begins.
    anchor: Option<Item>,
    rows: Vec<Row>,
    focus: FocusHandle,
    _subscriptions: [Subscription; 4],
}

impl EventEmitter<ExplorerEvent> for Explorer {}

impl Explorer {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx));
        let subscriptions = [
            cx.observe(&store(cx), |this, _, cx| this.rebuild(cx)),
            cx.observe(&tunnels(cx), |_, _, cx| cx.notify()),
            cx.observe(&sync(cx), |_, _, cx| cx.notify()),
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
            selected: HashSet::new(),
            shown: None,
            anchor: None,
            rows: Vec::new(),
            focus: cx.focus_handle(),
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
        self.selected = item.into_iter().collect();
        self.shown = item;
        self.anchor = item;
        cx.notify();
    }

    /// The selected entries that can be seen. What is hidden by a search or a closed group
    /// must not be deleted without notice.
    fn chosen(&self) -> Vec<Item> {
        let items = self.rows.iter().filter_map(|row| row.item);
        items.filter(|item| self.selected.contains(item)).collect()
    }

    fn select_all(&mut self, cx: &mut Context<Self>) {
        self.selected = self.rows.iter().filter_map(|row| row.item).collect();
        cx.notify();
    }

    /// Adds, removes or marks a range without opening anything.
    fn mark(&mut self, item: Item, modifiers: Modifiers, cx: &mut Context<Self>) {
        let place = |item: Item| self.rows.iter().position(|row| row.item == Some(item));
        let range = self.anchor.and_then(place).zip(place(item));
        match range.filter(|_| modifiers.shift) {
            Some((from, to)) => {
                let rows = &self.rows[from.min(to)..=from.max(to)];
                self.selected = rows.iter().filter_map(|row| row.item).collect();
            }
            None => {
                self.anchor = Some(item);
                if !self.selected.remove(&item) {
                    self.selected.insert(item);
                }
            }
        }
        cx.notify();
    }

    /// The group that is selected or contains the selected host.
    pub fn current_group(&self, cx: &App) -> Option<GroupId> {
        let mut selected = self.selected.iter();
        let only = selected.next().filter(|_| selected.next().is_none());
        match *only? {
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

    fn on_click(&mut self, item: Item, event: &ClickEvent, cx: &mut Context<Self>) {
        let clicks = event.click_count();
        let modifiers = event.modifiers();
        if modifiers.shift || modifiers.secondary(cx) {
            // Each click counts, also when two follow each other quickly.
            return self.mark(item, modifiers, cx);
        }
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

    fn on_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        // Not while typing in the search.
        if !self.focus.is_focused(window) {
            return;
        }
        let key = &event.keystroke;
        match key.key.as_str() {
            "delete" => self.delete(false, window, cx),
            "backspace" if cfg!(target_os = "macos") => self.delete(false, window, cx),
            "a" if key.modifiers.secondary(cx) => self.select_all(cx),
            _ => return,
        }
        cx.stop_propagation();
    }

    /// Asks, and then deletes what is selected.
    fn delete(&mut self, with_content: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.delete_items(
            self.chosen().into_iter().collect(),
            with_content,
            window,
            cx,
        );
    }

    fn delete_items(
        &mut self,
        chosen: HashSet<Item>,
        with_content: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let items = match with_content {
            true => deletion::with_content(&chosen, data(cx)),
            false => chosen.clone(),
        };
        if items.is_empty() {
            return;
        }
        let is_synced = sync(cx).read(cx).status.is_some();
        let has_group = items.iter().any(|item| matches!(item, Item::Group(_)));
        let hints = [
            (has_group && !with_content).then_some(Msg::DeleteGroupHint),
            is_synced.then_some(Msg::DeleteSyncedHint),
            Some(Msg::DeleteHint),
        ];
        let hints: Vec<_> = hints.into_iter().flatten().map(|msg| t(msg, cx)).collect();
        let hint = SharedString::from(hints.join(" "));
        let question = i18n(cx).text_with(Msg::DeleteManyQuestion, "count", items.len());
        // With the content, what the user chose is kept next to what was shown.
        let chosen = with_content.then_some(chosen);
        let items = Rc::new((items, chosen));
        let this = cx.weak_entity();
        window.open_alert_dialog(cx, move |dialog, _, cx| {
            let (this, items) = (this.clone(), items.clone());
            dialog
                .title(question.clone())
                .description(hint.clone())
                .ok_text(t(Msg::Delete, cx))
                .ok_variant(ButtonVariant::Danger)
                .cancel_text(t(Msg::Cancel, cx))
                .show_cancel(true)
                .on_ok(move |_, window, cx| {
                    let (items, chosen) = (*items).clone();
                    let _ = this.update(cx, |this, cx| {
                        this.delete_now(items, chosen, window, cx);
                    });
                    true
                })
        });
    }

    /// `chosen` are the groups among `items` that go with their content.
    fn delete_now(
        &mut self,
        items: HashSet<Item>,
        chosen: Option<HashSet<Item>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let dir = log_dir(cx);
        let retry = chosen.clone();
        let done = store(cx).update(cx, |store, cx| {
            store.with_vault(cx, move |vault| {
                let deleted = vault.write(|w| {
                    if let Some(chosen) = chosen {
                        // Something can have moved into or out of a group since the question.
                        let now = deletion::with_content(&chosen, &Data::editable(w)?);
                        if now != items {
                            return Ok(None);
                        }
                    }
                    deletion::delete(w, &items).map(Some)
                })?;
                Ok::<_, Error>(deleted.map(|deleted| {
                    let logs = deleted.logs.iter().zip(dir.iter().cycle());
                    let left = logs.filter(|(log, dir)| log.delete(dir).is_err());
                    (deleted.kept, left.count())
                }))
            })
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = done.await;
            let _ = this.update_in(cx, |this, window, cx| {
                let (kept, left) = match result {
                    Ok(Some(counts)) => counts,
                    Ok(None) => {
                        return this.delete_items(retry.unwrap_or_default(), true, window, cx);
                    }
                    Err(err) => {
                        let text = vault_error(&err, cx);
                        return window.push_notification(Notification::error(text), cx);
                    }
                };
                if kept > 0 {
                    let text = i18n(cx).text_with(Msg::DeleteKept, "count", kept);
                    window.push_notification(Notification::warning(text), cx);
                }
                if left > 0 {
                    let text = i18n(cx).text_with(Msg::DeleteFilesLeft, "count", left);
                    window.push_notification(Notification::warning(text), cx);
                }
                let is_there = |item: &Item| data(cx).contains(*item);
                this.selected.retain(is_there);
                if this.shown.is_some_and(|item| !is_there(&item)) {
                    this.shown = None;
                    cx.emit(ExplorerEvent::Deleted);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// The selected entries with what is in them. First those that stay on this computer,
    /// then the hosts and groups that are synced. Empty while syncing is off.
    fn places(chosen: &[Item], cx: &App) -> [Vec<Uuid>; 2] {
        let Some(status) = &sync(cx).read(cx).status else {
            return [Vec::new(), Vec::new()];
        };
        let chosen = chosen.iter().copied().collect();
        let items = deletion::with_content(&chosen, data(cx)).into_iter();
        let ids = items.filter_map(|item| match item {
            Item::Host(id) => {
                let host = data(cx).host(id)?;
                // Others do not have the same ports.
                let is_serial = matches!(host.protocol, Protocol::Serial(_));
                (!is_serial).then(|| id.uuid())
            }
            // The rest follows the hosts, but can stay behind when they are gone.
            item => {
                let id = place(&item)?;
                let is_here = status.here.contains(&id);
                (is_here || matches!(item, Item::Group(_))).then_some(id)
            }
        });
        // A host can be synced because others use it, while its forwards stay. It is in both.
        let forwards = data(cx).forwards.iter();
        let forwards = forwards.filter(|forward| status.here.contains(&forward.id.uuid()));
        let partly: HashSet<Uuid> = forwards.map(|forward| forward.host.uuid()).collect();
        let ids: Vec<Uuid> = ids.collect();
        let is_here = |id: &&Uuid| status.here.contains(id);
        let here = ids.iter().filter(|id| is_here(id) || partly.contains(id));
        let synced = ids.iter().filter(|id| !is_here(id));
        [here.copied().collect(), synced.copied().collect()]
    }

    /// The menu for the selected entries, and for the section below that. The home page asks
    /// for one of its own entries instead.
    pub fn menu(
        &self,
        item: Option<Item>,
        menu: PopupMenu,
        this: &WeakEntity<Self>,
        cx: &App,
    ) -> PopupMenu {
        let event = |msg: Msg, icon, event: fn(Item) -> Option<ExplorerEvent>, item: Item| {
            let this = this.clone();
            PopupMenuItem::new(t(msg, cx))
                .icon(icon)
                .on_click(move |_, _, cx| {
                    let _ = this.update(cx, |_, cx| {
                        if let Some(event) = event(item) {
                            cx.emit(event);
                        }
                    });
                })
        };
        let delete = |msg: Msg, with_content: bool| {
            let this = this.clone();
            PopupMenuItem::new(t(msg, cx))
                .icon(IconName::Trash)
                .on_click(move |_, window, cx| {
                    let _ = this.update(cx, |this, cx| {
                        if let Some(item) = item {
                            this.delete_items(HashSet::from([item]), with_content, window, cx)
                        } else {
                            this.delete(with_content, window, cx)
                        }
                    });
                })
        };
        let chosen = item.map_or_else(|| self.chosen(), |item| vec![item]);
        let mut menu = menu;
        if let [item] = chosen[..] {
            menu = match item {
                Item::Host(id) => {
                    let host = data(cx).host(id);
                    let connect = event(
                        Msg::Connect,
                        IconName::SquareTerminal,
                        |item| match item {
                            Item::Host(id) => Some(ExplorerEvent::Connect(id)),
                            _ => None,
                        },
                        item,
                    );
                    let files = event(
                        Msg::Files,
                        IconName::FolderOpen,
                        |item| match item {
                            Item::Host(id) => Some(ExplorerEvent::Files(id)),
                            _ => None,
                        },
                        item,
                    );
                    let menu = menu.item(connect);
                    match host.is_some_and(|host| host.protocol == Protocol::Ssh) {
                        true => menu.item(files),
                        false => menu,
                    }
                }
                Item::Snippet(_) => menu.item(event(
                    Msg::Run,
                    IconName::SquareTerminal,
                    |item| match item {
                        Item::Snippet(id) => Some(ExplorerEvent::Run(id)),
                        _ => None,
                    },
                    item,
                )),
                Item::Template(_) => menu.item(event(
                    Msg::Open,
                    IconName::LayoutTemplate,
                    |item| match item {
                        Item::Template(id) => Some(ExplorerEvent::OpenTemplate(id)),
                        _ => None,
                    },
                    item,
                )),
                Item::Forward(id) => {
                    let label = match tunnels(cx).read(cx).is_running(id) {
                        true => Msg::Stop,
                        false => Msg::Start,
                    };
                    menu.item(event(
                        label,
                        IconName::ArrowLeftRight,
                        |item| match item {
                            Item::Forward(id) => Some(ExplorerEvent::Toggle(id)),
                            _ => None,
                        },
                        item,
                    ))
                }
                Item::Key(_) => menu.item(event(
                    Msg::KeyInstall,
                    IconName::KeyRound,
                    |item| Some(ExplorerEvent::Install(item)),
                    item,
                )),
                _ => menu,
            };
            let label = match item {
                // There is nothing to change in these.
                Item::KnownHost(_) | Item::Log(_) => Msg::Open,
                _ => Msg::Edit,
            };
            let this = this.clone();
            menu = menu.item(
                PopupMenuItem::new(t(label, cx))
                    .icon(IconName::Pencil)
                    .on_click(move |_, _, cx| {
                        let _ = this.update(cx, |this, cx| this.open(item, cx));
                    }),
            );
        }
        if matches!(chosen.as_slice(), [Item::Snippet(_)])
            || (!chosen.is_empty()
                && chosen
                    .iter()
                    .all(|i| matches!(i, Item::Host(_) | Item::Group(_))))
        {
            let label = if matches!(chosen[0], Item::Snippet(_)) {
                Msg::RunHosts
            } else {
                Msg::PickSnippet
            };
            let selection = chosen.clone();
            let explorer = this.clone();
            menu = menu.item(
                PopupMenuItem::new(t(label, cx))
                    .icon(IconName::Server)
                    .on_click(move |_, _, cx| {
                        let _ = explorer
                            .update(cx, |_, cx| cx.emit(ExplorerEvent::Batch(selection.clone())));
                    }),
            );
        }
        let [here, synced] = Self::places(&chosen, cx);
        // A chosen group counts as a whole, also for what comes into it later.
        let ids: Vec<Uuid> = chosen.iter().filter_map(place).collect();
        if !here.is_empty() {
            let ids = ids.clone();
            menu = menu.item(
                PopupMenuItem::new(t(Msg::SyncShare, cx))
                    .icon(IconName::RefreshCw)
                    .on_click(move |_, _, cx| {
                        sync(cx).update(cx, |sync, cx| sync.share(ids.clone(), cx));
                    }),
            );
        }
        if !synced.is_empty() {
            menu = menu.item(
                PopupMenuItem::new(t(Msg::SyncHere, cx))
                    .icon(IconName::CloudOff)
                    .on_click(move |_, window, cx| {
                        let ids = ids.clone();
                        ask(
                            Msg::SyncHereQuestion,
                            Msg::SyncHereHint,
                            move |_, cx| {
                                let ids = ids.clone();
                                sync(cx).update(cx, |sync, cx| sync.keep_here(ids, cx));
                            },
                            window,
                            cx,
                        );
                    }),
            );
        }
        if !chosen.is_empty() {
            menu = menu.separator().item(delete(Msg::Delete, false));
            if chosen.iter().any(|item| matches!(item, Item::Group(_))) {
                menu = menu.item(delete(Msg::DeleteGroupContent, true));
            }
            menu = menu.separator();
        }
        for &new in item.map_or(self.section, |_| Section::Hosts).creates() {
            let this = this.clone();
            menu = menu.item(
                PopupMenuItem::new(t(new.title(), cx))
                    .icon(new.icon())
                    .on_click(move |_, _, cx| {
                        let _ = this.update(cx, |this, cx| {
                            if item.is_some() {
                                this.select(item, cx);
                            }
                            cx.emit(ExplorerEvent::New(new));
                        });
                    }),
            );
        }
        if item.is_some() {
            return menu;
        }
        let this = this.clone();
        menu.item(
            PopupMenuItem::new(t(Msg::SelectAll, cx)).on_click(move |_, window, cx| {
                let _ = this.update(cx, |this, cx| {
                    this.focus.focus(window, cx);
                    this.select_all(cx);
                });
            }),
        )
    }

    /// Shown while several entries are selected.
    fn render_selection(&self, count: usize, cx: &mut Context<Self>) -> impl IntoElement {
        let text = i18n(cx).text_with(Msg::Selected, "count", count);
        h_flex()
            .flex_shrink_0()
            .px_3()
            .py_2()
            .justify_between()
            .border_t_1()
            .border_color(cx.theme().border)
            .child(div().text_sm().child(text))
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        Button::new("clear-selection")
                            .ghost()
                            .small()
                            .label(t(Msg::Cancel, cx))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.selected = this.shown.into_iter().collect();
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("delete-selected")
                            .danger()
                            .small()
                            .icon(IconName::Trash)
                            .label(t(Msg::Delete, cx))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.delete(false, window, cx);
                            })),
                    ),
            )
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
                let selected = self.selected.contains(&item);
                let account = sync(cx).read(cx).status.as_ref();
                let is_here = account
                    .zip(place(&item))
                    .is_some_and(|(account, id)| account.here.contains(&id));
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
                    .test_support()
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
                    .child(
                        match item {
                            Item::Host(id) => data(cx).systems.get(&id).copied(),
                            _ => None,
                        }
                        .map_or_else(
                            || {
                                Icon::new(icon)
                                    .small()
                                    .text_color(icon_color)
                                    .into_any_element()
                            },
                            |system| {
                                let (name, path) = crate::assets::system_icon(system);
                                div()
                                    .id((path, index))
                                    .test_support()
                                    .flex_shrink_0()
                                    .tooltip(move |window, cx| Tooltip::new(name).build(window, cx))
                                    .child(
                                        Icon::default().path(path).small().text_color(icon_color),
                                    )
                                    .into_any_element()
                            },
                        ),
                    )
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
                    .when(is_here, |this| {
                        this.child(
                            div()
                                .id(("here", index))
                                .test_support()
                                .flex_shrink_0()
                                .tooltip(|window, cx| {
                                    Tooltip::new(t(Msg::SyncHere, cx)).build(window, cx)
                                })
                                .child(Icon::new(IconName::CloudOff).xsmall().text_color(muted)),
                        )
                    })
                    .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                        this.focus.focus(window, cx);
                        this.on_click(item, event, cx);
                    }))
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, _, window, cx| {
                            this.focus.focus(window, cx);
                            if !this.selected.contains(&item) {
                                this.selected = HashSet::from([item]);
                                this.anchor = Some(item);
                                cx.notify();
                            }
                        }),
                    );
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
            let this = cx.weak_entity();
            div()
                .id("explorer")
                .test_support()
                .flex_1()
                .min_h_0()
                .w_full()
                .track_focus(&self.focus)
                .on_key_down(cx.listener(Self::on_key))
                .child(uniform_list("rows", self.rows.len(), rows).size_full())
                .context_menu(move |menu, _, cx| match this.upgrade() {
                    Some(explorer) => explorer.read(cx).menu(None, menu, &this, cx),
                    None => menu,
                })
                .into_any_element()
        };
        let count = self.chosen().len();
        let selection = (count > 1).then(|| self.render_selection(count, cx).into_any_element());
        let theme = cx.theme();
        v_flex()
            .size_full()
            .bg(theme.sidebar)
            .text_color(theme.sidebar_foreground)
            .child(self.render_header(cx))
            .child(list)
            .children(selection)
    }
}

/// Of an entry that can stay on this computer on its own. A forward or a host key follows
/// its host.
fn place(item: &Item) -> Option<Uuid> {
    match item {
        Item::Host(id) => Some(id.uuid()),
        Item::Group(id) => Some(id.uuid()),
        Item::Identity(id) => Some(id.uuid()),
        Item::Key(id) => Some(id.uuid()),
        Item::Snippet(id) => Some(id.uuid()),
        Item::Proxy(id) => Some(id.uuid()),
        Item::KnownHost(_) | Item::Forward(_) | Item::Log(_) | Item::Template(_) => None,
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

pub fn matches_host(host: &termirust_vault::Host, path: &str, search: &str) -> bool {
    let text = [
        host.label.as_str(),
        &host.address,
        path,
        &host.tags.join(" "),
    ]
    .join(" ")
    .to_lowercase();
    search.split_whitespace().all(|word| text.contains(word))
}
fn found_hosts(data: &Data, search: &str) -> Vec<Row> {
    data.hosts
        .iter()
        .filter_map(|host| {
            let path = data.group_path(host.group);
            matches_host(host, &path, search).then(|| row(Item::Host(host.id), host.name(), path))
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
