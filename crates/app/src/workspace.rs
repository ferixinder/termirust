//! The main window: a rail of sections, the side panel, and next to it either a terminal
//! or the page of the selected entry.

pub(crate) mod batch;
mod home;
use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::command::{Command, CommandItem, CommandState};
use gpui::component::notification::Notification;
use gpui::component::resizable::{h_resizable, resizable_panel};
use gpui::component::{
    ActiveTheme as _, Icon, Selectable as _, Sizable as _, TitleBar, WindowExt as _, h_flex, v_flex,
};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use home::Home;
use termirust_i18n::Msg;
use termirust_vault::{HostId, SnippetId, TemplateId, TemplateTab};

use crate::browser::DragLabel;
use crate::credential_editors::{IdentityEditor, KeyEditor, KnownHostView, SnippetEditor};
use crate::editor::{Editor, EditorEvent, Item, vault_error};
use crate::explorer::{Explorer, ExplorerEvent, New, Section};
use crate::files_view::FilesView;
use crate::host_editor::HostEditor;
use crate::i18n::{i18n, t};
use crate::imports;
use crate::layout::{Node, Side};
use crate::network_editors::{ForwardEditor, ProxyEditor};
use crate::pane::{Pane, PaneEvent, Source};
use crate::recording::{self, LogView};
use crate::settings::settings;
use crate::settings_page::{SettingsEvent, SettingsPage};
use crate::setup::{Done, Setup};
use crate::shortcuts_page::ShortcutsPage;
use crate::store::{State, data, store};
use crate::sync;
use crate::templates::{self, ResolvedTab, TemplateEditor};
use crate::terminal_view::Typed;
use crate::theme;
use crate::tunnels::tunnels;
use crate::unlock::Unlock;
use crate::updates::{announce, updates};

actions!(
    workspace,
    [
        NewTerminal,
        CloseTab,
        OpenPalette,
        TogglePanel,
        OpenSettings,
        SplitRight,
        SplitDown,
        NextPane,
        ToggleBroadcast
    ]
);

pub(crate) const CONTEXT: &str = "Workspace";

struct Tab {
    id: usize,
    content: Content,
}

enum Content {
    Terminals(Terminals),
    Files(Entity<FilesView>),
    Batch(Entity<batch::Results>),
}

/// One or more terminals next to each other.
struct Terminals {
    root: Node<Entity<Pane>>,
    focused: Entity<Pane>,
    /// Whether everything typed goes to all terminals.
    broadcast: bool,
}

/// A tab with terminals that is dragged next to those of another one.
struct DraggedTab(usize);

impl Tab {
    fn terminals(&self) -> Option<&Terminals> {
        match &self.content {
            Content::Terminals(terminals) => Some(terminals),
            Content::Files(_) | Content::Batch(_) => None,
        }
    }

    fn terminals_mut(&mut self) -> Option<&mut Terminals> {
        match &mut self.content {
            Content::Terminals(terminals) => Some(terminals),
            Content::Files(_) | Content::Batch(_) => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DetailKind {
    Editor,
    Settings,
    Shortcuts,
}

/// The page of the selected entry.
struct Detail {
    view: AnyView,
    kind: DetailKind,
    _events: Option<Subscription>,
}

/// An entry of the command palette.
#[derive(Clone, Copy)]
enum Choice {
    Home,
    Find,
    Connect(HostId),
    Run(SnippetId),
    OpenTemplate(TemplateId),
    SaveTemplate,
    New(New),
    Terminal,
    Files,
    Break,
    Shortcuts,
    Settings,
    Import,
    Lock,
}

pub struct Workspace {
    home: Home,
    explorer: Entity<Explorer>,
    panel_visible: bool,
    /// The same on the home page, which already shows the hosts.
    home_panel: bool,
    detail: Option<Detail>,
    tabs: Vec<Tab>,
    /// The tab in front, or `None` for the detail page.
    active: Option<usize>,
    /// The tab that was in front most recently.
    last: Option<usize>,
    /// Never used twice, so that nothing remembers the size of something else.
    next_id: usize,
    /// Shown instead of everything else while the vault is not open.
    unlock: Option<Entity<Unlock>>,
    /// Until the first start is finished.
    setup: Option<Entity<Setup>>,
    importing: bool,
    /// The terminal below a dragged tab, and the side where the tab would go.
    drop_target: Option<(Entity<Pane>, Side)>,
    focus: FocusHandle,
    _subscriptions: [Subscription; 6],
}

impl Workspace {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let explorer = cx.new(|cx| Explorer::new(window, cx));
        let home = Home::new(window, cx);
        let subscriptions = [
            cx.subscribe_in(&home.search, window, Self::home_input),
            window.observe_window_appearance(|_, cx| theme::apply(cx)),
            cx.observe_in(&store(cx), window, |this, _, window, cx| {
                this.on_store(window, cx);
            }),
            cx.observe_in(&updates(cx), window, |_, _, window, cx| {
                announce(window, cx);
            }),
            cx.observe_in(&sync::sync(cx), window, {
                let mut told = 0;
                move |_, _, window, cx| sync::announce(&mut told, window, cx)
            }),
            cx.subscribe_in(&explorer, window, |this, _, event, window, cx| {
                this.on_explorer(event, window, cx);
            }),
        ];
        let mut this = Self {
            home,
            explorer,
            panel_visible: true,
            home_panel: false,
            detail: None,
            tabs: Vec::new(),
            active: None,
            last: None,
            next_id: 0,
            unlock: Some(cx.new(|cx| Unlock::new(window, cx))),
            setup: None,
            importing: false,
            drop_target: None,
            focus,
            _subscriptions: subscriptions,
        };
        this.on_store(window, cx);
        // The answer can come before there is a window to show it.
        cx.defer_in(window, |_, window, cx| announce(window, cx));
        this
    }

    fn show_setup(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let setup = cx.new(|cx| Setup::new(window, cx));
        cx.subscribe_in(&setup, window, |this, _, _: &Done, window, cx| {
            this.setup = None;
            this.activate(this.active, window, cx);
            cx.notify();
        })
        .detach();
        self.setup = Some(setup);
        cx.notify();
    }

    /// Whether another page hides the tabs, so that nothing behind it may react.
    fn is_covered(&self) -> bool {
        self.unlock.is_some() || self.setup.is_some()
    }

    fn on_store(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.home.rebuild(cx);
        cx.notify();
        let open = matches!(store(cx).read(cx).state, State::Open(_));
        if open == self.unlock.is_none() {
            return;
        }
        if open {
            self.unlock = None;
            if settings(cx).setup_pending {
                self.show_setup(window, cx);
            } else {
                self.activate(self.active, window, cx);
            }
        } else {
            // Pages hold decrypted secrets.
            self.home
                .search
                .update(cx, |search, cx| search.set_value("", window, cx));
            self.detail = None;
            self.setup = None;
            self.explorer
                .update(cx, |explorer, cx| explorer.select(None, cx));
            let ids: Vec<_> = self
                .tabs
                .iter()
                .filter(|tab| matches!(tab.content, Content::Batch(_)))
                .map(|t| t.id)
                .collect();
            for id in ids {
                self.close_tab(id, window, cx);
            }
            window.close_all_dialogs(cx);
            self.unlock = Some(cx.new(|cx| Unlock::new(window, cx)));
            cx.notify();
        }
    }

    fn on_explorer(&mut self, event: &ExplorerEvent, window: &mut Window, cx: &mut Context<Self>) {
        match *event {
            ExplorerEvent::Install(item) => {
                if let Item::Key(id) = item
                    && let Some(key) = data(cx).key(id).cloned()
                {
                    let editor = cx.new(|cx| {
                        let mut editor = KeyEditor::new(Some(key), window, cx);
                        editor.install(window, cx);
                        editor
                    });
                    self.show_editor(editor, window, cx);
                }
            }
            ExplorerEvent::Open(item) => self.open(item, window, cx),
            ExplorerEvent::Connect(host) => self.connect(host, window, cx),
            ExplorerEvent::Files(host) => self.open_files(Some(host), window, cx),
            ExplorerEvent::Deleted => {
                let is_editor = |detail: &Detail| matches!(detail.kind, DetailKind::Editor);
                self.detail = self.detail.take().filter(|detail| !is_editor(detail));
                cx.notify();
            }
            ExplorerEvent::Batch(ref items) => self.batch(items, window, cx),
            ExplorerEvent::Run(snippet) => self.run_snippet(snippet, window, cx),
            ExplorerEvent::OpenTemplate(template) => self.open_template(template, window, cx),
            ExplorerEvent::Toggle(forward) => {
                tunnels(cx).update(cx, |tunnels, cx| tunnels.toggle(forward, window, cx));
            }
            ExplorerEvent::New(new) => self.create(new, window, cx),
            ExplorerEvent::ImportTermius => self.import(imports::Source::Termius, window, cx),
        }
    }

    pub fn open(&mut self, item: Item, window: &mut Window, cx: &mut Context<Self>) {
        fn find<T: Clone>(list: &[T], matches: impl Fn(&T) -> bool) -> Option<T> {
            list.iter().find(|entry| matches(entry)).cloned()
        }
        // The entry can have been deleted since the click.
        let all = data(cx);
        match item {
            Item::Host(id) => {
                if let Some(host) = find(&all.hosts, |h| h.id == id) {
                    let editor = cx.new(|cx| HostEditor::host(host, window, cx));
                    self.show_editor(editor, window, cx);
                }
            }
            Item::Group(id) => {
                if let Some(group) = find(&all.groups, |g| g.id == id) {
                    let editor = cx.new(|cx| HostEditor::group(group, window, cx));
                    self.show_editor(editor, window, cx);
                }
            }
            Item::Identity(id) => {
                if let Some(identity) = find(&all.identities, |i| i.id == id) {
                    let editor = cx.new(|cx| IdentityEditor::new(Some(identity), window, cx));
                    self.show_editor(editor, window, cx);
                }
            }
            Item::Key(id) => {
                if let Some(key) = find(&all.keys, |k| k.id == id) {
                    let editor = cx.new(|cx| KeyEditor::new(Some(key), window, cx));
                    self.show_editor(editor, window, cx);
                }
            }
            Item::Snippet(id) => {
                if let Some(snippet) = find(&all.snippets, |s| s.id == id) {
                    let editor = cx.new(|cx| SnippetEditor::new(Some(snippet), window, cx));
                    self.show_editor(editor, window, cx);
                }
            }
            Item::Forward(id) => {
                if let Some(forward) = find(&all.forwards, |f| f.id == id) {
                    let editor = cx.new(|cx| ForwardEditor::new(Some(forward), None, window, cx));
                    self.show_editor(editor, window, cx);
                }
            }
            Item::Proxy(id) => {
                if let Some(proxy) = find(&all.proxies, |p| p.id == id) {
                    let editor = cx.new(|cx| ProxyEditor::new(Some(proxy), window, cx));
                    self.show_editor(editor, window, cx);
                }
            }
            Item::Log(id) => {
                if let Some(log) = recording::find(id, cx) {
                    let view = cx.new(|cx| LogView::new(log, window, cx));
                    self.show_editor(view, window, cx);
                }
            }
            Item::KnownHost(id) => {
                if let Some(known) = find(&all.known_hosts, |k| k.id == id) {
                    let view = cx.new(|_| KnownHostView::new(known));
                    self.show_editor(view, window, cx);
                }
            }
            Item::Template(id) => {
                if let Some(template) = find(&all.templates, |t| t.id == id) {
                    let editor =
                        cx.new(|cx| TemplateEditor::new(Some(template), Vec::new(), window, cx));
                    self.show_editor(editor, window, cx);
                }
            }
        }
    }

    pub(crate) fn create(&mut self, new: New, window: &mut Window, cx: &mut Context<Self>) {
        if new == New::Template {
            return self.save_template(window, cx);
        }
        let group = self.explorer.read(cx).current_group(cx);
        self.explorer
            .update(cx, |explorer, cx| explorer.select(None, cx));
        match new {
            New::Host => {
                let editor = cx.new(|cx| HostEditor::new_host(group, window, cx));
                self.show_editor(editor, window, cx);
            }
            New::Group => {
                let editor = cx.new(|cx| HostEditor::new_group(group, window, cx));
                self.show_editor(editor, window, cx);
            }
            New::Identity => {
                let editor = cx.new(|cx| IdentityEditor::new(None, window, cx));
                self.show_editor(editor, window, cx);
            }
            New::Key | New::Generate => {
                let editor = cx.new(|cx| {
                    let mut editor = KeyEditor::new(None, window, cx);
                    editor.generate = new == New::Generate;
                    editor
                });
                self.show_editor(editor, window, cx);
            }
            New::Snippet => {
                let editor = cx.new(|cx| SnippetEditor::new(None, window, cx));
                self.show_editor(editor, window, cx);
            }
            New::Template => {}
            New::Forward => {
                let editor = cx.new(|cx| ForwardEditor::new(None, None, window, cx));
                self.show_editor(editor, window, cx);
            }
            New::Proxy => {
                let editor = cx.new(|cx| ProxyEditor::new(None, window, cx));
                self.show_editor(editor, window, cx);
            }
        }
    }

    fn show_editor<E: Editor>(
        &mut self,
        editor: Entity<E>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let id = editor.entity_id();
        let events = cx.subscribe_in(&editor, window, move |this, _, event, window, cx| {
            match *event {
                EditorEvent::Saved(item) => {
                    this.explorer
                        .update(cx, |explorer, cx| explorer.select(Some(item), cx));
                    window.push_notification(Notification::success(t(Msg::Saved, cx)), cx);
                }
                EditorEvent::Closed => {
                    let shown = |d: &Detail| d.view.entity_id() == id;
                    if this.detail.as_ref().is_some_and(shown) {
                        this.detail = None;
                    }
                }
                EditorEvent::Connect(host) => this.connect(host, window, cx),
                EditorEvent::Files(host) => this.open_files(Some(host), window, cx),
                EditorEvent::Batch(id) => this.batch(&[Item::Snippet(id)], window, cx),
                EditorEvent::Run(snippet) => this.run_snippet(snippet, window, cx),
                EditorEvent::OpenTemplate(template) => this.open_template(template, window, cx),
            }
            cx.notify();
        });
        self.detail = Some(Detail {
            view: editor.into(),
            kind: DetailKind::Editor,
            _events: Some(events),
        });
        self.active = None;
        cx.notify();
    }

    fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_covered() {
            return;
        }
        let page = cx.new(|cx| SettingsPage::new(window, cx));
        let events = cx.subscribe_in(&page, window, |this, _, event, window, cx| match event {
            SettingsEvent::Import(source) => this.import(*source, window, cx),
            SettingsEvent::Shortcuts => this.open_shortcuts(window, cx),
        });
        self.explorer
            .update(cx, |explorer, cx| explorer.select(None, cx));
        self.detail = Some(Detail {
            view: page.into(),
            kind: DetailKind::Settings,
            _events: Some(events),
        });
        self.active = None;
        cx.notify();
    }

    pub fn open_shortcuts(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_covered() {
            return;
        }
        let page = cx.new(|cx| ShortcutsPage::new(window, cx));
        self.explorer
            .update(cx, |explorer, cx| explorer.select(None, cx));
        self.detail = Some(Detail {
            view: page.into(),
            kind: DetailKind::Shortcuts,
            _events: None,
        });
        self.active = None;
        cx.notify();
    }

    fn capture_tabs(&self, cx: &App) -> Vec<TemplateTab> {
        self.tabs
            .iter()
            .filter_map(|tab| {
                Some(match &tab.content {
                    Content::Batch(_) => return None,
                    Content::Terminals(terminals) => {
                        TemplateTab::Terminals(templates::capture_node(&terminals.root, &|pane| {
                            pane.read(cx).source()
                        }))
                    }
                    Content::Files(files) => TemplateTab::Files {
                        host: files.read(cx).host(cx),
                    },
                })
            })
            .collect()
    }

    pub fn save_template(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_covered() {
            return;
        }
        let captured = self.capture_tabs(cx);
        if captured.is_empty() {
            window.push_notification(Notification::info(t(Msg::TemplateNoTabs, cx)), cx);
            return;
        }
        if templates::is_too_large(&captured) {
            window.push_notification(Notification::warning(t(Msg::TemplateTooLarge, cx)), cx);
            return;
        }
        self.explorer
            .update(cx, |explorer, cx| explorer.select(None, cx));
        let editor = cx.new(|cx| TemplateEditor::new(None, captured, window, cx));
        self.show_editor(editor, window, cx);
    }

    pub fn open_template(&mut self, id: TemplateId, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_covered() {
            return;
        }
        let Some(template) = data(cx).template(id).cloned() else {
            return;
        };
        if templates::is_too_large(&template.tabs) {
            window.push_notification(Notification::warning(t(Msg::TemplateTooLarge, cx)), cx);
            return;
        }
        let resolved = {
            let current = data(cx);
            let mut next_id = self.next_id;
            let resolved = templates::resolve_template(
                &template,
                |host_id| current.host(host_id).is_some(),
                &mut || {
                    next_id += 1;
                    next_id
                },
            );
            self.next_id = next_id;
            resolved
        };

        let mut first_tab = None;
        for tab in resolved.tabs {
            let content = match tab {
                ResolvedTab::Terminals(sources) => {
                    let root = self.spawn_node(&sources, window, cx);
                    let focused = root.leaves()[0].clone();
                    Content::Terminals(Terminals {
                        root,
                        focused,
                        broadcast: false,
                    })
                }
                ResolvedTab::Files(host) => {
                    let files = cx.new(|cx| FilesView::new(host.map(Source::Host), window, cx));
                    cx.observe(&files, |_, _, cx| cx.notify()).detach();
                    Content::Files(files)
                }
            };
            let tab_id = self.new_id();
            first_tab.get_or_insert(tab_id);
            self.tabs.push(Tab {
                id: tab_id,
                content,
            });
        }
        if let Some(tab_id) = first_tab {
            self.activate(Some(tab_id), window, cx);
        } else if resolved.skipped_hosts > 0 {
            let msg = i18n(cx).text_with(Msg::TemplateAllMissing, "count", resolved.skipped_hosts);
            window.push_notification(Notification::warning(msg).autohide(false), cx);
            return;
        } else {
            window.push_notification(Notification::info(t(Msg::TemplateEmpty, cx)), cx);
            return;
        }
        if resolved.skipped_hosts > 0 {
            let msg =
                i18n(cx).text_with(Msg::TemplateSkippedHosts, "count", resolved.skipped_hosts);
            window.push_notification(Notification::warning(msg).autohide(false), cx);
        }
    }

    fn spawn_node(
        &self,
        node: &Node<Source>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Node<Entity<Pane>> {
        match node {
            Node::Leaf(source) => Node::Leaf(self.new_pane(*source, window, cx)),
            Node::Split { id, axis, children } => Node::Split {
                id: *id,
                axis: *axis,
                children: children
                    .iter()
                    .map(|child| self.spawn_node(child, window, cx))
                    .collect(),
            },
        }
    }

    fn at_home(&self) -> bool {
        self.active.is_none() && self.detail.is_none()
    }

    fn panel(&mut self) -> &mut bool {
        if self.at_home() {
            &mut self.home_panel
        } else {
            &mut self.panel_visible
        }
    }

    pub(crate) fn panel_shown(&self) -> bool {
        if self.at_home() {
            self.home_panel
        } else {
            self.panel_visible
        }
    }

    fn show_section(&mut self, section: Section, window: &mut Window, cx: &mut Context<Self>) {
        // A second click on the open section hides the panel.
        let current = self.explorer.read(cx).section() == section;
        let panel = self.panel();
        *panel = !(*panel && current);
        if !current {
            self.explorer
                .update(cx, |explorer, cx| explorer.show(section, window, cx));
        }
        cx.notify();
    }

    pub fn connect(&mut self, host: HostId, window: &mut Window, cx: &mut Context<Self>) {
        self.add_tab(Source::Host(host), window, cx);
    }

    fn import(&mut self, source: imports::Source, window: &mut Window, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.importing, true) {
            return;
        }
        let imported = imports::start(source, window, cx);
        cx.spawn_in(window, async move |this, cx| {
            let result = imported.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.importing = false;
                if !this.is_covered()
                    && let Some(result) = result
                {
                    window.push_notification(imports::notification(result, cx).autohide(false), cx);
                }
            });
        })
        .detach();
    }

    fn open_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_covered() || window.has_active_dialog(cx) {
            return;
        }
        let mut entries: Vec<_> = data(cx)
            .hosts
            .iter()
            .map(|host| {
                let item = CommandItem::new()
                    .label(host.name().to_owned())
                    .icon(IconName::Server)
                    .keywords([host.address.clone(), host.tags.join(" ")]);
                (item, Choice::Connect(host.id))
            })
            .collect();
        let command = |msg, icon| CommandItem::new().label(t(msg, cx)).icon(icon);
        entries.push((command(Msg::Home, IconName::House), Choice::Home));
        entries.push((
            command(Msg::TabNewTerminal, IconName::SquareTerminal),
            Choice::Terminal,
        ));
        entries.push((command(Msg::Files, IconName::FolderTree), Choice::Files));
        let pane = self.active_tab().and_then(Tab::terminals);
        if pane.is_some_and(|p| p.focused.read(cx).terminal().is_some()) {
            entries.push((command(Msg::FindTerminal, IconName::Search), Choice::Find));
        }
        if pane.is_some_and(|terminals| terminals.focused.read(cx).can_break()) {
            entries.push((command(Msg::SendBreak, IconName::Cable), Choice::Break));
        }
        for snippet in data(cx).snippets.iter() {
            let item = CommandItem::new()
                .label(snippet.label.clone())
                .icon(IconName::Braces)
                .keywords([snippet.package.clone()]);
            entries.push((item, Choice::Run(snippet.id)));
        }
        for template in &data(cx).templates {
            let item = CommandItem::new()
                .label(template.label.clone())
                .icon(IconName::LayoutTemplate);
            entries.push((item, Choice::OpenTemplate(template.id)));
        }
        if !self.tabs.is_empty() {
            entries.push((
                command(Msg::TemplateSave, IconName::BookmarkPlus),
                Choice::SaveTemplate,
            ));
        }
        for new in New::ALL.into_iter().filter(|&n| n != New::Template) {
            entries.push((command(new.title(), new.icon()), Choice::New(new)));
        }
        entries.push((
            command(Msg::Shortcuts, IconName::Keyboard),
            Choice::Shortcuts,
        ));
        entries.push((
            command(Msg::NavSettings, IconName::Settings),
            Choice::Settings,
        ));
        entries.push((
            command(Msg::ImportTermius, IconName::Download),
            Choice::Import,
        ));
        if data(cx).has_password {
            entries.push((command(Msg::Lock, IconName::LockKeyhole), Choice::Lock));
        }
        let (items, choices): (Vec<_>, Vec<_>) = entries.into_iter().unzip();

        let state = cx.new(|cx| CommandState::new(window, cx));
        let workspace = cx.weak_entity();
        let choices = std::rc::Rc::new(choices);
        window.open_dialog(cx, {
            let state = state.clone();
            move |dialog, _, cx| {
                let (workspace, choices) = (workspace.clone(), choices.clone());
                dialog.close_button(false).p_0().w(px(560.)).child(
                    Command::new(&state)
                        .items(items.clone())
                        .bordered(false)
                        .placeholder(t(Msg::PalettePlaceholder, cx))
                        .empty(|_, _, cx| div().p_4().text_sm().child(t(Msg::SearchEmpty, cx)))
                        .on_confirm(move |index, window, cx| {
                            window.close_dialog(cx);
                            let Some(&choice) = choices.get(index.row) else {
                                return;
                            };
                            let _ = workspace.update(cx, |this, cx| this.run(choice, window, cx));
                        }),
                )
            }
        });
        state.read(cx).focus_handle(cx).focus(window, cx);
    }

    fn run(&mut self, choice: Choice, window: &mut Window, cx: &mut Context<Self>) {
        match choice {
            Choice::Home => self.show_home(window, cx),
            Choice::Connect(host) => self.connect(host, window, cx),
            Choice::Run(snippet) => self.run_snippet(snippet, window, cx),
            Choice::OpenTemplate(template) => self.open_template(template, window, cx),
            Choice::SaveTemplate => self.save_template(window, cx),
            Choice::New(new) => self.create(new, window, cx),
            Choice::Terminal => self.new_terminal(window, cx),
            Choice::Files => self.open_files(None, window, cx),
            Choice::Find => {
                if let Some(v) = self
                    .active_terminals()
                    .and_then(|p| p.focused.read(cx).terminal().cloned())
                {
                    v.update(cx, |v, cx| v.find(window, cx));
                }
            }
            Choice::Break => {
                if let Some(terminals) = self.active_terminals() {
                    let pane = terminals.focused.clone();
                    pane.update(cx, |pane, cx| pane.send_break(window, cx));
                }
            }
            Choice::Shortcuts => self.open_shortcuts(window, cx),
            Choice::Settings => self.open_settings(window, cx),
            Choice::Import => self.import(imports::Source::Termius, window, cx),
            Choice::Lock => {
                let locked = store(cx).update(cx, |store, cx| store.lock(cx));
                cx.spawn_in(window, async move |_, cx| {
                    if let Err(err) = locked.await {
                        let _ = cx.update(|window, cx| {
                            let note = Notification::error(vault_error(&err, cx));
                            window.push_notification(note, cx);
                        });
                    }
                })
                .detach();
            }
        }
    }

    fn new_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.add_tab(Source::Local, window, cx);
    }

    fn add_tab(&mut self, source: Source, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_covered() {
            return;
        }
        let pane = self.new_pane(source, window, cx);
        let terminals = Terminals {
            root: Node::Leaf(pane.clone()),
            focused: pane,
            broadcast: false,
        };
        self.push_tab(Content::Terminals(terminals), window, cx);
    }

    /// Shows this computer next to a host, or next to nothing yet.
    pub fn open_files(
        &mut self,
        host: Option<HostId>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_covered() {
            return;
        }
        let files = cx.new(|cx| FilesView::new(host.map(Source::Host), window, cx));
        cx.observe(&files, |_, _, cx| cx.notify()).detach();
        self.push_tab(Content::Files(files), window, cx);
    }

    fn push_tab(&mut self, content: Content, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.new_id();
        self.tabs.push(Tab { id, content });
        self.activate(Some(id), window, cx);
    }

    fn new_id(&mut self) -> usize {
        self.next_id += 1;
        self.next_id
    }

    fn new_pane(
        &self,
        source: Source,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<Pane> {
        let pane = cx.new(|cx| Pane::new(source, window, cx));
        cx.subscribe_in(&pane, window, |this, pane, event, window, cx| match event {
            PaneEvent::Changed => cx.notify(),
            PaneEvent::Typed(typed) => this.on_typed(pane, typed, cx),
            PaneEvent::Closed => this.close_pane(pane, window, cx),
            PaneEvent::Focused => this.on_pane_focus(pane, cx),
        })
        .detach();
        pane
    }

    fn on_typed(&mut self, from: &Entity<Pane>, typed: &Typed, cx: &mut Context<Self>) {
        let terminals = self.tabs.iter().filter_map(Tab::terminals);
        let leaves = terminals.filter(|t| t.broadcast).map(|t| t.root.leaves());
        let Some(panes) = leaves.into_iter().find(|panes| panes.contains(from)) else {
            return;
        };
        for pane in panes.iter().filter(|pane| *pane != from) {
            pane.update(cx, |pane, cx| pane.receive(typed, cx));
        }
    }

    /// Splitting, closing and snippets must act on the pane that also gets the keys.
    fn on_pane_focus(&mut self, pane: &Entity<Pane>, cx: &mut Context<Self>) {
        let mut terminals = self.tabs.iter_mut().filter_map(Tab::terminals_mut);
        if let Some(terminals) = terminals.find(|t| t.root.leaves().contains(pane))
            && terminals.focused != *pane
        {
            terminals.focused = pane.clone();
            cx.notify();
        }
    }

    fn active_terminals(&mut self) -> Option<&mut Terminals> {
        let id = self.active?;
        let tab = self.tabs.iter_mut().find(|tab| tab.id == id)?;
        tab.terminals_mut()
    }

    fn split(&mut self, side: Side, window: &mut Window, cx: &mut Context<Self>) {
        let Some(terminals) = self.active_terminals() else {
            return;
        };
        let source = terminals.focused.read(cx).source();
        let pane = self.new_pane(source, window, cx);
        let split_id = self.new_id();
        if let Some(terminals) = self.active_terminals() {
            let focused = &terminals.focused;
            let new = Node::Leaf(pane.clone());
            terminals.root.split(focused, new, side, split_id);
            terminals.focused = pane;
        }
        self.activate(self.active, window, cx);
    }

    /// Moves the terminals of a tab next to one of another tab, or to the one used last.
    fn merge_tab(
        &mut self,
        from: usize,
        to: usize,
        at: Option<(Entity<Pane>, Side)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let index = |id| self.tabs.iter().position(|tab| tab.id == id);
        let (Some(source), Some(target)) = (index(from), index(to)) else {
            return;
        };
        if source == target || self.tabs[source].terminals().is_none() {
            return;
        }
        let Some(terminals) = self.tabs[target].terminals() else {
            return;
        };
        let (at, side) = at.unwrap_or_else(|| (terminals.focused.clone(), Side::Right));
        if !terminals.root.leaves().contains(&at) {
            return;
        }
        let split_id = self.new_id();
        let Content::Terminals(moved) = self.tabs.remove(source).content else {
            return;
        };
        let tab = self.tabs.iter_mut().find(|tab| tab.id == to);
        if let Some(terminals) = tab.and_then(Tab::terminals_mut) {
            terminals.root.split(&at, moved.root, side, split_id);
            terminals.focused = moved.focused;
            // What is typed must not reach a host that was not there when this was turned on.
            terminals.broadcast = false;
        }
        self.activate(Some(to), window, cx);
    }

    /// Gives the terminal in use a tab of its own again.
    fn detach_pane(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let split_id = self.new_id();
        let Some(terminals) = self.active_terminals() else {
            return;
        };
        let pane = terminals.focused.clone();
        let Some(root) = terminals.root.clone().without(&pane, split_id) else {
            return;
        };
        let panes = root.leaves();
        terminals.root = root;
        terminals.focused = panes[0].clone();
        terminals.broadcast &= panes.len() > 1;
        let terminals = Terminals {
            root: Node::Leaf(pane.clone()),
            focused: pane,
            broadcast: false,
        };
        self.push_tab(Content::Terminals(terminals), window, cx);
    }

    fn focus_next_pane(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(terminals) = self.active_terminals() else {
            return;
        };
        let panes = terminals.root.leaves();
        let index = panes.iter().position(|pane| *pane == terminals.focused);
        let next = index.map_or(0, |index| (index + 1) % panes.len());
        terminals.focused = panes[next].clone();
        self.activate(self.active, window, cx);
    }

    fn toggle_broadcast(&mut self, cx: &mut Context<Self>) {
        if let Some(terminals) = self.active_terminals() {
            // Meaningless, and surprising after the next split.
            let is_split = matches!(terminals.root, Node::Split { .. });
            terminals.broadcast = !terminals.broadcast && is_split;
            cx.notify();
        }
    }

    /// Runs a snippet in the terminal that was used last and shows it.
    pub(crate) fn run_snippet(
        &mut self,
        id: SnippetId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let script = data(cx).snippet(id).map(|snippet| snippet.script.clone());
        let last = self.last.and_then(|id| {
            let tab = self.tabs.iter().find(|tab| tab.id == id)?;
            Some((id, tab.terminals()?.focused.clone()))
        });
        let (Some(script), Some((id, pane))) = (script, last) else {
            window.push_notification(Notification::info(t(Msg::RunNoTerminal, cx)), cx);
            return;
        };
        let workspace = cx.weak_entity();
        crate::variables::Script::parse(&script).prompt(
            None,
            window,
            cx,
            move |command, window, cx| {
                window.defer(cx, move |window, cx| {
                    let _ = workspace.update(cx, |this, cx| {
                        if this.is_covered() {
                            return;
                        }
                        if pane.update(cx, |pane, cx| pane.run_script(&command, cx)) {
                            this.activate(Some(id), window, cx)
                        } else {
                            window.push_notification(
                                Notification::info(t(Msg::RunNoTerminal, cx)),
                                cx,
                            );
                        }
                    });
                });
            },
        );
    }
    fn activate(&mut self, id: Option<usize>, window: &mut Window, cx: &mut Context<Self>) {
        self.active = id;
        self.last = id.or(self.last);
        // The password field keeps the focus while the vault is locked.
        if !self.is_covered() {
            match self.active_tab().map(|tab| &tab.content) {
                Some(Content::Terminals(t)) => t.focused.focus_handle(cx).focus(window, cx),
                Some(Content::Files(files)) => files.focus_handle(cx).focus(window, cx),
                None | Some(Content::Batch(_)) => self.focus.focus(window, cx),
            }
        }
        cx.notify();
    }

    /// Closes one terminal, and the tab with the last one.
    fn close_pane(&mut self, pane: &Entity<Pane>, window: &mut Window, cx: &mut Context<Self>) {
        let split_id = self.new_id();
        let found = self.tabs.iter_mut().find_map(|tab| {
            let id = tab.id;
            let terminals = tab.terminals_mut()?;
            terminals
                .root
                .leaves()
                .contains(pane)
                .then_some((id, terminals))
        });
        let Some((id, terminals)) = found else {
            return;
        };
        let Some(root) = terminals.root.clone().without(pane, split_id) else {
            return self.close_tab(id, window, cx);
        };
        let panes = root.leaves();
        terminals.root = root;
        terminals.broadcast &= panes.len() > 1;
        if !panes.contains(&terminals.focused) {
            terminals.focused = panes[0].clone();
        }
        if self.active == Some(id) {
            self.activate(self.active, window, cx);
        }
        cx.notify();
    }

    fn close_tab(&mut self, id: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(index) = self.tabs.iter().position(|t| t.id == id) {
            if let Content::Batch(view) = self.tabs.remove(index).content {
                view.update(cx, |this, _| this.clear());
            }
            self.after_close(id, index, window, cx);
        }
    }

    fn after_close(
        &mut self,
        id: usize,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let next = self.tabs.get(index).or(self.tabs.last()).map(|t| t.id);
        if self.last == Some(id) {
            self.last = next;
        }
        if self.active == Some(id) {
            self.activate(next, window, cx);
        }
        cx.notify();
    }

    #[cfg(test)]
    pub fn tab_count(&self) -> usize {
        self.tabs.len()
    }

    #[cfg(test)]
    pub fn active_id(&self) -> Option<usize> {
        self.active
    }

    #[cfg(test)]
    pub fn tab_ids(&self) -> Vec<usize> {
        self.tabs.iter().map(|tab| tab.id).collect()
    }

    #[cfg(test)]
    pub fn pane_count(&self) -> usize {
        self.tabs
            .iter()
            .map(|tab| match &tab.content {
                Content::Terminals(terminals) => terminals.root.leaves().len(),
                Content::Files(_) | Content::Batch(_) => 1,
            })
            .sum()
    }

    #[cfg(test)]
    pub fn close_all_tabs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for tab in &self.tabs {
            if let Content::Batch(view) = &tab.content {
                view.update(cx, |this, _| this.clear());
            }
        }
        self.tabs.clear();
        self.active = None;
        self.last = None;
        self.activate(None, window, cx);
    }

    #[cfg(test)]
    pub fn activate_first_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let first = self.tabs.first().map(|tab| tab.id);
        self.activate(first, window, cx);
    }

    #[cfg(test)]
    pub fn focused_view(&self, cx: &App) -> Entity<crate::terminal_view::TerminalView> {
        self.active_tab()
            .and_then(Tab::terminals)
            .expect("tab")
            .focused
            .read(cx)
            .terminal()
            .expect("view")
            .clone()
    }
    #[cfg(test)]
    pub fn focused_palette(&self, cx: &App) -> termirust_terminal::Palette {
        self.active_tab()
            .and_then(Tab::terminals)
            .expect("terminals")
            .focused
            .read(cx)
            .palette(cx)
    }
    #[cfg(test)]
    pub fn shell_count(&self, cx: &App) -> usize {
        let terminals = self.tabs.iter().filter_map(Tab::terminals);
        let panes = terminals.flat_map(|terminals| terminals.root.leaves());
        panes.filter(|pane| pane.read(cx).is_running()).count()
    }

    /// The place of the pane in use among those of the active tab.
    #[cfg(test)]
    pub fn focused_pane(&self) -> Option<usize> {
        let terminals = self.active_tab()?.terminals()?;
        let panes = terminals.root.leaves();
        panes.iter().position(|pane| *pane == terminals.focused)
    }

    fn active_tab(&self) -> Option<&Tab> {
        let id = self.active?;
        self.tabs.iter().find(|t| t.id == id)
    }

    fn render_title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let bar = TitleBar::new();
        if self.is_covered() {
            return bar;
        }
        let tabs: Vec<_> = self
            .tabs
            .iter()
            .map(|tab| self.render_tab(tab, cx).into_any_element())
            .collect();
        bar.child(
            h_flex()
                .flex_1()
                .h_full()
                .min_w_0()
                .gap_1()
                .overflow_hidden()
                .children(tabs)
                .child(
                    div().occlude().child(
                        Button::new("new-terminal")
                            .ghost()
                            .small()
                            .icon(IconName::Plus)
                            .tooltip(t(Msg::TabNewTerminal, cx))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.new_terminal(window, cx);
                            })),
                    ),
                )
                .child(div().flex_1())
                .when(!self.tabs.is_empty(), |this| {
                    this.child(
                        div().occlude().flex_shrink_0().pr_1().child(
                            Button::new("save-template")
                                .ghost()
                                .small()
                                .icon(IconName::BookmarkPlus)
                                .tooltip(t(Msg::TemplateSave, cx))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.save_template(window, cx);
                                })),
                        ),
                    )
                })
                .children(
                    self.active_tab()
                        .and_then(Tab::terminals)
                        .map(|terminals| self.render_tab_tools(terminals, cx)),
                ),
        )
    }

    fn render_tab_tools(
        &self,
        terminals: &Terminals,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let tool = |id, icon, msg, action: &dyn Action| {
            Button::new(id)
                .ghost()
                .small()
                .icon(icon)
                .tooltip_with_action(t(msg, cx), action, Some(CONTEXT))
        };
        let right = tool(
            "split-right",
            IconName::Columns2,
            Msg::SplitRight,
            &SplitRight,
        );
        let down = tool("split-down", IconName::Rows2, Msg::SplitDown, &SplitDown);
        let broadcast = tool(
            "broadcast",
            IconName::Radio,
            Msg::Broadcast,
            &ToggleBroadcast,
        );
        let is_split = matches!(terminals.root, Node::Split { .. });
        h_flex()
            // Without this the title bar would start moving the window.
            .occlude()
            .flex_shrink_0()
            .pr_2()
            .gap_1()
            .when(is_split, |this| {
                this.child(
                    broadcast
                        .selected(terminals.broadcast)
                        .on_click(cx.listener(|this, _, _, cx| this.toggle_broadcast(cx))),
                )
                .child(
                    Button::new("detach")
                        .ghost()
                        .small()
                        .icon(IconName::ExternalLink)
                        .tooltip(t(Msg::DetachTerminal, cx))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.detach_pane(window, cx);
                        })),
                )
            })
            .child(right.on_click(cx.listener(|this, _, window, cx| {
                this.split(Side::Right, window, cx);
            })))
            .child(down.on_click(cx.listener(|this, _, window, cx| {
                this.split(Side::Bottom, window, cx);
            })))
    }

    /// The terminals of a tab. With several of them a line on top marks the one in use, or
    /// all of them while they receive the same input.
    fn render_terminals(
        &self,
        tab_id: usize,
        terminals: &Terminals,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_split = matches!(terminals.root, Node::Split { .. });
        let theme = cx.theme();
        let (focus_color, broadcast_color) = (theme.primary, theme.warning);
        let drop_color = theme.primary.opacity(0.2);
        let this = cx.weak_entity();
        terminals.root.render(&|pane: &Entity<Pane>| {
            let color = match (terminals.broadcast, *pane == terminals.focused) {
                (true, _) => broadcast_color,
                (false, true) => focus_color,
                (false, false) => transparent_black(),
            };
            let (this, target) = (this.clone(), pane.clone());
            let (moving, over) = (this.clone(), pane.clone());
            let (dropping, at) = (this.clone(), pane.clone());
            let drop_side = self
                .drop_target
                .as_ref()
                .and_then(|(target, side)| (target == pane).then_some(*side));
            v_flex()
                .relative()
                .size_full()
                .when(is_split, |this| this.border_t_2().border_color(color))
                .on_drag_move(move |event: &DragMoveEvent<DraggedTab>, _, cx| {
                    let inside = event.bounds.contains(&event.event.position);
                    let side = (inside && event.drag(cx).0 != tab_id)
                        .then(|| Side::nearest(event.bounds, event.event.position));
                    let _ = moving.update(cx, |this, cx| this.drag_over_pane(&over, side, cx));
                })
                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                    let _ = this.update(cx, |this, cx| {
                        let tab = this.tabs.iter_mut().find(|t| t.id == tab_id);
                        if let Some(terminals) = tab.and_then(Tab::terminals_mut) {
                            terminals.focused = target.clone();
                            cx.notify();
                        }
                    });
                })
                .child(pane.clone())
                .children(drop_side.map(|side| {
                    let place = div().absolute().bg(drop_color);
                    let place = match side {
                        Side::Left => place.top_0().left_0().h_full().w_1_2(),
                        Side::Right => place.top_0().right_0().h_full().w_1_2(),
                        Side::Top => place.top_0().left_0().w_full().h_1_2(),
                        Side::Bottom => place.bottom_0().left_0().w_full().h_1_2(),
                    };
                    // Above everything, because the steps of a connection keep the pointer
                    // from what is below them.
                    div().absolute().inset_0().child(place).on_drop(
                        move |dragged: &DraggedTab, window, cx| {
                            let at = Some((at.clone(), side));
                            let _ = dropping.update(cx, |this, cx| {
                                this.merge_tab(dragged.0, tab_id, at, window, cx);
                            });
                        },
                    )
                }))
                .into_any_element()
        })
    }

    /// Remembers where a dragged tab would go. `None` when it is not above this terminal.
    fn drag_over_pane(&mut self, pane: &Entity<Pane>, side: Option<Side>, cx: &mut Context<Self>) {
        let is_current = self.drop_target.as_ref().is_some_and(|(p, _)| p == pane);
        let target = match side {
            Some(side) => Some((pane.clone(), side)),
            None if is_current => None,
            None => return,
        };
        if self.drop_target != target {
            self.drop_target = target;
            cx.notify();
        }
    }

    fn render_tab(&self, tab: &Tab, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let id = tab.id;
        let (title, icon) = match &tab.content {
            Content::Terminals(terminals) => {
                let pane = terminals.focused.read(cx);
                (pane.title(cx), pane.icon())
            }
            Content::Batch(view) => (view.read(cx).title(), IconName::Server),
            Content::Files(files) => (files.read(cx).title(cx), IconName::FolderTree),
        };
        let active = self.active == Some(id);
        let theme = cx.theme();
        let hover = theme.accent;
        let drop_color = theme.primary.opacity(0.2);
        let has_terminals = tab.terminals().is_some();
        let label = title.clone();
        h_flex()
            .id(("tab", id))
            .test_support()
            // Without this the title bar would start moving the window.
            .occlude()
            .h_full()
            .min_w_0()
            .max_w(px(220.))
            .pl_3()
            .pr_1()
            .gap_2()
            .text_sm()
            // The line at the bottom is always there, so that tabs do not jump.
            .border_b_2()
            .border_color(if active {
                theme.primary
            } else {
                transparent_black()
            })
            .when(!active, |this| {
                this.text_color(theme.muted_foreground)
                    .hover(move |s| s.bg(hover))
            })
            .child(Icon::new(icon).small())
            .child(div().min_w_0().truncate().child(title))
            .child(
                div()
                    // Otherwise a small movement would drag the tab.
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        Button::new(("close", id))
                            .ghost()
                            .xsmall()
                            .icon(IconName::X)
                            .accessibility_label(t(Msg::TabClose, cx))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.close_tab(id, window, cx);
                            })),
                    ),
            )
            .on_click(cx.listener(move |this, _, window, cx| this.activate(Some(id), window, cx)))
            .on_aux_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                if event.is_middle_click() {
                    this.close_tab(id, window, cx);
                }
            }))
            .when(has_terminals, |this| {
                this.on_drag(DraggedTab(id), move |_, _, _, cx| {
                    cx.new(|_| DragLabel(label.clone()))
                })
                .drag_over::<DraggedTab>(move |style, dragged, _, _| {
                    if dragged.0 == id {
                        style
                    } else {
                        style.bg(drop_color)
                    }
                })
                .on_drop(cx.listener(
                    move |this, dragged: &DraggedTab, window, cx| {
                        if dragged.0 == id {
                            // The pointer moved a little during a click.
                            this.activate(Some(id), window, cx);
                        } else {
                            this.merge_tab(dragged.0, id, None, window, cx);
                        }
                    },
                ))
            })
    }

    fn render_rail(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let current = self.panel_shown().then(|| self.explorer.read(cx).section());
        let detail_kind = self
            .active
            .is_none()
            .then(|| self.detail.as_ref().map(|d| d.kind))
            .flatten();
        let settings = detail_kind == Some(DetailKind::Settings);
        let shortcuts_open = detail_kind == Some(DetailKind::Shortcuts);
        v_flex()
            .flex_shrink_0()
            .w(px(48.))
            .h_full()
            .py_2()
            .gap_1()
            .items_center()
            .bg(theme.title_bar)
            .border_r_1()
            .border_color(theme.border)
            .child(
                Button::new("home")
                    .ghost()
                    .icon(IconName::House)
                    .selected(self.at_home())
                    .tooltip(t(Msg::Home, cx))
                    .on_click(cx.listener(|this, _, window, cx| this.show_home(window, cx))),
            )
            .children(Section::ALL.map(|section| {
                Button::new(("section", section as usize))
                    .ghost()
                    .icon(section.icon())
                    .selected(current == Some(section))
                    .tooltip(t(section.title(), cx))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.show_section(section, window, cx);
                    }))
            }))
            .child(div().flex_1())
            .child(
                Button::new("palette")
                    .ghost()
                    .icon(IconName::Search)
                    .tooltip_with_action(t(Msg::Palette, cx), &OpenPalette, Some(CONTEXT))
                    .on_click(cx.listener(|this, _, window, cx| this.open_palette(window, cx))),
            )
            .child(
                Button::new("shortcuts")
                    .ghost()
                    .icon(IconName::Keyboard)
                    .selected(shortcuts_open)
                    .tooltip(t(Msg::Shortcuts, cx))
                    .on_click(cx.listener(|this, _, window, cx| this.open_shortcuts(window, cx))),
            )
            .child(
                Button::new("settings")
                    .ghost()
                    .icon(IconName::Settings)
                    .selected(settings)
                    .tooltip_with_action(t(Msg::NavSettings, cx), &OpenSettings, Some(CONTEXT))
                    .on_click(cx.listener(|this, _, window, cx| this.open_settings(window, cx))),
            )
    }

    fn render_main(&self, cx: &mut Context<Self>) -> AnyElement {
        if let Some(tab) = self.active_tab() {
            return match &tab.content {
                Content::Terminals(terminals) => self.render_terminals(tab.id, terminals, cx),
                Content::Batch(view) => view.clone().into_any_element(),
                Content::Files(files) => files.clone().into_any_element(),
            };
        }
        if let Some(detail) = &self.detail {
            return detail.view.clone().into_any_element();
        }
        self.render_home(cx)
    }
}

impl Workspace {
    fn on_actions(root: Div, cx: &mut Context<Self>) -> Div {
        root.key_context(CONTEXT)
            .on_action(cx.listener(|this, _: &NewTerminal, window, cx| {
                this.new_terminal(window, cx);
            }))
            .on_action(cx.listener(|this, _: &CloseTab, window, cx| {
                let Some(tab) = this.active_tab() else {
                    return;
                };
                let id = tab.id;
                match tab.terminals().map(|terminals| terminals.focused.clone()) {
                    Some(pane) => this.close_pane(&pane, window, cx),
                    None => this.close_tab(id, window, cx),
                }
            }))
            .on_action(cx.listener(|this, _: &SplitRight, window, cx| {
                this.split(Side::Right, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SplitDown, window, cx| {
                this.split(Side::Bottom, window, cx);
            }))
            .on_action(cx.listener(|this, _: &NextPane, window, cx| {
                this.focus_next_pane(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleBroadcast, _, cx| {
                this.toggle_broadcast(cx);
            }))
            .on_action(cx.listener(|this, _: &OpenPalette, window, cx| {
                this.open_palette(window, cx);
            }))
            .on_action(cx.listener(|this, _: &OpenSettings, window, cx| {
                this.open_settings(window, cx);
            }))
            .on_action(cx.listener(|this, _: &TogglePanel, _, cx| {
                let panel = this.panel();
                *panel = !*panel;
                cx.notify();
            }))
    }
}

impl Render for Workspace {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !cx.has_active_drag() {
            self.drop_target = None;
        }
        let content = match (&self.unlock, &self.setup) {
            (Some(unlock), _) => unlock.clone().into_any_element(),
            (None, Some(setup)) => setup.clone().into_any_element(),
            (None, None) => h_flex()
                .size_full()
                .items_start()
                .child(self.render_rail(cx))
                .child(
                    div().flex_1().min_w_0().h_full().child(
                        h_resizable("panels")
                            .child(
                                resizable_panel()
                                    .size(px(270.))
                                    .size_range(px(200.)..px(480.))
                                    .visible(self.panel_shown())
                                    .child(self.explorer.clone()),
                            )
                            .child(resizable_panel().child(self.render_main(cx))),
                    ),
                )
                .into_any_element(),
        };
        v_flex()
            .size_full()
            .track_focus(&self.focus)
            // Nothing behind the lock screen can be reached.
            .when(!self.is_covered(), |this| Self::on_actions(this, cx))
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_title_bar(cx))
            .child(div().flex_1().min_h_0().w_full().child(content))
    }
}
