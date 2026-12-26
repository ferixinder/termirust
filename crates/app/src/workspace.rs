//! The main window: a rail of sections, the side panel, and next to it either a terminal
//! or the page of the selected entry.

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
use termirust_i18n::Msg;
use termirust_vault::HostId;

use crate::credential_editors::{IdentityEditor, KeyEditor, KnownHostView, SnippetEditor};
use crate::editor::{Editor, EditorEvent, Item, vault_error};
use crate::explorer::{Explorer, ExplorerEvent, New, Section};
use crate::host_editor::HostEditor;
use crate::i18n::{i18n, t};
use crate::settings_page::{SettingsEvent, SettingsPage};
use crate::store::{State, data, store};
use crate::terminal_view::{TerminalEvent, TerminalView};
use crate::theme;
use crate::unlock::Unlock;

actions!(
    workspace,
    [
        NewTerminal,
        CloseTab,
        OpenPalette,
        TogglePanel,
        OpenSettings
    ]
);

const CONTEXT: &str = "Workspace";

pub fn init(cx: &mut App) {
    #[cfg(target_os = "macos")]
    let [new, close, palette, panel, settings] = ["cmd-t", "cmd-w", "cmd-k", "cmd-b", "cmd-,"];
    // Shells use the plain Ctrl combinations themselves.
    #[cfg(not(target_os = "macos"))]
    let [new, close, palette, panel, settings] = [
        "ctrl-shift-t",
        "ctrl-shift-w",
        "ctrl-shift-p",
        "ctrl-shift-b",
        "ctrl-,",
    ];
    cx.bind_keys([
        KeyBinding::new(new, NewTerminal, Some(CONTEXT)),
        KeyBinding::new(close, CloseTab, Some(CONTEXT)),
        KeyBinding::new(palette, OpenPalette, Some(CONTEXT)),
        KeyBinding::new(panel, TogglePanel, Some(CONTEXT)),
        KeyBinding::new(settings, OpenSettings, Some(CONTEXT)),
    ]);
}

struct Tab {
    view: Entity<TerminalView>,
    _events: Subscription,
}

/// The page of the selected entry.
struct Detail {
    view: AnyView,
    is_settings: bool,
    _events: Subscription,
}

/// An entry of the command palette.
#[derive(Clone, Copy)]
enum Choice {
    Connect(HostId),
    New(New),
    Terminal,
    Settings,
    Import,
    Lock,
}

pub struct Workspace {
    explorer: Entity<Explorer>,
    panel_visible: bool,
    detail: Option<Detail>,
    tabs: Vec<Tab>,
    /// The terminal in front, or `None` for the detail page.
    active: Option<EntityId>,
    /// Shown instead of everything else while the vault is not open.
    unlock: Option<Entity<Unlock>>,
    importing: bool,
    focus: FocusHandle,
    _subscriptions: [Subscription; 3],
}

impl Workspace {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let explorer = cx.new(|cx| Explorer::new(window, cx));
        let subscriptions = [
            window.observe_window_appearance(|_, cx| theme::apply(cx)),
            cx.observe_in(&store(cx), window, |this, _, window, cx| {
                this.on_store(window, cx);
            }),
            cx.subscribe_in(&explorer, window, |this, _, event, window, cx| {
                this.on_explorer(event, window, cx);
            }),
        ];
        let mut this = Self {
            explorer,
            panel_visible: true,
            detail: None,
            tabs: Vec::new(),
            active: None,
            unlock: Some(cx.new(|cx| Unlock::new(window, cx))),
            importing: false,
            focus,
            _subscriptions: subscriptions,
        };
        this.on_store(window, cx);
        this
    }

    fn on_store(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let open = matches!(store(cx).read(cx).state, State::Open(_));
        if open == self.unlock.is_none() {
            return;
        }
        if open {
            self.unlock = None;
            self.activate(self.active, window, cx);
        } else {
            // Pages hold decrypted secrets.
            self.detail = None;
            self.explorer
                .update(cx, |explorer, cx| explorer.select(None, cx));
            window.close_all_dialogs(cx);
            self.unlock = Some(cx.new(|cx| Unlock::new(window, cx)));
            cx.notify();
        }
    }

    fn on_explorer(&mut self, event: &ExplorerEvent, window: &mut Window, cx: &mut Context<Self>) {
        match *event {
            ExplorerEvent::Open(item) => self.open(item, window, cx),
            ExplorerEvent::Connect(host) => self.connect(host, window, cx),
            ExplorerEvent::New(new) => self.create(new, window, cx),
            ExplorerEvent::ImportTermius => self.import_termius(window, cx),
        }
    }

    fn open(&mut self, item: Item, window: &mut Window, cx: &mut Context<Self>) {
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
            Item::KnownHost(id) => {
                if let Some(known) = find(&all.known_hosts, |k| k.id == id) {
                    let view = cx.new(|_| KnownHostView::new(known));
                    self.show_editor(view, window, cx);
                }
            }
        }
    }

    fn create(&mut self, new: New, window: &mut Window, cx: &mut Context<Self>) {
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
            New::Key => {
                let editor = cx.new(|cx| KeyEditor::new(None, window, cx));
                self.show_editor(editor, window, cx);
            }
            New::Snippet => {
                let editor = cx.new(|cx| SnippetEditor::new(None, window, cx));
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
            }
            cx.notify();
        });
        self.detail = Some(Detail {
            view: editor.into(),
            is_settings: false,
            _events: events,
        });
        self.active = None;
        cx.notify();
    }

    fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.unlock.is_some() {
            return;
        }
        let page = cx.new(|cx| SettingsPage::new(window, cx));
        let events = cx.subscribe_in(&page, window, |this, _, event, window, cx| match event {
            SettingsEvent::ImportTermius => this.import_termius(window, cx),
        });
        self.explorer
            .update(cx, |explorer, cx| explorer.select(None, cx));
        self.detail = Some(Detail {
            view: page.into(),
            is_settings: true,
            _events: events,
        });
        self.active = None;
        cx.notify();
    }

    fn show_section(&mut self, section: Section, window: &mut Window, cx: &mut Context<Self>) {
        // A second click on the open section hides the panel.
        let current = self.explorer.read(cx).section() == section;
        self.panel_visible = !(self.panel_visible && current);
        if !current {
            self.explorer
                .update(cx, |explorer, cx| explorer.show(section, window, cx));
        }
        cx.notify();
    }

    fn connect(&mut self, _: HostId, window: &mut Window, cx: &mut Context<Self>) {
        window.push_notification(Notification::info(t(Msg::ConnectPlanned, cx)), cx);
    }

    fn import_termius(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.importing, true) {
            return;
        }
        window.push_notification(Notification::info(t(Msg::ImportRunning, cx)), cx);
        let imported = store(cx).update(cx, |store, cx| store.import_termius(cx));
        cx.spawn_in(window, async move |this, cx| {
            use termirust_import::termius::Error;
            let result = imported.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.importing = false;
                let note = match result {
                    Ok((added, skipped)) => {
                        let logins = added.identities + added.keys;
                        let left_out =
                            skipped.unreadable + skipped.telnet_hosts + skipped.known_hosts;
                        let mut lines = vec![
                            i18n(cx).text_with(Msg::ImportedHosts, "count", added.hosts),
                            i18n(cx).text_with(Msg::ImportedGroups, "count", added.groups),
                            i18n(cx).text_with(Msg::ImportedLogins, "count", logins),
                            i18n(cx).text_with(Msg::ImportedSnippets, "count", added.snippets),
                        ];
                        if left_out > 0 {
                            lines.push(i18n(cx).text_with(Msg::ImportSkipped, "count", left_out));
                        }
                        Notification::success(lines.join("\n")).title(t(Msg::ImportDone, cx))
                    }
                    Err(err) => {
                        let reason = match &err {
                            Error::NotInstalled => t(Msg::ImportNotInstalled, cx),
                            Error::KeyMissing | Error::WrongKey => t(Msg::ImportNoKey, cx),
                            Error::Keychain(err) => vault_error(err, cx),
                            err => err.to_string().into(),
                        };
                        Notification::error(reason).title(t(Msg::ImportFailed, cx))
                    }
                };
                window.push_notification(note.autohide(false), cx);
            });
        })
        .detach();
    }

    fn open_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.unlock.is_some() || window.has_active_dialog(cx) {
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
        entries.push((
            command(Msg::TabNewTerminal, IconName::SquareTerminal),
            Choice::Terminal,
        ));
        for new in [New::Host, New::Group, New::Identity, New::Key, New::Snippet] {
            entries.push((command(new.title(), new.icon()), Choice::New(new)));
        }
        entries.push((
            command(Msg::NavSettings, IconName::Settings),
            Choice::Settings,
        ));
        entries.push((
            command(Msg::ImportTermius, IconName::Download),
            Choice::Import,
        ));
        if store(cx).read(cx).has_password() {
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
            Choice::Connect(host) => self.connect(host, window, cx),
            Choice::New(new) => self.create(new, window, cx),
            Choice::Terminal => self.new_terminal(window, cx),
            Choice::Settings => self.open_settings(window, cx),
            Choice::Import => self.import_termius(window, cx),
            Choice::Lock => {
                let locked = store(cx).update(cx, |store, cx| store.lock(cx));
                if let Err(err) = locked {
                    window.push_notification(Notification::error(vault_error(&err, cx)), cx);
                }
            }
        }
    }

    fn new_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.unlock.is_some() {
            return;
        }
        let started = TerminalView::local(cx);
        cx.spawn_in(window, async move |this, cx| {
            let view = started.await;
            // Fails only when the window was closed in the meantime.
            let _ = this.update_in(cx, |this, window, cx| this.add_terminal(view, window, cx));
        })
        .detach();
    }

    fn add_terminal(
        &mut self,
        view: anyhow::Result<Entity<TerminalView>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match view {
            Ok(view) => {
                let events =
                    cx.subscribe_in(&view, window, |this, view, event, window, cx| match event {
                        TerminalEvent::TitleChanged => cx.notify(),
                        TerminalEvent::Closed => this.close(view.entity_id(), window, cx),
                    });
                let id = view.entity_id();
                self.tabs.push(Tab {
                    view,
                    _events: events,
                });
                self.activate(Some(id), window, cx);
            }
            Err(err) => {
                let note = Notification::error(format!("{err:#}"))
                    .title(t(Msg::TerminalStartFailed, cx))
                    .autohide(false);
                window.push_notification(note, cx);
            }
        }
    }

    fn activate(&mut self, id: Option<EntityId>, window: &mut Window, cx: &mut Context<Self>) {
        self.active = id;
        // The password field keeps the focus while the vault is locked.
        if self.unlock.is_none() {
            match self.active_view() {
                Some(view) => view.read(cx).focus_handle(cx).focus(window, cx),
                None => self.focus.focus(window, cx),
            }
        }
        cx.notify();
    }

    fn close(&mut self, id: EntityId, window: &mut Window, cx: &mut Context<Self>) {
        let Some(index) = self.tabs.iter().position(|t| t.view.entity_id() == id) else {
            return;
        };
        self.tabs.remove(index);
        if self.active == Some(id) {
            let next = self.tabs.get(index).or(self.tabs.last());
            let next = next.map(|t| t.view.entity_id());
            self.activate(next, window, cx);
        }
        cx.notify();
    }

    fn active_view(&self) -> Option<Entity<TerminalView>> {
        let id = self.active?;
        self.tabs
            .iter()
            .find(|t| t.view.entity_id() == id)
            .map(|t| t.view.clone())
    }

    fn render_title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let bar = TitleBar::new();
        if self.unlock.is_some() {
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
                ),
        )
    }

    fn render_tab(&self, tab: &Tab, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let id = tab.view.entity_id();
        let title = tab.view.read(cx).title(cx);
        let active = self.active == Some(id);
        let theme = cx.theme();
        let hover = theme.accent;
        h_flex()
            .id(("tab", id))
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
            .child(Icon::new(IconName::SquareTerminal).small())
            .child(div().min_w_0().truncate().child(title))
            .child(
                Button::new(("close", id))
                    .ghost()
                    .xsmall()
                    .icon(IconName::X)
                    .accessibility_label(t(Msg::TabClose, cx))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        this.close(id, window, cx);
                    })),
            )
            .on_click(cx.listener(move |this, _, window, cx| this.activate(Some(id), window, cx)))
    }

    fn render_rail(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let current = self.panel_visible.then(|| self.explorer.read(cx).section());
        let settings = self.active.is_none() && self.detail.as_ref().is_some_and(|d| d.is_settings);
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
                Button::new("settings")
                    .ghost()
                    .icon(IconName::Settings)
                    .selected(settings)
                    .tooltip_with_action(t(Msg::NavSettings, cx), &OpenSettings, Some(CONTEXT))
                    .on_click(cx.listener(|this, _, window, cx| this.open_settings(window, cx))),
            )
    }

    fn render_main(&self, cx: &mut Context<Self>) -> AnyElement {
        if let Some(view) = self.active_view() {
            return view.into_any_element();
        }
        if let Some(detail) = &self.detail {
            return detail.view.clone().into_any_element();
        }
        let muted = cx.theme().muted_foreground;
        v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .gap_3()
            .child(div().text_sm().text_color(muted).child(t(Msg::Start, cx)))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("start-host")
                            .primary()
                            .icon(IconName::Plus)
                            .label(t(Msg::HostNew, cx))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.create(New::Host, window, cx);
                            })),
                    )
                    .child(
                        Button::new("start-terminal")
                            .outline()
                            .icon(IconName::SquareTerminal)
                            .label(t(Msg::Terminal, cx))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.new_terminal(window, cx);
                            })),
                    ),
            )
            .into_any_element()
    }
}

impl Render for Workspace {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match &self.unlock {
            Some(unlock) => unlock.clone().into_any_element(),
            None => h_flex()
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
                                    .visible(self.panel_visible)
                                    .child(self.explorer.clone()),
                            )
                            .child(resizable_panel().child(self.render_main(cx))),
                    ),
                )
                .into_any_element(),
        };
        v_flex()
            .size_full()
            .key_context(CONTEXT)
            .track_focus(&self.focus)
            .on_action(cx.listener(|this, _: &NewTerminal, window, cx| {
                this.new_terminal(window, cx);
            }))
            .on_action(cx.listener(|this, _: &CloseTab, window, cx| {
                if let Some(id) = this.active {
                    this.close(id, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &OpenPalette, window, cx| {
                this.open_palette(window, cx);
            }))
            .on_action(cx.listener(|this, _: &OpenSettings, window, cx| {
                this.open_settings(window, cx);
            }))
            .on_action(cx.listener(|this, _: &TogglePanel, _, cx| {
                this.panel_visible = !this.panel_visible;
                cx.notify();
            }))
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_title_bar(cx))
            .child(div().flex_1().min_h_0().w_full().child(content))
    }
}
