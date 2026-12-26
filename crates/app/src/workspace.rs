use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::{
    ActiveTheme as _, Icon, Selectable as _, Sizable as _, TitleBar, h_flex, v_flex,
};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::{Locale, Msg};

use crate::i18n::{i18n, set_locale, t};
use crate::terminal_view::{TerminalEvent, TerminalView};
use crate::theme::{self, ThemeChoice};

actions!(workspace, [NewTerminal, CloseTab]);

const CONTEXT: &str = "Workspace";

pub fn init(cx: &mut App) {
    #[cfg(target_os = "macos")]
    let (new, close) = ("cmd-t", "cmd-w");
    #[cfg(not(target_os = "macos"))]
    let (new, close) = ("ctrl-shift-t", "ctrl-shift-w");
    cx.bind_keys([
        KeyBinding::new(new, NewTerminal, Some(CONTEXT)),
        KeyBinding::new(close, CloseTab, Some(CONTEXT)),
    ]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Hosts,
    Keychain,
    PortForwarding,
    Snippets,
    KnownHosts,
    Logs,
    Settings,
}

impl Page {
    const ALL: [Self; 7] = [
        Self::Hosts,
        Self::Keychain,
        Self::PortForwarding,
        Self::Snippets,
        Self::KnownHosts,
        Self::Logs,
        Self::Settings,
    ];

    fn title(self) -> Msg {
        match self {
            Self::Hosts => Msg::NavHosts,
            Self::Keychain => Msg::NavKeychain,
            Self::PortForwarding => Msg::NavPortForwarding,
            Self::Snippets => Msg::NavSnippets,
            Self::KnownHosts => Msg::NavKnownHosts,
            Self::Logs => Msg::NavLogs,
            Self::Settings => Msg::NavSettings,
        }
    }

    fn icon(self) -> IconName {
        match self {
            Self::Hosts => IconName::Server,
            Self::Keychain => IconName::KeyRound,
            Self::PortForwarding => IconName::ArrowLeftRight,
            Self::Snippets => IconName::Braces,
            Self::KnownHosts => IconName::FingerprintPattern,
            Self::Logs => IconName::ScrollText,
            Self::Settings => IconName::Settings,
        }
    }
}

struct Tab {
    view: Entity<TerminalView>,
    _events: Subscription,
}

pub struct Workspace {
    page: Page,
    tabs: Vec<Tab>,
    /// The open terminal, or `None` while the vault pages are shown.
    active: Option<EntityId>,
    error: Option<SharedString>,
    focus: FocusHandle,
    _appearance: Subscription,
}

impl Workspace {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        Self {
            page: Page::Hosts,
            tabs: Vec::new(),
            active: None,
            error: None,
            focus,
            _appearance: window.observe_window_appearance(|_, cx| theme::apply(cx)),
        }
    }

    fn new_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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
                self.error = None;
                self.activate(Some(id), window, cx);
            }
            Err(err) => {
                self.error = Some(format!("{}: {err:#}", t(Msg::TerminalStartFailed, cx)).into());
                self.activate(None, window, cx);
            }
        }
    }

    fn activate(&mut self, id: Option<EntityId>, window: &mut Window, cx: &mut Context<Self>) {
        self.active = id;
        match self.active_view() {
            Some(view) => view.read(cx).focus_handle(cx).focus(window, cx),
            None => self.focus.focus(window, cx),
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
        let vaults = self
            .render_tab(
                "tab-vaults",
                IconName::Vault,
                t(Msg::TabVaults, cx),
                None,
                cx,
            )
            .on_click(cx.listener(|this, _, window, cx| this.activate(None, window, cx)));
        let tabs: Vec<_> = self
            .tabs
            .iter()
            .map(|tab| {
                let id = tab.view.entity_id();
                let title = tab.view.read(cx).title(cx);
                self.render_tab(("tab", id), IconName::SquareTerminal, title, Some(id), cx)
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
                    .on_click(
                        cx.listener(move |this, _, window, cx| this.activate(Some(id), window, cx)),
                    )
            })
            .collect();

        TitleBar::new().child(
            h_flex()
                .flex_1()
                .min_w_0()
                .gap_1()
                .overflow_hidden()
                .child(vaults)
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

    fn render_tab(
        &self,
        element_id: impl Into<ElementId>,
        icon: IconName,
        title: SharedString,
        tab: Option<EntityId>,
        cx: &App,
    ) -> Stateful<Div> {
        let theme = cx.theme();
        let hover = theme.accent;
        h_flex()
            .id(element_id)
            // Without this the title bar would start moving the window.
            .occlude()
            .h(px(26.))
            .min_w_0()
            .max_w(px(220.))
            .px_2()
            .gap_2()
            .rounded(theme.radius)
            .text_sm()
            .map(|this| {
                if self.active == tab {
                    this.bg(theme.accent).text_color(theme.foreground)
                } else {
                    this.text_color(theme.muted_foreground)
                        .hover(move |s| s.bg(hover))
                }
            })
            .child(Icon::new(icon).small())
            .child(div().min_w_0().truncate().child(title))
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let (accent, radius) = (theme.sidebar_accent, theme.radius);
        v_flex()
            .w(px(200.))
            .flex_shrink_0()
            .h_full()
            .p_2()
            .gap_1()
            .bg(theme.sidebar)
            .border_r_1()
            .border_color(theme.sidebar_border)
            .children(Page::ALL.map(|page| {
                h_flex()
                    .id(("nav", page as usize))
                    .h(px(36.))
                    .px_3()
                    .gap_3()
                    .rounded(radius)
                    .text_sm()
                    .when(self.page == page, |this| {
                        this.bg(accent).font_weight(FontWeight::MEDIUM)
                    })
                    .hover(move |s| s.bg(accent))
                    .child(Icon::new(page.icon()).small())
                    .child(t(page.title(), cx))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.page = page;
                        cx.notify();
                    }))
            }))
    }

    fn render_page(&self, cx: &mut Context<Self>) -> AnyElement {
        match self.page {
            Page::Hosts => self.render_hosts(cx).into_any_element(),
            Page::Settings => self.render_settings(cx).into_any_element(),
            page => empty_state(
                page.icon(),
                t(Msg::PagePlannedTitle, cx),
                t(Msg::PagePlannedBody, cx),
                cx,
            )
            .into_any_element(),
        }
    }

    fn render_hosts(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        v_flex()
            .size_full()
            .child(
                h_flex()
                    .p_3()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        Button::new("open-terminal")
                            .small()
                            .icon(IconName::SquareTerminal)
                            .label(t(Msg::Terminal, cx))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.new_terminal(window, cx);
                            })),
                    ),
            )
            .when_some(self.error.clone(), |this, error| {
                this.child(div().p_3().text_sm().text_color(theme.danger).child(error))
            })
            .child(empty_state(
                IconName::Server,
                t(Msg::HostsEmptyTitle, cx),
                t(Msg::HostsEmptyBody, cx),
                cx,
            ))
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let choice = theme::choice(cx);
        let locale = i18n(cx).locale();
        let themes: Vec<_> = [
            (ThemeChoice::System, Msg::ThemeSystem),
            (ThemeChoice::Light, Msg::ThemeLight),
            (ThemeChoice::Dark, Msg::ThemeDark),
        ]
        .map(|(value, label)| {
            Button::new(("theme", value as usize))
                .label(t(label, cx))
                .selected(choice == value)
                .on_click(move |_, _, cx| theme::set_choice(value, cx))
        })
        .into();
        let languages: Vec<_> = Locale::ALL
            .map(|value| {
                Button::new(("language", value as usize))
                    .label(value.name())
                    .selected(locale == value)
                    .on_click(move |_, _, cx| set_locale(value, cx))
            })
            .into();
        v_flex()
            .p_6()
            .gap_6()
            .child(setting(Msg::SettingsAppearance, themes, cx))
            .child(setting(Msg::SettingsLanguage, languages, cx))
    }
}

fn setting(title: Msg, buttons: Vec<Button>, cx: &App) -> impl IntoElement + use<> {
    v_flex()
        .gap_2()
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::MEDIUM)
                .child(t(title, cx)),
        )
        .child(h_flex().gap_2().children(buttons))
}

fn empty_state(
    icon: IconName,
    title: SharedString,
    body: SharedString,
    cx: &App,
) -> impl IntoElement + use<> {
    let theme = cx.theme();
    v_flex()
        .flex_1()
        .size_full()
        .items_center()
        .justify_center()
        .gap_2()
        .child(Icon::new(icon).large().text_color(theme.muted_foreground))
        .child(div().font_weight(FontWeight::MEDIUM).child(title))
        .child(
            div()
                .max_w(px(420.))
                .text_sm()
                .text_center()
                .text_color(theme.muted_foreground)
                .child(body),
        )
}

impl Render for Workspace {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match self.active_view() {
            Some(view) => view.into_any_element(),
            None => h_flex()
                .size_full()
                .items_start()
                .child(self.render_sidebar(cx))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .child(self.render_page(cx)),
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
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_title_bar(cx))
            .child(div().flex_1().min_h_0().w_full().child(content))
    }
}
