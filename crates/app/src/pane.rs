//! One terminal with everything around it: connecting, errors and what happens after the
//! program or the connection ended.

use std::time::Duration;

use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::notification::Notification;
use gpui::component::{ActiveTheme as _, Sizable as _, WindowExt as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::{FutureExt as _, *};
use termirust_i18n::Msg;
use termirust_ssh::{Connection, Error};
use termirust_terminal::{Session, SessionEvent, TermSize, local};
use termirust_vault::{HostId, LogWriter, SessionLog};

use crate::connect::error_text;
use crate::dial::{Dial, DialEvent, card, error_line, has_focus};
use crate::editor::vault_error;
use crate::i18n::{i18n, t};
use crate::recording::{log_dir, record};
use crate::store::{data, store};
use crate::terminal_view::{SCROLLBACK, TerminalEvent, TerminalView, Typed};
use crate::theme::terminal_palette;

/// How long to wait for the reason when a shell ends without an exit code.
const REASON_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Local,
    Host(HostId),
}

pub enum PaneEvent {
    Changed,
    Typed(Typed),
    Closed,
}

enum State {
    /// The program is about to start.
    Starting,
    Dialing {
        dial: Entity<Dial>,
        _events: Subscription,
    },
    Running {
        view: Entity<TerminalView>,
        /// Set when it did not end normally, so the last output stays readable.
        ended: Option<SharedString>,
        _events: Subscription,
    },
    Failed(SharedString),
}

type Started = (Session, async_channel::Receiver<SessionEvent>);

pub struct Pane {
    source: Source,
    name: SharedString,
    state: State,
    /// Why the connection ended.
    lost: Option<Error>,
    focus: FocusHandle,
    _task: Task<()>,
}

impl EventEmitter<PaneEvent> for Pane {}

impl Focusable for Pane {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        match &self.state {
            State::Dialing { dial, .. } => dial.focus_handle(cx),
            State::Running {
                view, ended: None, ..
            } => view.focus_handle(cx),
            _ => self.focus.clone(),
        }
    }
}

impl Pane {
    pub fn new(source: Source, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let name = match source {
            Source::Local => None,
            Source::Host(id) => data(cx).host(id).map(|h| h.name().to_owned().into()),
        };
        let mut this = Self {
            source,
            name: name.unwrap_or_else(|| t(Msg::Terminal, cx)),
            state: State::Starting,
            lost: None,
            focus: cx.focus_handle(),
            _task: Task::ready(()),
        };
        this.start(window, cx);
        this
    }

    pub fn source(&self) -> Source {
        self.source
    }

    fn terminal(&self) -> Option<&Entity<TerminalView>> {
        match &self.state {
            State::Running {
                view, ended: None, ..
            } => Some(view),
            _ => None,
        }
    }

    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        self.terminal().is_some()
    }

    /// Takes input that was typed into another pane.
    pub fn receive(&self, typed: &Typed, cx: &mut Context<Self>) {
        if let Some(terminal) = self.terminal() {
            terminal.update(cx, |terminal, cx| terminal.receive(typed, cx));
        }
    }

    /// Runs a script. Returns `false` when there is no running program to take it.
    pub fn run_script(&self, script: &str, cx: &mut Context<Self>) -> bool {
        let Some(terminal) = self.terminal() else {
            return false;
        };
        terminal.update(cx, |terminal, cx| terminal.run(script, cx));
        true
    }

    pub fn icon(&self) -> IconName {
        match self.source {
            Source::Local => IconName::SquareTerminal,
            Source::Host(_) => IconName::Server,
        }
    }

    /// Hosts keep the name the user gave them.
    pub fn title(&self, cx: &App) -> SharedString {
        match (self.source, &self.state) {
            (Source::Local, State::Running { view, .. }) => view.read(cx).title(),
            _ => None,
        }
        .unwrap_or_else(|| self.name.clone())
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.lost = None;
        match self.source {
            Source::Local => self.start_local(window, cx),
            Source::Host(host) => {
                let dial = cx.new(|cx| Dial::new(host, window, cx));
                let events =
                    cx.subscribe_in(&dial, window, |this, _, event, window, cx| match event {
                        DialEvent::Connected(connection) => {
                            this.start_shell(connection.clone(), window, cx);
                        }
                        DialEvent::Closed => cx.emit(PaneEvent::Closed),
                    });
                let dialing = State::Dialing {
                    dial,
                    _events: events,
                };
                self.set_state(dialing, window, cx);
            }
        }
    }

    fn start_local(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.set_state(State::Starting, window, cx);
        let palette = terminal_palette(cx);
        // Starting a process can take a while, for example when a virus scanner looks at it.
        let started = cx.background_spawn(async move {
            local::spawn(
                &local::Shell::default(),
                TermSize::default(),
                palette,
                SCROLLBACK,
            )
        });
        self._task = cx.spawn_in(window, async move |this, cx| {
            let result = started.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok(started) => this.run(started, window, cx),
                Err(err) => {
                    let text = format!("{}\n{err:#}", t(Msg::TerminalStartFailed, cx));
                    this.set_state(State::Failed(text.into()), window, cx);
                }
            });
        });
    }

    fn start_shell(&mut self, connection: Connection, window: &mut Window, cx: &mut Context<Self>) {
        self.set_state(State::Starting, window, cx);
        let palette = terminal_palette(cx);
        let (script, log) = match self.source {
            Source::Host(id) => (startup_script(id, cx), self.start_log(id, window, cx)),
            Source::Local => (None, None),
        };
        let opened = cx.background_spawn(async move {
            let (mut backend, status) = connection.open_shell(TermSize::default()).await?;
            if let Some(log) = log {
                let log = log.await.ok_or(Error::Cancelled)?;
                backend.reader = record(backend.reader, log).map_err(|_| Error::Runtime)?;
            }
            let started = Session::new(backend, TermSize::default(), palette, SCROLLBACK)
                .map_err(|_| Error::Runtime)?;
            if let Some(script) = script {
                started.0.run(&script);
            }
            Ok::<_, Error>((started, connection, status))
        });
        self._task = cx.spawn_in(window, async move |this, cx| {
            let (started, connection, status) = match opened.await {
                Ok(opened) => opened,
                Err(err) => {
                    let _ = this.update_in(cx, |this, window, cx| {
                        let text = t(error_text(&err), cx);
                        this.set_state(State::Failed(text), window, cx);
                    });
                    return;
                }
            };
            let exited = started.0.exit_notifier();
            let shown = this.update_in(cx, |this, window, cx| this.run(started, window, cx));
            if shown.is_err() {
                return;
            }
            let code = status.await;
            if code.is_none() {
                let executor = cx.background_executor().clone();
                let reason = connection.closed();
                let reason = reason.with_timeout(REASON_TIMEOUT, &executor).await;
                let _ = this.update(cx, |this, _| this.lost = reason.ok());
            }
            exited(code);
        });
    }

    /// Prepares the log when the user wants one for this host. Without a log there must be
    /// no session either, so the task gives `None` when it cannot be written.
    fn start_log(
        &self,
        host: HostId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Task<Option<LogWriter>>> {
        let data = data(cx);
        let host = data.host(host)?;
        if data.effective(host).log_sessions != Some(true) {
            return None;
        }
        let log = SessionLog::new(host);
        let dir = log_dir(cx);
        let stored = store(cx).update(cx, |store, cx| {
            // The record holds the key, so the file is useless without it.
            store.change(cx, move |w| {
                let log = log?;
                w.put(&log)?;
                let dir = dir.ok_or(std::io::Error::from(std::io::ErrorKind::NotFound))?;
                log.create(&dir)
            })
        });
        Some(cx.spawn_in(window, async move |_, cx| {
            stored
                .await
                .inspect_err(|err| {
                    let _ = cx.update(|window, cx| {
                        let note =
                            Notification::error(vault_error(err, cx)).title(t(Msg::LogFailed, cx));
                        window.push_notification(note, cx);
                    });
                })
                .ok()
        }))
    }

    fn run(&mut self, started: Started, window: &mut Window, cx: &mut Context<Self>) {
        let (session, events) = started;
        let palette = terminal_palette(cx);
        let view = cx.new(|cx| TerminalView::new(session, events, palette, cx));
        let events = cx.subscribe_in(&view, window, |this, _, event, window, cx| match event {
            TerminalEvent::TitleChanged => cx.emit(PaneEvent::Changed),
            TerminalEvent::Typed(typed) => cx.emit(PaneEvent::Typed(typed.clone())),
            TerminalEvent::Ended(Some(0)) => cx.emit(PaneEvent::Closed),
            TerminalEvent::Ended(code) => this.on_end(*code, window, cx),
        });
        let running = State::Running {
            view,
            ended: None,
            _events: events,
        };
        self.set_state(running, window, cx);
    }

    fn on_end(&mut self, code: Option<u32>, window: &mut Window, cx: &mut Context<Self>) {
        let text = match (code, &self.lost) {
            (Some(code), _) => i18n(cx).text_with(Msg::TerminalExited, "code", code).into(),
            (None, Some(err)) => t(error_text(err), cx),
            (None, None) => t(Msg::TerminalExitedUnknown, cx),
        };
        let focused = has_focus(&self.focus, window, cx);
        if let State::Running { ended, .. } = &mut self.state {
            *ended = Some(text);
        }
        if focused {
            self.focus.focus(window, cx);
        }
        cx.emit(PaneEvent::Changed);
        cx.notify();
    }

    fn set_state(&mut self, state: State, window: &mut Window, cx: &mut Context<Self>) {
        // Other tabs keep the focus when something happens here in the background.
        let focused = has_focus(&self.focus, window, cx);
        self.state = state;
        if focused {
            self.focus_handle(cx).focus(window, cx);
        }
        cx.emit(PaneEvent::Changed);
        cx.notify();
    }

    fn is_over(&self) -> bool {
        matches!(
            self.state,
            State::Failed(_) | State::Running { ended: Some(_), .. }
        )
    }

    fn render_buttons(&self, cx: &mut Context<Self>) -> Div {
        let label = match self.source {
            Source::Local => Msg::Restart,
            Source::Host(_) => Msg::Reconnect,
        };
        h_flex()
            .gap_2()
            .child(
                Button::new("again")
                    .primary()
                    .small()
                    .label(t(label, cx))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.focus.focus(window, cx);
                        this.start(window, cx);
                    })),
            )
            .child(
                Button::new("close-pane")
                    .outline()
                    .small()
                    .label(t(Msg::TabClose, cx))
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(PaneEvent::Closed))),
            )
    }
}

/// What a host runs right after the login.
fn startup_script(host: HostId, cx: &App) -> Option<String> {
    let data = data(cx);
    let snippet = data.effective(data.host(host)?).startup_snippet?;
    data.snippet(snippet).map(|s| s.script.clone())
}

impl Render for Pane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match &self.state {
            // This is so fast that anything shown here would only flicker.
            State::Starting => div(),
            State::Dialing { dial, .. } => div().size_full().child(dial.clone()),
            State::Failed(error) => {
                let buttons = self.render_buttons(cx).into_any_element();
                let content = [error_line(error.clone(), cx), buttons];
                card(self.icon(), self.name.clone(), content, cx)
            }
            State::Running { view, ended, .. } => {
                let theme = cx.theme();
                let (border, background) = (theme.border, theme.sidebar);
                v_flex()
                    .size_full()
                    .child(div().flex_1().min_h_0().w_full().child(view.clone()))
                    .when_some(ended.clone(), |this, message| {
                        this.child(
                            h_flex()
                                .flex_shrink_0()
                                .px_3()
                                .py_2()
                                .gap_2()
                                .border_t_1()
                                .border_color(border)
                                .bg(background)
                                .text_sm()
                                .child(div().flex_1().min_w_0().child(message))
                                .child(self.render_buttons(cx)),
                        )
                    })
            }
        };
        div()
            .size_full()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                let enter = event.keystroke.key == "enter";
                if enter && this.is_over() && this.focus.is_focused(window) {
                    this.start(window, cx);
                }
            }))
            .child(content)
    }
}
