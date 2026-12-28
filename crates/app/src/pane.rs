//! One terminal with everything around it: connecting, errors and what happens after the
//! program or the connection ended.

use std::sync::Arc;
use std::time::Duration;

use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::notification::Notification;
use gpui::component::spinner::Spinner;
use gpui::component::{ActiveTheme as _, Sizable as _, WindowExt as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::{FutureExt as _, *};
use termirust_console::serial::Break;
use termirust_i18n::Msg;
use termirust_ssh::{Connection, Error};
use termirust_terminal::{Backend, Palette, Session, SessionEvent, TermSize, local};
use termirust_vault::{Host, HostId, LogWriter, SessionLog};

use crate::connect::error_text;
use crate::dial::{Dial, DialEvent, Step, card, error_line, has_focus, progress};
use crate::editor::vault_error;
use crate::i18n::{i18n, t};
use crate::line::{Cancel, Line, error_text as line_error, line, send_break};
use crate::mosh;
use crate::recording::{Stopped, log_dir, record};
use crate::store::{data, store};
use crate::terminal_view::{SCROLLBACK, TerminalEvent, TerminalView, Typed};
use crate::theme::terminal_palette;

/// Servers can take a while until they show a prompt, but some never show anything.
const FIRST_OUTPUT_TIMEOUT: Duration = Duration::from_secs(10);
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
    /// Something in the pane got the focus.
    Focused,
}

enum State {
    /// The program is about to start.
    Starting,
    /// A connection that asks nothing is being opened.
    Opening {
        status: SharedString,
        _cancel: Cancel,
    },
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

/// Gives `None` when the log cannot be written.
type OpenLog = Task<Option<LogWriter>>;
type Started = (Session, async_channel::Receiver<SessionEvent>);

pub struct Pane {
    source: Source,
    name: SharedString,
    state: State,
    /// Why the connection ended.
    lost: Option<Msg>,
    silent: bool,
    /// Runs out while the server has not shown anything yet.
    waiting: Option<Task<()>>,
    /// Only serial lines have it.
    break_signal: Option<Arc<Break>>,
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
            silent: false,
            waiting: None,
            break_signal: None,
            focus: cx.focus_handle(),
            _task: Task::ready(()),
        };
        cx.on_focus_in(&this.focus, window, |_, _, cx| cx.emit(PaneEvent::Focused))
            .detach();
        this.start(window, cx);
        this
    }

    pub fn source(&self) -> Source {
        self.source
    }

    #[cfg(test)]
    pub fn palette(&self, cx: &App) -> termirust_terminal::Palette {
        self.terminal()
            .expect("terminal")
            .read(cx)
            .palette()
            .clone()
    }
    pub(crate) fn terminal(&self) -> Option<&Entity<TerminalView>> {
        match &self.state {
            State::Running {
                view, ended: None, ..
            } => Some(view),
            _ => None,
        }
    }

    pub fn is_running(&self) -> bool {
        self.terminal().is_some()
    }

    /// Takes input that was typed into another pane.
    pub fn receive(&mut self, typed: &Typed, cx: &mut Context<Self>) {
        if let Some(terminal) = self.terminal() {
            terminal.update(cx, |terminal, cx| terminal.receive(typed, cx));
            self.show_terminal(cx);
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
        self.silent = false;
        self.waiting = None;
        self.break_signal = None;
        let line = match self.source {
            Source::Local => None,
            Source::Host(id) => data(cx).host(id).and_then(|host| line(data(cx), host)),
        };
        match self.source {
            _ if let Some(line) = line => match line {
                Ok(line) => self.start_line(line, window, cx),
                Err(msg) => self.set_state(State::Failed(t(msg, cx)), window, cx),
            },
            Source::Local => self.start_local(window, cx),
            Source::Host(host) => {
                let dial = cx.new(|cx| Dial::new(host, window, cx));
                let events =
                    cx.subscribe_in(&dial, window, |this, dial, event, window, cx| match event {
                        DialEvent::Connected(connection) if dial.read(cx).mosh => {
                            this.start_mosh(connection.clone(), window, cx);
                        }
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

    fn start_mosh(&mut self, connection: Connection, window: &mut Window, cx: &mut Context<Self>) {
        self.set_state(State::Starting, window, cx);
        let palette = terminal_palette(cx);
        let link = termirust_mosh::Link::default();
        let executor = cx.background_executor().clone();
        let opened = cx.background_spawn(mosh::open(connection.clone(), link.clone()));
        self._task = cx.spawn_in(window, async move |this, cx| {
            let started = async {
                let (backend, exit) = opened
                    .with_timeout(Duration::from_secs(30), &executor)
                    .await
                    .map_err(|_| Msg::MoshServer)??;
                let started = Self::begin(&this, backend, palette, cx)
                    .await
                    .map_err(|e| error_text(&e))?;
                Ok::<_, Msg>((started, exit))
            };
            let (started, exit) = match started.await {
                Ok(result) => result,
                Err(msg) => {
                    let _ = this.update_in(cx, |this, window, cx| {
                        this.set_state(State::Failed(t(msg, cx)), window, cx);
                    });
                    return;
                }
            };
            let exited = started.0.exit_notifier();
            let shown = this.update_in(cx, |this, window, cx| {
                this.run(started, window, cx);
                if let Source::Host(host) = this.source {
                    crate::system::detect(host, crate::system::Detection::Probe(connection), cx);
                }
                this.wait_for_output(cx);
            });
            if shown.is_err() {
                return;
            }
            let since = std::time::Instant::now();
            while exit
                .recv()
                .with_timeout(Duration::from_secs(1), &executor)
                .await
                .is_err()
            {
                let silent = mosh::silent(link.status(), since.elapsed());
                let _ = this.update(cx, |this, cx| {
                    if this.silent != silent {
                        this.silent = silent;
                        cx.notify();
                    }
                });
            }
            let _ = this.update(cx, |this, _| {
                this.silent = false;
                use termirust_mosh::{End, Phase};
                this.lost = match link.status().phase {
                    Phase::Closed(End::Remote) => None,
                    Phase::Closed(End::NoReply) => Some(Msg::MoshNoReply),
                    Phase::Closed(End::Protocol) => Some(Msg::SshErrorProtocol),
                    _ => Some(Msg::SshErrorDisconnected),
                };
            });
            exited(None);
        });
    }

    fn start_shell(&mut self, connection: Connection, window: &mut Window, cx: &mut Context<Self>) {
        self.set_state(State::Starting, window, cx);
        let palette = terminal_palette(cx);
        let opened = cx.background_spawn(async move {
            let shell = connection.open_shell(TermSize::default()).await?;
            Ok::<_, Error>((shell, connection))
        });
        self._task = cx.spawn_in(window, async move |this, cx| {
            let started = async {
                let ((backend, status), connection) = opened.await?;
                let started = Self::begin(&this, backend, palette, cx).await?;
                Ok::<_, Error>((started, connection, status))
            };
            let (started, connection, status) = match started.await {
                Ok(started) => started,
                Err(err) => {
                    let _ = this.update_in(cx, |this, window, cx| {
                        let text = t(error_text(&err), cx);
                        this.set_state(State::Failed(text), window, cx);
                    });
                    return;
                }
            };
            let exited = started.0.exit_notifier();
            let shown = this.update_in(cx, |this, window, cx| {
                this.run(started, window, cx);
                if let Source::Host(host) = this.source {
                    crate::system::detect(
                        host,
                        crate::system::Detection::Probe(connection.clone()),
                        cx,
                    );
                }
                this.wait_for_output(cx);
            });
            if shown.is_err() {
                return;
            }
            let code = status.await;
            if code.is_none() {
                let executor = cx.background_executor().clone();
                let reason = connection.closed();
                let reason = reason.with_timeout(REASON_TIMEOUT, &executor).await;
                let reason = reason.ok().map(|err| error_text(&err));
                let _ = this.update(cx, |this, _| this.lost = reason);
            }
            exited(code);
        });
    }

    fn start_line(&mut self, line: Line, window: &mut Window, cx: &mut Context<Self>) {
        let cancel = Cancel::default();
        let cancelled = cancel.0.clone();
        let opening = State::Opening {
            status: i18n(cx)
                .text_with(Msg::ConnectingTo, "host", line.target())
                .into(),
            _cancel: cancel,
        };
        self.set_state(opening, window, cx);
        let palette = terminal_palette(cx);
        let (send, opened) = async_channel::bounded(1);
        // It can block for a long time, which the threads of the executor are not meant for.
        let spawned = std::thread::Builder::new()
            .name("open-line".into())
            .spawn(move || {
                let _ = send.send_blocking(line.open(&cancelled));
            });
        self._task = cx.spawn_in(window, async move |this, cx| {
            let started = async {
                spawned.map_err(|_| Msg::SshErrorProtocol)?;
                let opened = opened.recv().await.map_err(|_| Msg::SshErrorProtocol)?;
                let opened = opened.map_err(|err| line_error(&err))?;
                let started = Self::begin(&this, opened.backend, palette, cx).await;
                let started = started.map_err(|err| error_text(&err))?;
                Ok::<_, Msg>((started, opened.exit, opened.break_signal))
            };
            let (started, exit, break_signal) = match started.await {
                Ok(started) => started,
                Err(msg) => {
                    let _ = this.update_in(cx, |this, window, cx| {
                        this.set_state(State::Failed(t(msg, cx)), window, cx);
                    });
                    return;
                }
            };
            let exited = started.0.exit_notifier();
            let shown = this.update_in(cx, |this, window, cx| {
                this.break_signal = break_signal;
                this.run(started, window, cx);
            });
            if shown.is_err() {
                return;
            }
            let _ = exit.recv().await;
            let _ = this.update(cx, |this, _| {
                this.lost = Some(Msg::SshErrorDisconnected);
                this.break_signal = None;
            });
            exited(None);
        });
    }

    /// Starts the terminal for a new connection.
    async fn begin(
        this: &WeakEntity<Self>,
        mut backend: Backend,
        palette: Palette,
        cx: &mut AsyncWindowContext,
    ) -> Result<Started, Error> {
        let prepared = this.update_in(cx, |this, window, cx| this.prepare(window, cx));
        let (script, log) = prepared.map_err(|_| Error::Cancelled)??;
        if let Some(log) = log {
            let log = log.await.ok_or(Error::Cancelled)?;
            let recorded = record(backend.reader, log).map_err(|_| Error::Runtime)?;
            backend.reader = recorded.0;
            watch_log(recorded.1, cx);
        }
        let started = cx.background_spawn(async move {
            let started = Session::new(backend, TermSize::default(), palette, SCROLLBACK)?;
            if let Some(script) = script {
                started.0.run(&script);
            }
            Ok::<_, std::io::Error>(started)
        });
        started.await.map_err(|_| Error::Runtime)
    }

    pub fn can_break(&self) -> bool {
        self.break_signal.is_some()
    }

    /// Interrupts the device at the other end of a serial line.
    pub fn send_break(&self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(signal) = self.break_signal.clone() else {
            return;
        };
        let sent = cx.background_spawn(async move { send_break(&signal) });
        cx.spawn_in(window, async move |_, cx| {
            if let Err(err) = sent.await {
                let _ = cx.update(|window, cx| {
                    let note = Notification::error(t(line_error(&err), cx));
                    window.push_notification(note, cx);
                });
            }
        })
        .detach();
    }

    /// What belongs to a new shell: the startup script, and the log if the user wants one.
    /// Without the host's settings nobody knows, so there must be no session either. They are
    /// gone after locking the vault or deleting the host in the meantime.
    fn prepare(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<(Option<String>, Option<OpenLog>), Error> {
        let Source::Host(id) = self.source else {
            return Ok((None, None));
        };
        let data = data(cx);
        let host = data.host(id).ok_or(Error::Cancelled)?.clone();
        let settings = data.effective(&host);
        let snippet = settings
            .startup_snippet
            .and_then(|id| data.snippet(id))
            .cloned();
        let script = snippet.and_then(|snippet| {
            crate::variables::Script::parse(&snippet.script)
                .defaults()
                .or_else(|| {
                    window.push_notification(Notification::info(t(Msg::SkipStartup, cx)), cx);
                    None
                })
        });
        let wanted = settings.log_sessions == Some(true);
        let log = wanted.then(|| Self::start_log(&host, window, cx));
        Ok((script, log))
    }

    fn start_log(host: &Host, window: &mut Window, cx: &mut Context<Self>) -> OpenLog {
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
        cx.spawn_in(window, async move |_, cx| {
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
        })
    }

    fn run(&mut self, started: Started, window: &mut Window, cx: &mut Context<Self>) {
        if let Source::Host(host) = self.source {
            crate::store::connected(host, cx);
        }
        let (session, events) = started;
        let palette = terminal_palette(cx);
        let view = cx.new(|cx| TerminalView::new(session, events, palette, Some(self.source), cx));
        let events = cx.subscribe_in(&view, window, |this, _, event, window, cx| match event {
            TerminalEvent::TitleChanged => cx.emit(PaneEvent::Changed),
            TerminalEvent::Output => this.show_terminal(cx),
            TerminalEvent::Typed(typed) => {
                this.show_terminal(cx);
                cx.emit(PaneEvent::Typed(typed.clone()));
            }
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

    /// Keeps the progress on screen instead of an empty terminal.
    fn wait_for_output(&mut self, cx: &mut Context<Self>) {
        self.waiting = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(FIRST_OUTPUT_TIMEOUT).await;
            let _ = this.update(cx, |this, cx| this.show_terminal(cx));
        }));
        cx.notify();
    }

    fn show_terminal(&mut self, cx: &mut Context<Self>) {
        if self.waiting.take().is_some() {
            cx.notify();
        }
    }

    /// For a host whose login is done.
    fn render_opening(&self, cx: &mut Context<Self>) -> Div {
        let close = Button::new("close-pane")
            .outline()
            .label(t(Msg::Cancel, cx))
            .on_click(cx.listener(|_, _, _, cx| cx.emit(PaneEvent::Closed)));
        progress(self.name.clone(), Step::Open, Step::Open, None, close, cx)
    }

    fn on_end(&mut self, code: Option<u32>, window: &mut Window, cx: &mut Context<Self>) {
        let text = match (code, &self.lost) {
            (Some(code), _) => i18n(cx).text_with(Msg::TerminalExited, "code", code).into(),
            (None, Some(msg)) => t(*msg, cx),
            (None, None) => t(Msg::TerminalExitedUnknown, cx),
        };
        self.waiting = None;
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

    /// Whether Enter starts again. The last output can have the focus too.
    fn enter_starts(&self, window: &Window, cx: &App) -> bool {
        match &self.state {
            State::Failed(_) => self.focus.is_focused(window),
            State::Running {
                view,
                ended: Some(_),
                ..
            } => self.focus.is_focused(window) || view.focus_handle(cx).is_focused(window),
            _ => false,
        }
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

/// Tells the user when a session goes on without being recorded.
fn watch_log(stopped: async_channel::Receiver<Stopped>, cx: &mut AsyncWindowContext) {
    cx.spawn(async move |cx| {
        let Ok(reason) = stopped.recv().await else {
            return;
        };
        let _ = cx.update(|window, cx| {
            let text = match reason {
                Stopped::Full => t(Msg::LogFull, cx),
                Stopped::Failed(err) => vault_error(&err, cx),
            };
            let note = Notification::warning(text).title(t(Msg::LogStopped, cx));
            window.push_notification(note.autohide(false), cx);
        });
    })
    .detach();
}

impl Render for Pane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match &self.state {
            State::Starting => match self.source {
                // This is so fast that anything shown here would only flicker.
                Source::Local => div(),
                Source::Host(_) => self.render_opening(cx),
            },
            State::Dialing { dial, .. } => div().size_full().child(dial.clone()),
            State::Opening { status, .. } => {
                let progress = h_flex()
                    .gap_2()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child(Spinner::new().small())
                    .child(status.clone());
                let close = Button::new("close-pane")
                    .outline()
                    .label(t(Msg::Cancel, cx))
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(PaneEvent::Closed)));
                let content = [progress, h_flex().child(close)].map(Div::into_any_element);
                card(self.icon(), self.name.clone(), content, cx)
            }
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
                    .child(
                        div()
                            .relative()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .child(view.clone())
                            .when(self.waiting.is_some(), |this| {
                                let view = view.clone();
                                this.child(
                                    self.render_opening(cx)
                                        .absolute()
                                        .inset_0()
                                        .bg(cx.theme().background)
                                        .occlude()
                                        // What is typed goes to the terminal below.
                                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                                            view.focus_handle(cx).focus(window, cx);
                                        }),
                                )
                            }),
                    )
                    .when(self.silent && ended.is_none(), |this| {
                        this.child(
                            div()
                                .px_3()
                                .py_2()
                                .text_sm()
                                .bg(background)
                                .child(t(Msg::MoshSilent, cx)),
                        )
                    })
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
                if enter && this.enter_starts(window, cx) {
                    this.start(window, cx);
                }
            }))
            .child(content)
    }
}
