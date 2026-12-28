//! Connects to a saved host: shows the progress, asks what is missing and reports errors.
//! Terminals, file views and port forwards all start with it.

use std::cmp::Ordering;
use std::sync::Arc;

use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::notification::Notification;
use gpui::component::spinner::Spinner;
use gpui::component::{ActiveTheme as _, Icon, Sizable as _, WindowExt as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_i18n::Msg;
use termirust_ssh::{Connection, Error, Peer, Progress, Target};
use termirust_vault::HostId;

use crate::connect::{
    Asker, Field, Question, Remembered, Route, Trusted, Wanted, error_text, known_ids, remember,
    route, trust,
};
use crate::editor::vault_error;
use crate::i18n::{i18n, t};
use crate::question::{Answered, Keep, QuestionView};
use crate::store::{data, store};

pub enum DialEvent {
    Connected(Connection),
    /// The user does not want to connect any more.
    Closed,
}

enum State {
    Working,
    Asking {
        view: Entity<QuestionView>,
        _events: Subscription,
    },
    Failed(SharedString),
}

pub struct Dial {
    verify: Option<(String, termirust_vault::SshKey)>,
    pub(crate) username: String,
    host: HostId,
    /// Whether more than the output of a terminal is about to arrive.
    bulk: bool,
    pub mosh: bool,
    name: SharedString,
    state: State,
    step: Step,
    /// What is happening right now.
    status: Option<SharedString>,
    /// What the server wants to say before the login.
    banner: SharedString,
    /// Hosts of the current attempt, in the order they are reached.
    hosts: Vec<HostId>,
    /// Stored when they turned out to be right.
    remembered: Vec<Remembered>,
    focus: FocusHandle,
    _tasks: Vec<Task<()>>,
}

impl EventEmitter<DialEvent> for Dial {}

impl Focusable for Dial {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        match &self.state {
            State::Asking { view, .. } => view.focus_handle(cx),
            _ => self.focus.clone(),
        }
    }
}

/// Asks for the usernames that are not saved anywhere.
async fn complete(target: &mut Target, asker: &Asker) -> Result<(), Error> {
    let last = target.jumps.len();
    let hops = target.jumps.iter_mut().chain([&mut target.destination]);
    for (hop_index, hop) in hops.enumerate() {
        if !hop.username.is_empty() {
            continue;
        }
        let peer = Peer {
            endpoint: hop.endpoint.clone(),
            username: String::new(),
            hop_index,
            is_destination: hop_index == last,
        };
        let field = Field {
            label: String::new(),
            masked: false,
        };
        let answer = asker
            .login(peer, Wanted::Username, String::new(), vec![field])
            .await
            .ok_or(Error::Cancelled)?;
        let name = answer.first().ok_or(Error::Cancelled)?;
        hop.username = name.expose().trim().to_owned();
    }
    Ok(())
}

/// Whether the focus is somewhere inside a view that tracks `focus`.
pub fn has_focus(focus: &FocusHandle, window: &Window, cx: &App) -> bool {
    focus.is_focused(window) || focus.contains_focused(window, cx)
}

/// What is shown in the middle of an otherwise empty view.
pub fn card(
    icon: IconName,
    name: SharedString,
    content: impl IntoIterator<Item = AnyElement>,
    cx: &App,
) -> Div {
    v_flex()
        .size_full()
        .items_center()
        .justify_center()
        .p_6()
        .child(
            v_flex()
                .w_full()
                .max_w(px(460.))
                .gap_4()
                .child(Icon::new(icon).large().text_color(cx.theme().primary))
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(name),
                )
                .children(content),
        )
}

/// The steps to a usable terminal, in this order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    Connect,
    SignIn,
    Open,
}

/// Shows how far a connection is. `status` says what is happening in the current step, and
/// `last` is the final step: files and port forwards need no terminal.
pub fn progress(
    name: SharedString,
    step: Step,
    last: Step,
    status: Option<SharedString>,
    close: Button,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    let steps = [
        (Step::Connect, Msg::StepConnect),
        (Step::SignIn, Msg::StepSignIn),
        (Step::Open, Msg::StepOpen),
    ]
    .into_iter()
    .filter(|(each, _)| *each <= last)
    .map(|(each, label)| {
        let mark = match each.cmp(&step) {
            Ordering::Less => Icon::new(IconName::CircleCheck)
                .small()
                .text_color(theme.success)
                .into_any_element(),
            Ordering::Equal => Spinner::new().small().into_any_element(),
            Ordering::Greater => div()
                .size_2()
                .rounded_full()
                .bg(theme.muted_foreground.opacity(0.4))
                .into_any_element(),
        };
        let status = status.clone().filter(|_| each == step);
        h_flex()
            .gap_3()
            .text_sm()
            .when(each != step, |row| row.text_color(theme.muted_foreground))
            .child(
                h_flex()
                    .flex_shrink_0()
                    .size_4()
                    .justify_center()
                    .child(mark),
            )
            .child(
                div()
                    .min_w_0()
                    .child(status.unwrap_or_else(|| t(label, cx))),
            )
    });
    let steps = v_flex().id("connecting").gap_3().children(steps);
    let content = [
        steps.test_support().into_any_element(),
        h_flex().child(close).into_any_element(),
    ];
    card(IconName::Server, name, content, cx)
}

pub fn error_line(error: SharedString, cx: &App) -> AnyElement {
    div()
        .text_sm()
        .text_color(cx.theme().danger)
        .child(error)
        .into_any_element()
}

impl Dial {
    /// For a terminal.
    pub fn new(host: HostId, window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::with(host, false, None, window, cx)
    }

    /// For files and port forwards.
    pub fn bulk(host: HostId, window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::with(host, true, None, window, cx)
    }

    pub(crate) fn for_key(
        host: HostId,
        verify: Option<(String, termirust_vault::SshKey)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::with(host, true, verify, window, cx)
    }
    fn with(
        host: HostId,
        bulk: bool,
        verify: Option<(String, termirust_vault::SshKey)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let name = data(cx).host(host).map(|h| h.name().to_owned());
        let mut this = Self {
            verify,
            username: String::new(),
            host,
            bulk,
            mosh: false,
            name: name.unwrap_or_default().into(),
            state: State::Working,
            step: Step::Connect,
            status: None,
            banner: SharedString::default(),
            hosts: Vec::new(),
            remembered: Vec::new(),
            focus: cx.focus_handle(),
            _tasks: Vec::new(),
        };
        // An attempt holds passwords and keys, which must be gone after locking.
        cx.observe_in(&store(cx), window, |this, store, window, cx| {
            let failed = matches!(this.state, State::Failed(_));
            if !store.read(cx).is_open() && !failed {
                this._tasks.clear();
                this.verify = None;
                this.remembered.clear();
                let text = t(Msg::VaultErrorLocked, cx);
                this.set_state(State::Failed(text), window, cx);
            }
        })
        .detach();
        this.start(window, cx);
        this
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.remembered.clear();
        self.step = Step::Connect;
        self.status = None;
        self.banner = SharedString::default();
        self.set_state(State::Working, window, cx);
        // Dropping the old tasks also ends an attempt that is still running.
        self._tasks = match route(data(cx), self.host) {
            Ok(route) if self.bulk && route.mosh => {
                self.set_state(State::Failed(t(Msg::ErrorNotSsh, cx)), window, cx);
                Vec::new()
            }
            Ok(route) => self.dial(route, window, cx),
            Err(msg) => {
                self.set_state(State::Failed(t(msg, cx)), window, cx);
                Vec::new()
            }
        };
    }

    fn dial(&mut self, route: Route, window: &mut Window, cx: &mut Context<Self>) -> Vec<Task<()>> {
        let Route {
            mut target,
            mosh,
            hosts,
            passwords,
        } = route;
        self.hosts = hosts;
        self.mosh = mosh;
        target.bulk = self.bulk;
        if let Some((user, key)) = &self.verify {
            target.destination.username = user.clone();
            target.destination.auth = vec![termirust_ssh::Auth::Key {
                private_key: crate::connect::secret(&key.private),
                passphrase: key.passphrase.as_ref().map(crate::connect::secret),
                certificate: None,
            }];
            target.agent_forwarding = false;
            target.require_credential = true;
        }
        let trusted = Arc::new(Trusted::new(&data(cx).known_hosts));
        let (ask, questions) = async_channel::unbounded();
        let (report, progress) = async_channel::unbounded();
        let asker = Arc::new(Asker::new(ask, trusted.clone(), passwords));

        let asking = cx.spawn_in(window, async move |this, cx| {
            while let Ok(question) = questions.recv().await {
                let shown = this.update_in(cx, |this, window, cx| this.ask(question, window, cx));
                if shown.is_err() {
                    break;
                }
            }
        });
        let reporting = cx.spawn(async move |this, cx| {
            while let Ok(progress) = progress.recv().await {
                let shown = this.update(cx, |this, cx| this.on_progress(&progress, cx));
                if shown.is_err() {
                    break;
                }
            }
        });
        let detected = asker.clone();
        let connecting = cx.background_spawn(async move {
            complete(&mut target, &asker).await?;
            let username = target.destination.username.clone();
            termirust_ssh::connect(target, trusted, asker, Some(report))
                .await
                .map(|conn| (conn, username))
        });
        let main = cx.spawn_in(window, async move |this, cx| {
            let result = connecting.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok((connection, username)) => {
                    this.username = username;
                    this.keep_answers(window, cx);
                    if let Some(system) = detected.system.get().copied().flatten() {
                        crate::system::detect(
                            this.host,
                            crate::system::Detection::Identified(system),
                            cx,
                        );
                    }
                    cx.emit(DialEvent::Connected(connection));
                }
                Err(err) => {
                    this.remembered.clear();
                    let text = t(
                        if this.verify.is_some() && matches!(err, Error::AuthFailed { .. }) {
                            Msg::KeyRefused
                        } else {
                            error_text(&err)
                        },
                        cx,
                    );
                    this.set_state(State::Failed(text), window, cx);
                }
            });
        });
        vec![asking, reporting, main]
    }

    fn on_progress(&mut self, progress: &Progress, cx: &mut Context<Self>) {
        let (step, msg, peer) = match progress {
            Progress::Banner(_, text) => {
                self.banner = text.trim().to_owned().into();
                cx.notify();
                return;
            }
            Progress::Connecting(peer) => (Step::Connect, Msg::ConnectingTo, peer),
            Progress::Authenticating(peer) | Progress::Connected(peer) => {
                (Step::SignIn, Msg::SigningInTo, peer)
            }
        };
        let host = peer.endpoint.host.as_str();
        self.step = step;
        self.status = Some(i18n(cx).text_with(msg, "host", host).into());
        cx.notify();
    }

    fn ask(&mut self, question: Question, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.new(|cx| {
            let mut view = QuestionView::new(question, window, cx);
            // Remembering a passphrase normally updates the current login's key.
            view.allow_remember = self.verify.is_none();
            view
        });
        let events = cx.subscribe_in(&view, window, |this, _, Answered(keep), window, cx| {
            match keep {
                Some(Keep::HostKey { endpoint, key }) => {
                    let old = known_ids(data(cx), endpoint);
                    let (endpoint, key) = (endpoint.clone(), key.clone());
                    save(window, cx, move |w| trust(w, &old, &endpoint, key));
                }
                Some(Keep::Login {
                    peer,
                    wanted,
                    answer,
                }) => {
                    if let Some(&host) = this.hosts.get(peer.hop_index) {
                        this.remembered.push(Remembered {
                            host,
                            wanted: *wanted,
                            answer: answer.clone(),
                        });
                    }
                }
                None => {}
            }
            this.set_state(State::Working, window, cx);
        });
        let asking = State::Asking {
            view,
            _events: events,
        };
        self.set_state(asking, window, cx);
    }

    /// Stores what the user wanted to keep now that it is known to be right.
    fn keep_answers(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let answers = std::mem::take(&mut self.remembered);
        if answers.is_empty() {
            return;
        }
        let (hosts, identities, keys) = remember(data(cx), answers);
        save(window, cx, move |w| {
            hosts.iter().try_for_each(|host| w.put(host))?;
            identities.iter().try_for_each(|login| w.put(login))?;
            keys.iter().try_for_each(|key| w.put(key))
        });
    }

    fn set_state(&mut self, state: State, window: &mut Window, cx: &mut Context<Self>) {
        // Other views keep the focus when something happens here in the background.
        let focused = has_focus(&self.focus, window, cx);
        self.state = state;
        if focused {
            self.focus_handle(cx).focus(window, cx);
        }
        cx.notify();
    }
}

fn save(
    window: &mut Window,
    cx: &mut Context<Dial>,
    change: impl FnOnce(&termirust_vault::Writer<'_>) -> termirust_vault::Result<()> + Send + 'static,
) {
    let stored = store(cx).update(cx, |store, cx| store.change(cx, change));
    cx.spawn_in(window, async move |_, cx| {
        if let Err(err) = stored.await {
            let _ = cx.update(|window, cx| {
                let note = Notification::error(vault_error(&err, cx));
                window.push_notification(note, cx);
            });
        }
    })
    .detach();
}

impl Render for Dial {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let close = Button::new("close-dial")
            .outline()
            .label(t(Msg::Cancel, cx))
            .on_click(cx.listener(|_, _, _, cx| cx.emit(DialEvent::Closed)));
        let content = match &self.state {
            State::Asking { view, .. } => div().size_full().child(view.clone()),
            State::Working => {
                let last = if self.bulk { Step::SignIn } else { Step::Open };
                let status = self.status.clone();
                progress(self.name.clone(), self.step, last, status, close, cx)
            }
            State::Failed(error) => {
                let again = Button::new("again")
                    .primary()
                    .label(t(Msg::Reconnect, cx))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.focus.focus(window, cx);
                        this.start(window, cx);
                    }));
                let buttons = h_flex().gap_2().child(again).child(close);
                let content = [error_line(error.clone(), cx), buttons.into_any_element()];
                card(IconName::Server, self.name.clone(), content, cx)
            }
        };
        v_flex()
            .size_full()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                let failed = matches!(this.state, State::Failed(_));
                if failed && event.keystroke.key == "enter" && this.focus.is_focused(window) {
                    cx.stop_propagation();
                    this.start(window, cx);
                }
            }))
            .when(!self.banner.is_empty(), |this| {
                this.child(
                    div()
                        .id("banner")
                        .flex_shrink_0()
                        .w_full()
                        .max_h(px(160.))
                        .overflow_y_scroll()
                        .p_3()
                        .border_b_1()
                        .border_color(cx.theme().border)
                        .text_xs()
                        .font_family(cx.theme().mono_font_family.clone())
                        .child(self.banner.clone()),
                )
            })
            .child(content.flex_1().min_h_0())
    }
}
