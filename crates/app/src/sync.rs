//! Keeps the vault in sync in the background. A thread waits for the network, and this
//! entity shows what it does. Without an account there is no thread and no traffic.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gpui::component::WindowExt as _;
use gpui::component::notification::Notification;
use gpui::*;
use jiff::Timestamp;
use termirust_i18n::Msg;
use termirust_sync_client::{
    Choice, Compare, Engine, Error, Fault, Hash, Id, News, Problem, Recovery, Report, Result,
    SignIn, Status, Transport, join,
};
use termirust_vault::Vault;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::editor::vault_error;
use crate::i18n::{i18n, t};
use crate::store::{State, store};

/// Makes the connection to the server. Tests use another one.
pub type Connect = Arc<dyn Fn() -> Box<dyn Transport> + Send + std::marker::Sync>;

/// After a change, so that several quick ones go out together.
const SETTLE: Duration = Duration::from_secs(2);
const INTERVAL: Duration = Duration::from_secs(50);
/// While another computer is on its way. The server allows 20 logins a minute.
const ASK_AGAIN: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 4000 });
const LONGEST_RETRY: Duration = Duration::from_secs(300);
/// Nobody may be there any more.
const LONGEST_QUESTION: Duration = Duration::from_secs(300);
/// Also when the server says that it can be asked again at once.
const SHORTEST_PAUSE: Duration = Duration::from_secs(1);

pub enum Command {
    /// The user wants it now.
    Sync,
    /// Something changed here. Goes out as soon as the server may be asked again.
    Changed,
    Secrets(bool),
    Remove(Vec<Id>),
    /// Goes on without content that cannot be used.
    Repair,
    /// Takes a snapshot with other content than expected.
    Accept,
    Endpoint(String),
    Invite,
    Join(String),
    /// Opens the account with a recovery code, to show what is there. The second is the code of
    /// a server that has moved since, or empty.
    Recover(String, String),
    /// Goes through with what [`Found::id`] names. Whether secrets are synced only matters
    /// without any content.
    Restore(u64, bool),
    /// Drops what the recovery code has opened.
    Forget,
    /// Makes this computer a part of the account that the password opens.
    SignIn {
        address: String,
        name: String,
        password: Zeroizing<String>,
    },
    /// Sets the password for new computers.
    SetPassword {
        name: String,
        password: Zeroizing<String>,
    },
    NoPassword,
}

/// Two computers on the way to know each other.
pub enum Pairing {
    /// Nothing to do for the user yet.
    Waiting,
    /// To enter on the other computer.
    Code(String),
    /// To compare on both.
    Digits(String),
    /// The server says that it is at another address than the one the user entered.
    Elsewhere(String),
}

#[derive(Clone, Copy)]
pub struct Found {
    /// The command that opened it, so that nothing else is restored by mistake.
    pub id: u64,
    /// `None` when there is content, but nothing of it can be read.
    pub records: Option<usize>,
    pub fault: Option<Fault>,
}

enum Event {
    Pairing(Pairing),
    Found(Option<Found>),
    Finished {
        result: Result<Report>,
        status: Box<Result<Option<Status>>>,
        /// Whether the vault may have other content now, also when the rest failed.
        changed: bool,
        is_command: bool,
    },
}

struct Worker {
    commands: Sender<(u64, Command)>,
    answers: Sender<(u64, bool)>,
    _events: Task<()>,
}

pub struct Sync {
    connect: Connect,
    /// `None` when syncing is off or the vault is not open.
    pub status: Option<Status>,
    /// Whether only hosts that the user picks are synced. Also without an account.
    pub picked: bool,
    pub busy: bool,
    pub synced: Option<Timestamp>,
    pub error: Option<Error>,
    /// Whether the error is about something the user did. A later round does not clear it.
    is_answer: bool,
    /// Counts commands, so that an answer only counts for the one it was meant for.
    count: u64,
    /// The content of the store that the last round knew about.
    revision: u64,
    pub problem: Option<Problem>,
    pub too_large: usize,
    pub pairing: Option<Pairing>,
    pub found: Option<Found>,
    /// Another computer removed this one, and nobody was told yet.
    was_removed: bool,
    worker: Option<Worker>,
    settle: Option<Task<()>>,
    was_open: bool,
    _store: Subscription,
}

struct Current(Entity<Sync>);

impl Global for Current {}

pub fn init(connect: Connect, cx: &mut App) {
    let sync = cx.new(|cx| Sync {
        connect,
        status: None,
        picked: false,
        busy: false,
        synced: None,
        error: None,
        is_answer: false,
        count: 0,
        revision: 0,
        problem: None,
        too_large: 0,
        pairing: None,
        found: None,
        was_removed: false,
        worker: None,
        settle: None,
        was_open: false,
        _store: cx.observe(&store(cx), |this: &mut Sync, _, cx| this.on_store(cx)),
    });
    cx.set_global(Current(sync));
}

pub fn sync(cx: &App) -> Entity<Sync> {
    cx.global::<Current>().0.clone()
}

pub fn send(command: Command, cx: &mut App) {
    sync(cx).update(cx, |sync, cx| sync.send(command, cx));
}

pub fn error_text(err: &Error, cx: &App) -> SharedString {
    let msg = match err {
        Error::Vault(err) => return vault_error(err, cx),
        Error::Offline(reason) => {
            return i18n(cx)
                .text_with(Msg::SyncErrorOffline, "reason", reason.clone())
                .into();
        }
        Error::Refused(status) => {
            return i18n(cx)
                .text_with(Msg::SyncErrorRefused, "status", status.to_string())
                .into();
        }
        Error::Busy { .. } => Msg::SyncErrorBusy,
        Error::Full => Msg::SyncErrorFull,
        Error::Removed => Msg::SyncErrorRemoved,
        Error::Left => Msg::SyncErrorLeft,
        Error::Rollback => Msg::SyncErrorRollback,
        Error::WrongCode => Msg::SyncErrorCode,
        Error::Expired => Msg::SyncErrorExpired,
        Error::Cancelled => Msg::SyncErrorCancelled,
        Error::Paused => Msg::SyncErrorPaused,
        Error::TooOften => Msg::SyncErrorTooOften,
        Error::Changed => Msg::SyncErrorChanged,
        Error::BadAddress => Msg::SyncErrorAddress,
        Error::BadName => Msg::SyncErrorName,
        Error::WeakPassword => Msg::SyncErrorWeak,
        Error::WrongPassword => Msg::SyncErrorPassword,
        Error::NameTaken => Msg::SyncErrorTaken,
        Error::NoRoom => Msg::SyncErrorRoom,
        Error::Locked => Msg::SyncErrorLocked,
        Error::OldServer => Msg::SyncErrorOldServer,
        Error::Off | Error::Protocol(_) => Msg::SyncErrorAnswer,
    };
    t(msg, cx)
}

impl Sync {
    fn on_store(&mut self, cx: &mut Context<Self>) {
        let store = store(cx).read(cx);
        let is_open = store.is_open();
        let is_new = std::mem::replace(&mut self.revision, store.revision) != store.revision;
        if is_open == self.was_open {
            if self.status.is_some() && is_new {
                self.sync_soon(cx);
            }
            return;
        }
        self.was_open = is_open;
        if is_open {
            self.refresh(cx);
        } else {
            self.stop();
            self.status = None;
            cx.notify();
        }
    }

    /// The thread ends with its current request, because the vault is closed for it too.
    fn stop(&mut self) {
        self.worker = None;
        self.settle = None;
        self.busy = false;
        self.problem = None;
        self.pairing = None;
        self.found = None;
        self.error = None;
    }

    /// Reads what the vault knows about syncing, and starts when it is on.
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        let State::Open(vault) = &store(cx).read(cx).state else {
            return;
        };
        let vault = vault.clone();
        let read = cx.background_spawn(async move {
            Ok::<_, Error>((Status::read(&vault)?, Status::is_picked(&vault)?))
        });
        cx.spawn(async move |this, cx| {
            let status = read.await;
            let _ = this.update(cx, |this, cx| {
                match status {
                    Ok((status, picked)) => (this.status, this.picked) = (status, picked),
                    Err(err) => this.error = Some(err),
                }
                if this.status.is_some() && this.worker.is_none() {
                    this.send(Command::Sync, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// After an account was set up on this computer.
    pub fn set_up(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        self.send(Command::Sync, cx);
        self.refresh(cx);
    }

    fn sync_soon(&mut self, cx: &mut Context<Self>) {
        self.settle = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(SETTLE).await;
            let _ = this.update(cx, |this, cx| this.send(Command::Changed, cx));
        }));
    }

    fn send(&mut self, command: Command, cx: &mut Context<Self>) {
        let State::Open(vault) = &store(cx).read(cx).state else {
            return;
        };
        if self.worker.is_none() {
            self.worker = Some(Self::start(vault.clone(), self.connect.clone(), cx));
        }
        if !matches!(command, Command::Changed | Command::Forget) {
            self.error = None;
        }
        if matches!(command, Command::Recover(..)) {
            self.found = None;
        }
        if is_command(&command) {
            self.busy = true;
            self.count += 1;
        }
        self.pairing = matches!(command, Command::Invite | Command::Join(_))
            .then_some(Pairing::Waiting)
            .or(self.pairing.take());
        if let Some(worker) = &self.worker {
            // Fails only when the thread ended because the vault was locked.
            let _ = worker.commands.send((self.count, command));
        }
        cx.notify();
    }

    fn start(vault: Vault, connect: Connect, cx: &mut Context<Self>) -> Worker {
        let (commands, wanted) = channel();
        let (answers, given) = channel();
        let (events, happened) = async_channel::unbounded();
        std::thread::spawn(move || {
            let user = User {
                events: events.clone(),
                answers: given,
                count: 0,
            };
            work(&vault, &connect, wanted, &events, user);
        });
        Worker {
            commands,
            answers,
            _events: cx.spawn(async move |this, cx| {
                while let Ok(event) = happened.recv().await {
                    if this
                        .update(cx, |this, cx| this.on_event(event, cx))
                        .is_err()
                    {
                        return;
                    }
                }
            }),
        }
    }

    fn on_event(&mut self, event: Event, cx: &mut Context<Self>) {
        match event {
            Event::Pairing(pairing) => self.pairing = Some(pairing),
            // The user can have gone on to something else.
            Event::Found(found) => self.found = found.filter(|found| found.id == self.count),
            Event::Finished {
                result,
                status,
                changed,
                is_command,
            } => {
                if is_command {
                    self.busy = false;
                    self.pairing = None;
                }
                match *status {
                    Ok(status) => {
                        if status.is_some() {
                            self.found = None;
                        }
                        self.status = status;
                    }
                    Err(err) => self.error = Some(err),
                }
                if changed {
                    self.reload(cx);
                }
                match result {
                    Ok(report) => {
                        self.synced = self.status.as_ref().map(|_| Timestamp::now());
                        if is_command || !self.is_answer {
                            self.error = None;
                        }
                        self.problem = report.problem;
                        self.too_large = report.too_large.len();
                    }
                    // Without an account there is nothing to say about a round of its own.
                    Err(Error::Off) if !is_command => (),
                    Err(err) => {
                        self.was_removed |= matches!(err, Error::Left);
                        self.error = Some(err);
                        self.is_answer = is_command;
                    }
                }
            }
        }
        cx.notify();
    }

    fn reload(&self, cx: &mut Context<Self>) {
        let read = store(cx).update(cx, |store, cx| store.change(cx, |_| Ok(())));
        cx.spawn(async move |this, cx| {
            if let Err(err) = read.await {
                let _ = this.update(cx, |this, cx| {
                    this.error = Some(err.into());
                    cx.notify();
                });
            }
        })
        .detach();
    }

    /// Whether the digits are the same, or `false` to stop connecting two computers.
    pub fn answer(&mut self, matches: bool, cx: &mut Context<Self>) {
        if let Some(worker) = &self.worker {
            let _ = worker.answers.send((self.count, matches));
        }
        self.pairing = Some(Pairing::Waiting);
        cx.notify();
    }

    fn with_vault(
        &mut self,
        work: impl FnOnce(&Vault) -> Result<()> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        let done = store(cx).update(cx, |store, cx| store.with_vault(cx, work));
        cx.spawn(async move |this, cx| {
            let result = done.await;
            let _ = this.update(cx, |this, cx| {
                this.error = result.err();
                this.refresh(cx);
                cx.notify();
            });
        })
        .detach();
    }

    pub fn resolve(&mut self, id: Id, shown: Hash, choice: Choice, cx: &mut Context<Self>) {
        self.with_vault(move |vault| Status::resolve(vault, id, shown, choice), cx);
    }

    pub fn pick(&mut self, picked: bool, cx: &mut Context<Self>) {
        self.picked = picked;
        self.with_vault(move |vault| Status::pick(vault, picked), cx);
        self.sync_later(cx);
        cx.notify();
    }

    /// Takes hosts and groups out of the account, but not out of this vault.
    pub fn keep_here(&mut self, ids: Vec<Uuid>, cx: &mut Context<Self>) {
        self.with_vault(move |vault| Status::keep_here(vault, &ids), cx);
        self.sync_later(cx);
    }

    pub fn share(&mut self, ids: Vec<Uuid>, cx: &mut Context<Self>) {
        self.with_vault(move |vault| Status::share(vault, &ids), cx);
        self.sync_later(cx);
    }

    fn sync_later(&mut self, cx: &mut Context<Self>) {
        if self.status.is_some() {
            self.sync_soon(cx);
        }
    }

    pub fn forget_news(&mut self, cx: &mut Context<Self>) {
        self.with_vault(Status::forget_news, cx);
    }

    pub fn turn_off(&mut self, cx: &mut Context<Self>) {
        self.stop();
        self.status = None;
        self.synced = None;
        self.with_vault(Status::turn_off, cx);
    }

    pub fn forget_found(&mut self, cx: &mut Context<Self>) {
        if self.found.take().is_some() {
            self.send(Command::Forget, cx);
        }
        cx.notify();
    }
}

/// Whether the user waits for it to finish.
fn is_command(command: &Command) -> bool {
    !matches!(command, Command::Sync | Command::Changed | Command::Forget)
}

/// Tells about devices that came or went, wherever the user is.
pub fn announce(told: &mut usize, window: &mut Window, cx: &mut App) {
    if sync(cx).update(cx, |sync, _| std::mem::take(&mut sync.was_removed)) {
        let text = t(Msg::SyncErrorLeft, cx);
        window.push_notification(Notification::warning(text).autohide(false), cx);
    }
    let news = sync(cx).read(cx).status.as_ref();
    let news = news.map_or(&[][..], |status| &status.news);
    let texts: Vec<_> = news.iter().skip(*told).map(|n| news_text(n, cx)).collect();
    *told = news.len();
    for text in texts {
        window.push_notification(Notification::warning(text).autohide(false), cx);
    }
}

pub fn news_text(news: &News, cx: &App) -> SharedString {
    let (msg, name) = match news {
        News::Added(name) => (Msg::SyncDeviceAdded, name),
        News::Removed(name) => (Msg::SyncDeviceRemoved, name),
        News::SignInAdded(name) => (Msg::SyncPasswordAdded, name),
        News::SignInRemoved(name) => (Msg::SyncPasswordRemoved, name),
    };
    i18n(cx).text_with(msg, "name", name.clone()).into()
}

/// Passes on what the user sees and decides while two computers are connected.
struct User {
    events: async_channel::Sender<Event>,
    answers: Receiver<(u64, bool)>,
    /// Which command the user is asked about.
    count: u64,
}

impl User {
    /// `None` when there is no answer in this time.
    fn answer(&self, wait: Duration) -> Option<bool> {
        let until = Instant::now() + wait;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self.answers.recv_timeout(left) {
                Ok((count, matches)) if count == self.count => return Some(matches),
                // A click that was meant for something before.
                Ok(_) => (),
                Err(RecvTimeoutError::Timeout) => return None,
                Err(RecvTimeoutError::Disconnected) => return Some(false),
            }
        }
    }

    /// Whether the user agrees to another address.
    fn goes_to(&self, origin: &str) -> bool {
        self.show(Pairing::Elsewhere(origin.to_owned()));
        self.answer(LONGEST_QUESTION).unwrap_or(false)
    }

    fn show(&self, pairing: Pairing) {
        // Nobody is there any more when the app is closing.
        let _ = self.events.send_blocking(Event::Pairing(pairing));
    }
}

impl Compare for User {
    fn show_invitation(&mut self, code: &str) {
        self.show(Pairing::Code(code.to_owned()));
    }

    fn matches(&mut self, digits: &str, left: Duration) -> bool {
        self.show(Pairing::Digits(digits.to_owned()));
        self.answer(left).unwrap_or(false)
    }

    fn wait(&mut self) -> bool {
        // An answer that nobody asked for means that the user gave up.
        self.answer(ASK_AGAIN).is_none()
    }
}

/// What to do next and when.
struct Queue {
    commands: Receiver<(u64, Command)>,
    waiting: VecDeque<(u64, Command)>,
    /// The next round without a reason.
    next: Instant,
    /// Changes wait until then, for example because the server asked for it.
    earliest: Instant,
    /// The server does not want to be asked before.
    closed: Instant,
}

impl Queue {
    /// `pause` is the time to the next round without a reason, or `None` for as soon as
    /// possible.
    fn plan(&mut self, wait: Duration, pause: Option<Duration>) {
        let now = Instant::now();
        self.earliest = self.closed.max(now + wait);
        self.next = self.earliest.max(now + pause.unwrap_or_default());
    }

    /// `None` when nobody is interested any more.
    fn take(&mut self) -> Option<(u64, Command)> {
        loop {
            self.waiting.extend(self.commands.try_iter());
            let is_sync = |command: &Command| matches!(command, Command::Sync | Command::Changed);
            if self.waiting.iter().any(|(_, command)| !is_sync(command)) {
                // Every command ends with a round.
                self.waiting.retain(|(_, command)| !is_sync(command));
                return self.waiting.pop_front();
            }
            if self
                .waiting
                .iter()
                .any(|(_, command)| matches!(command, Command::Sync))
            {
                self.waiting.clear();
                return Some((0, Command::Sync));
            }
            if !self.waiting.is_empty() {
                self.waiting.clear();
                self.next = self.next.min(self.earliest);
            }
            let left = self.next.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Some((0, Command::Changed));
            }
            match self.commands.recv_timeout(left) {
                Ok(command) => self.waiting.push_back(command),
                Err(RecvTimeoutError::Timeout) => (),
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        }
    }
}

fn work(
    vault: &Vault,
    connect: &Connect,
    commands: Receiver<(u64, Command)>,
    events: &async_channel::Sender<Event>,
    mut user: User,
) {
    let computer = gethostname::gethostname().to_string_lossy().into_owned();
    let mut engine = Engine::new(vault.clone(), connect(), &computer);
    let mut recovery: Option<(u64, Recovery)> = None;
    let mut retry = Duration::from_secs(1);
    let mut queue = Queue {
        commands,
        waiting: VecDeque::new(),
        next: Instant::now() + INTERVAL,
        earliest: Instant::now(),
        closed: Instant::now(),
    };
    while let Some((count, command)) = queue.take() {
        user.count = count;
        let is_command = is_command(&command);
        // Whether the vault looks different, not only through what a round brought.
        let mut is_other = false;
        let left = queue.closed.saturating_duration_since(Instant::now());
        // The others may ask another server, or have to be remembered in any case.
        let is_held = !left.is_zero()
            && matches!(
                command,
                Command::Sync
                    | Command::Repair
                    | Command::Accept
                    | Command::Invite
                    | Command::SetPassword { .. }
                    | Command::NoPassword
            );
        let is_round = !matches!(command, Command::Recover(..));
        let result = match command {
            _ if is_held => {
                let wait = u32::try_from(left.as_secs()).unwrap_or(u32::MAX);
                Err(Error::Busy {
                    wait: wait.saturating_add(1),
                })
            }
            Command::Sync | Command::Changed => engine.sync(),
            Command::Secrets(secrets) => engine.sync_secrets(secrets),
            Command::Remove(ids) => engine.remove(ids),
            Command::Repair => engine.repair(),
            Command::Accept => engine.accept(),
            Command::Endpoint(code) => engine.change_endpoint(&code).and_then(|()| engine.sync()),
            Command::Invite => engine.invite(&mut user).and_then(|()| engine.sync()),
            Command::Join(code) => join(vault, &mut connect(), &code, &mut user).and_then(|()| {
                is_other = true;
                engine.sync()
            }),
            Command::Recover(code, address) => {
                // Also when this one fails, the one before is not what the user wants.
                recovery = None;
                Recovery::open(vault, &mut connect(), &code, &address).map(|opened| {
                    let _ = events.send_blocking(Event::Found(Some(Found {
                        id: count,
                        records: opened.records(),
                        fault: opened.fault(),
                    })));
                    recovery = Some((count, opened));
                    Report::default()
                })
            }
            Command::Restore(id, secrets) => {
                let opened = recovery.as_ref().filter(|(opened, _)| *opened == id);
                let opened = opened.ok_or(Error::Expired);
                let result =
                    opened.and_then(|(_, opened)| opened.finish(vault, &mut connect(), secrets));
                // Without an answer from the server the user can try again.
                if !matches!(result, Err(Error::Offline(_) | Error::Busy { .. })) {
                    recovery = None;
                    let _ = events.send_blocking(Event::Found(None));
                }
                result.and_then(|()| {
                    is_other = true;
                    engine.sync()
                })
            }
            Command::SignIn {
                address,
                name,
                password,
            } => {
                let mut wire = connect();
                let opened = SignIn::open(vault, &mut wire, &address, &name, &password);
                opened
                    .and_then(|opened| {
                        if opened.is_elsewhere() && !user.goes_to(opened.origin()) {
                            return Err(Error::Cancelled);
                        }
                        opened.finish(vault, &mut wire)
                    })
                    .and_then(|()| {
                        is_other = true;
                        engine.sync()
                    })
            }
            Command::SetPassword { name, password } => engine.set_password(&name, &password),
            Command::NoPassword => engine.turn_off_password(),
            Command::Forget => {
                recovery = None;
                continue;
            }
        };
        let wait = match &result {
            // Nobody was asked, so the pause stays as it is.
            Err(_) if is_held => Duration::ZERO,
            Err(Error::Busy { wait }) => {
                let wait = Duration::from_secs(u64::from(*wait)).max(SHORTEST_PAUSE);
                queue.closed = queue.closed.max(Instant::now() + wait);
                wait
            }
            Err(Error::Offline(_)) => {
                retry = (retry * 2).min(LONGEST_RETRY);
                retry / 2 + jitter(retry / 2)
            }
            // What a command could not do says nothing about the next round.
            Err(_) if !is_command => LONGEST_RETRY,
            _ => {
                if result.is_ok() && is_round {
                    // It answers again, or another one does.
                    queue.closed = Instant::now();
                }
                retry = Duration::from_secs(1);
                Duration::ZERO
            }
        };
        let pause = result.is_ok();
        queue.plan(
            wait,
            pause.then(|| INTERVAL + jitter(Duration::from_secs(20))),
        );
        let finished = Event::Finished {
            result,
            status: Box::new(Status::read(vault)),
            changed: engine.take_changed() || is_other,
            is_command,
        };
        if events.send_blocking(finished).is_err() {
            return;
        }
    }
}

/// So that several devices do not always ask at the same moment.
fn jitter(most: Duration) -> Duration {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let part = now.map_or(0, |now| now.subsec_micros() % 1000);
    most * part / 1000
}

#[cfg(test)]
mod tests {
    // Not everything: gpui has a `test` of its own.
    use super::{
        Command, Compare as _, Duration, INTERVAL, Instant, Queue, Sender, User, VecDeque, channel,
    };

    fn queue() -> (Sender<(u64, Command)>, Queue) {
        let (sender, commands) = channel();
        let queue = Queue {
            commands,
            waiting: VecDeque::new(),
            next: Instant::now() + INTERVAL,
            earliest: Instant::now(),
            closed: Instant::now(),
        };
        (sender, queue)
    }

    #[test]
    fn nothing_shortens_the_wait_of_the_server() {
        let (_sender, mut queue) = queue();
        let closed = Instant::now() + INTERVAL;
        queue.closed = closed;
        // Another command failed or was turned away, or went well elsewhere.
        for pause in [None, Some(Duration::ZERO)] {
            queue.plan(Duration::ZERO, pause);
            assert_eq!((queue.earliest, queue.next), (closed, closed));
        }
        queue.plan(INTERVAL * 2, None);
        assert!(queue.earliest > closed && queue.next == queue.earliest);
    }

    #[test]
    fn many_changes_make_one_round_and_wait_for_the_server() {
        let (sender, mut queue) = queue();
        queue.earliest = Instant::now() + Duration::from_millis(100);
        for _ in 0..50 {
            sender.send((1, Command::Changed)).expect("sent");
        }
        assert!(matches!(queue.take(), Some((_, Command::Changed))));
        assert!(Instant::now() >= queue.earliest);
        queue.next = Instant::now() + INTERVAL;
        assert!(queue.waiting.is_empty() && queue.commands.try_recv().is_err());
    }

    #[test]
    fn what_the_user_wants_comes_first() {
        let (sender, mut queue) = queue();
        queue.earliest = Instant::now() + INTERVAL;
        for command in [Command::Changed, Command::Sync, Command::Invite] {
            sender.send((1, command)).expect("sent");
        }
        assert!(matches!(queue.take(), Some((1, Command::Invite))));
        sender.send((1, Command::Changed)).expect("sent");
        sender.send((1, Command::Sync)).expect("sent");
        assert!(matches!(queue.take(), Some((_, Command::Sync))));
        drop(sender);
        assert!(queue.take().is_none());
    }

    #[test]
    fn answers_only_count_for_their_own_question() {
        let (sender, answers) = channel();
        let (events, _shown) = async_channel::unbounded();
        let mut user = User {
            events,
            answers,
            count: 2,
        };
        sender.send((1, false)).expect("sent");
        assert!(user.wait());
        sender.send((1, false)).expect("sent");
        sender.send((2, true)).expect("sent");
        assert!(user.matches("123456", Duration::from_secs(5)));
        // Nobody answers in time.
        assert!(!user.matches("123456", Duration::from_millis(10)));
    }
}
