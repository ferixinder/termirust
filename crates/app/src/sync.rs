//! Keeps the vault in sync in the background. A thread waits for the network, and this
//! entity shows what it does. Without an account there is no thread and no traffic.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui::component::WindowExt as _;
use gpui::component::notification::Notification;
use gpui::*;
use jiff::Timestamp;
use termirust_i18n::Msg;
use termirust_sync_client::{
    Choice, Compare, Engine, Error, Id, News, Problem, Recovery, Report, Result, Status, Transport,
    join,
};
use termirust_vault::Vault;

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

pub enum Command {
    Sync,
    Secrets(bool),
    Remove(Vec<Id>),
    /// Goes on without content that cannot be used.
    Repair,
    /// Takes a snapshot with other content than expected.
    Accept,
    Endpoint(String),
    Invite,
    Join(String),
    /// Opens the account with a recovery code, to show what is there.
    Recover(String),
    /// Goes through with it. Whether secrets are synced only matters without any content.
    Restore(bool),
}

/// Two computers on the way to know each other.
pub enum Pairing {
    /// Nothing to do for the user yet.
    Waiting,
    /// To enter on the other computer.
    Code(String),
    /// To compare on both.
    Digits(String),
}

#[derive(Clone, Copy)]
pub struct Found {
    pub records: Option<usize>,
    pub is_complete: bool,
}

enum Event {
    Pairing(Pairing),
    Found(Found),
    Finished {
        result: Result<Report>,
        status: Result<Option<Status>>,
        is_command: bool,
    },
}

struct Worker {
    commands: Sender<Command>,
    answers: Sender<bool>,
    _events: Task<()>,
}

pub struct Sync {
    connect: Connect,
    /// `None` when syncing is off or the vault is not open.
    pub status: Option<Status>,
    pub busy: bool,
    pub synced: Option<Timestamp>,
    pub error: Option<Error>,
    pub problem: Option<Problem>,
    pub too_large: usize,
    pub pairing: Option<Pairing>,
    pub found: Option<Found>,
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
        busy: false,
        synced: None,
        error: None,
        problem: None,
        too_large: 0,
        pairing: None,
        found: None,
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
        Error::Rollback => Msg::SyncErrorRollback,
        Error::WrongCode => Msg::SyncErrorCode,
        Error::Expired => Msg::SyncErrorExpired,
        Error::Cancelled => Msg::SyncErrorCancelled,
        Error::Paused => Msg::SyncErrorPaused,
        Error::TooOften => Msg::SyncErrorTooOften,
        Error::Off | Error::Protocol(_) => Msg::SyncErrorAnswer,
    };
    t(msg, cx)
}

impl Sync {
    fn on_store(&mut self, cx: &mut Context<Self>) {
        let is_open = store(cx).read(cx).is_open();
        if is_open == self.was_open {
            if self.status.is_some() {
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
        let read = cx.background_spawn(async move { Status::read(&vault) });
        cx.spawn(async move |this, cx| {
            let status = read.await;
            let _ = this.update(cx, |this, cx| {
                match status {
                    Ok(status) => this.status = status,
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

    fn sync_soon(&mut self, cx: &mut Context<Self>) {
        self.settle = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(SETTLE).await;
            let _ = this.update(cx, |this, cx| this.send(Command::Sync, cx));
        }));
    }

    fn send(&mut self, command: Command, cx: &mut Context<Self>) {
        let State::Open(vault) = &store(cx).read(cx).state else {
            return;
        };
        if self.worker.is_none() {
            self.worker = Some(Self::start(vault.clone(), self.connect.clone(), cx));
        }
        if !matches!(command, Command::Sync) {
            self.error = None;
            self.busy = true;
        }
        self.pairing = matches!(command, Command::Invite | Command::Join(_))
            .then_some(Pairing::Waiting)
            .or(self.pairing.take());
        if let Some(worker) = &self.worker {
            // Fails only when the thread ended because the vault was locked.
            let _ = worker.commands.send(command);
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
            };
            work(&vault, &connect, &wanted, &events, user);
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
            Event::Found(found) => self.found = Some(found),
            Event::Finished {
                result,
                status,
                is_command,
            } => {
                if is_command {
                    self.busy = false;
                    self.pairing = None;
                }
                match status {
                    Ok(status) => {
                        if status.is_some() {
                            self.found = None;
                        }
                        self.status = status;
                    }
                    Err(err) => self.error = Some(err),
                }
                match result {
                    Ok(report) => {
                        self.synced = self.status.as_ref().map(|_| Timestamp::now());
                        self.error = None;
                        self.problem = report.problem;
                        self.too_large = report.too_large.len();
                        if report.changed {
                            self.reload(cx);
                        }
                    }
                    // Without an account there is nothing to say about a round of its own.
                    Err(Error::Off) if !is_command => (),
                    Err(err) => self.error = Some(err),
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
            let _ = worker.answers.send(matches);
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

    pub fn resolve(&mut self, id: Id, choice: Choice, cx: &mut Context<Self>) {
        self.with_vault(move |vault| Status::resolve(vault, id, choice), cx);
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
        self.found = None;
        cx.notify();
    }
}

/// Tells about devices that came or went, wherever the user is.
pub fn announce(told: &mut usize, window: &mut Window, cx: &mut App) {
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
    };
    i18n(cx).text_with(msg, "name", name.clone()).into()
}

/// Passes on what the user sees and decides while two computers are connected.
struct User {
    events: async_channel::Sender<Event>,
    answers: Receiver<bool>,
}

impl User {
    fn show(&self, pairing: Pairing) {
        // Nobody is there any more when the app is closing.
        let _ = self.events.send_blocking(Event::Pairing(pairing));
    }
}

impl Compare for User {
    fn show_invitation(&mut self, code: &str) {
        self.show(Pairing::Code(code.to_owned()));
    }

    fn matches(&mut self, digits: &str) -> bool {
        self.show(Pairing::Digits(digits.to_owned()));
        self.answers.recv().unwrap_or(false)
    }

    fn wait(&mut self) -> bool {
        // An answer that nobody asked for means that the user gave up.
        let answer = self.answers.recv_timeout(ASK_AGAIN);
        answer == Err(RecvTimeoutError::Timeout)
    }
}

fn work(
    vault: &Vault,
    connect: &Connect,
    commands: &Receiver<Command>,
    events: &async_channel::Sender<Event>,
    mut user: User,
) {
    let computer = gethostname::gethostname().to_string_lossy().into_owned();
    let mut engine = Engine::new(vault.clone(), connect(), &computer);
    let mut recovery = None;
    let mut wait = INTERVAL;
    let mut retry = Duration::from_secs(1);
    loop {
        let (command, is_command) = match commands.recv_timeout(wait) {
            Ok(command) => {
                let is_command = !matches!(command, Command::Sync);
                (command, is_command)
            }
            Err(RecvTimeoutError::Timeout) => (Command::Sync, false),
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // Clicks from before belong to something else.
        while user.answers.try_recv().is_ok() {}
        let result = match command {
            Command::Sync => engine.sync(),
            Command::Secrets(secrets) => engine.sync_secrets(secrets),
            Command::Remove(ids) => engine.remove(ids),
            Command::Repair => engine.repair(),
            Command::Accept => engine.accept(),
            Command::Endpoint(code) => engine.change_endpoint(&code).and_then(|()| engine.sync()),
            Command::Invite => engine.invite(&mut user).and_then(|()| engine.sync()),
            Command::Join(code) => join(vault, &mut connect(), &code, &mut user)
                .and_then(|()| engine.sync())
                .map(all_new),
            Command::Recover(code) => Recovery::open(vault, &mut connect(), &code).map(|opened| {
                let _ = events.send_blocking(Event::Found(Found {
                    records: opened.records(),
                    is_complete: opened.is_complete(),
                }));
                recovery = Some(opened);
                Report::default()
            }),
            Command::Restore(secrets) => recovery
                .take()
                .ok_or(Error::Expired)
                .and_then(|opened| opened.finish(vault, &mut connect(), secrets))
                .and_then(|()| engine.sync())
                .map(all_new),
        };
        wait = match &result {
            Ok(_) => {
                retry = Duration::from_secs(1);
                INTERVAL + jitter(Duration::from_secs(20))
            }
            Err(Error::Busy { wait }) => Duration::from_secs(u64::from(*wait)),
            Err(Error::Offline(_)) => {
                retry = (retry * 2).min(LONGEST_RETRY);
                retry / 2 + jitter(retry / 2)
            }
            Err(_) => LONGEST_RETRY,
        };
        let finished = Event::Finished {
            result,
            status: Status::read(vault),
            is_command,
        };
        if events.send_blocking(finished).is_err() {
            return;
        }
    }
}

/// The whole vault may look different, not only what came with the last round.
fn all_new(report: Report) -> Report {
    Report {
        changed: true,
        ..report
    }
}

/// So that several devices do not always ask at the same moment.
fn jitter(most: Duration) -> Duration {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let part = now.map_or(0, |now| now.subsec_micros() % 1000);
    most * part / 1000
}
