//! One side of the file view: the files of this computer or of a host.

use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::ops::Range;
use std::rc::Rc;
use std::time::UNIX_EPOCH;

use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariant, ButtonVariants as _};
use gpui::component::dialog::DialogId;
use gpui::component::input::{Input, InputEvent, InputState, Textarea};
use gpui::component::menu::{ContextMenuExt as _, DropdownMenu as _, PopupMenu, PopupMenuItem};
use gpui::component::notification::Notification;
use gpui::component::{
    ActiveTheme as _, Icon, Selectable as _, Sizable as _, WindowExt as _, h_flex, v_flex,
};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_files::{Entry, Error, Kind, Metadata, Place};
use termirust_i18n::{Locale, Msg};
use termirust_ssh::Connection;

use crate::connect::error_text;
use crate::dial::{Dial, DialEvent, card, error_line, has_focus};
use crate::form::{area, text};
use crate::i18n::{i18n, t};
use crate::pane::Source;
use crate::recording::local_time;
use crate::store::{data, store};

const ROW_HEIGHT: Pixels = px(26.);
/// Larger texts make the editor slow.
const EDIT_LIMIT: usize = 2 * 1024 * 1024;

/// Files on their way from one side to the other.
pub struct Dragged {
    from: EntityId,
    place: Place,
    paths: Rc<[String]>,
}

/// Follows the pointer while something is dragged.
pub struct DragLabel(pub SharedString);

impl Render for DragLabel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        div()
            .px_2()
            .py_1()
            .rounded(theme.radius)
            .border_1()
            .border_color(theme.primary)
            .bg(theme.popover)
            .text_color(theme.popover_foreground)
            .text_sm()
            .child(self.0.clone())
    }
}

pub enum BrowserEvent {
    /// Wants to have these copied to the other side.
    Send(Vec<String>),
    /// These are to be copied here.
    Receive { from: Place, paths: Vec<String> },
}

enum State {
    /// Nothing was chosen yet.
    Empty,
    Dialing {
        dial: Entity<Dial>,
        _events: Subscription,
    },
    Opening,
    Ready(Place),
    Failed(SharedString),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Column {
    Name,
    Size,
    Modified,
}

pub struct Browser {
    /// Tells the elements of the two sides apart.
    side: usize,
    source: Option<Source>,
    /// Counts how often something was opened, to notice that an answer is about the past.
    visit: usize,
    state: State,
    /// Empty for the list of drives on Windows.
    path: String,
    path_input: Entity<InputState>,
    entries: Vec<Entry>,
    /// Entries that are shown, in the order they are shown.
    rows: Vec<usize>,
    selected: HashSet<String>,
    /// The row that was used last, and the other end of a range of rows.
    cursor: usize,
    anchor: usize,
    sort: (Column, bool),
    show_hidden: bool,
    error: Option<SharedString>,
    scroll: UniformListScrollHandle,
    focus: FocusHandle,
    list_focus: FocusHandle,
    _path_events: Subscription,
    _loading: Task<()>,
    /// Reads a file for the editor.
    _reading: Task<()>,
}

/// A directory that was shown at some time. Dialogs and copies keep to the one they were
/// started in, whatever is shown when they are done.
#[derive(Clone)]
pub struct Spot {
    pub place: Place,
    pub directory: String,
    visit: usize,
}

impl EventEmitter<BrowserEvent> for Browser {}

impl Focusable for Browser {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        match &self.state {
            State::Dialing { dial, .. } => dial.focus_handle(cx),
            State::Ready(_) => self.list_focus.clone(),
            _ => self.focus.clone(),
        }
    }
}

pub fn file_error(err: &Error) -> Msg {
    match err {
        Error::Disconnected | Error::Runtime => Msg::FilesDisconnected,
        Error::Missing => Msg::FilesMissing,
        Error::Denied => Msg::FilesDenied,
        Error::Exists => Msg::FilesExists,
        Error::InvalidName => Msg::FilesInvalidName,
        Error::Limit => Msg::FilesTooLarge,
        Error::WrongKind => Msg::FilesWrongKind,
        Error::Changed => Msg::FilesChanged,
        Error::Attributes => Msg::FilesAttributes,
        Error::Unsupported => Msg::FilesUnsupported,
        Error::Protocol | Error::Status(_) | Error::Io(_) | Error::Eof => Msg::FilesFailed,
    }
}

pub fn size_text(bytes: u64, locale: Locale) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    // 1023.95 would be shown as 1024.0.
    while size >= 1023.95 && unit + 1 < UNITS.len() {
        size /= 1024.;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes} B");
    }
    let number = format!("{size:.1}");
    let number = match locale {
        Locale::Turkish => number.replace('.', ","),
        Locale::English => number,
    };
    format!("{number} {}", UNITS[unit])
}

fn permissions_text(mode: u32) -> String {
    (0..9)
        .map(|bit| {
            let letter = ['r', 'w', 'x'][bit % 3];
            if mode & (0o400 >> bit) == 0 {
                '-'
            } else {
                letter
            }
        })
        .collect()
}

fn is_directory(metadata: &Metadata) -> bool {
    metadata.kind == Kind::Directory || metadata.target == Some(Kind::Directory)
}

fn compare(a: &Entry, b: &Entry, (column, ascending): (Column, bool)) -> Ordering {
    let name = |entry: &Entry| entry.name.to_lowercase();
    let order = match column {
        Column::Name => Ordering::Equal,
        Column::Size => a.metadata.size.cmp(&b.metadata.size),
        Column::Modified => a.metadata.modified.cmp(&b.metadata.modified),
    };
    let order = order
        .then_with(|| name(a).cmp(&name(b)))
        .then_with(|| a.name.cmp(&b.name));
    let order = if ascending { order } else { order.reverse() };
    // Directories are always on top.
    let directories = is_directory(&b.metadata).cmp(&is_directory(&a.metadata));
    directories.then(order)
}

/// The drives of this computer, or `None` on systems without them.
fn drives() -> Option<Vec<Entry>> {
    let drive = |letter: char| {
        let name = format!("{letter}:\\");
        let there = std::path::Path::new(&name).exists();
        there.then_some(Entry {
            name,
            metadata: Metadata {
                kind: Kind::Directory,
                size: None,
                modified: None,
                permissions: None,
                target: None,
            },
        })
    };
    cfg!(windows).then(|| ('A'..='Z').filter_map(drive).collect())
}

/// The text for the editor and whether its lines end as on Windows. `None` when saving it
/// again would change more than the user did.
fn editable(bytes: Vec<u8>) -> Option<(String, bool)> {
    let text = String::from_utf8(bytes)
        .ok()
        .filter(|t| !t.contains('\0'))?;
    let unix = text.replace("\r\n", "\n");
    if unix.contains('\r') {
        return None;
    }
    let windows = unix.len() != text.len();
    (!windows || unix.replace('\n', "\r\n") == text).then_some((unix, windows))
}

impl Browser {
    pub fn new(
        side: usize,
        source: Option<Source>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let path_input = text("", window, cx);
        let path_events = cx.subscribe_in(&path_input, window, |this, input, event, window, cx| {
            if let InputEvent::PressEnter { .. } = event {
                let path = input.read(cx).value().trim().to_owned();
                this.list_focus.focus(window, cx);
                this.go(Some(path), true, window, cx);
            }
        });
        let mut this = Self {
            side,
            source: None,
            visit: 0,
            state: State::Empty,
            path: String::new(),
            path_input,
            entries: Vec::new(),
            rows: Vec::new(),
            selected: HashSet::new(),
            cursor: 0,
            anchor: 0,
            sort: (Column::Name, true),
            show_hidden: false,
            error: None,
            scroll: UniformListScrollHandle::new(),
            focus: cx.focus_handle(),
            list_focus: cx.focus_handle(),
            _path_events: path_events,
            _loading: Task::ready(()),
            _reading: Task::ready(()),
        };
        if let Some(source) = source {
            this.open(source, window, cx);
        }
        this
    }

    /// What is shown, unless that is the list of drives.
    pub fn spot(&self) -> Option<Spot> {
        match &self.state {
            State::Ready(place) if !self.path.is_empty() => Some(Spot {
                place: place.clone(),
                directory: self.path.clone(),
                visit: self.visit,
            }),
            _ => None,
        }
    }

    pub fn source(&self) -> Option<Source> {
        self.source
    }

    fn shows(&self, spot: &Spot) -> bool {
        self.visit == spot.visit && self.path == spot.directory
    }

    /// Shows what has changed, unless something else is shown by now.
    pub fn refresh_at(&mut self, spot: &Spot, window: &mut Window, cx: &mut Context<Self>) {
        if self.shows(spot) {
            self.refresh(window, cx);
        }
    }

    pub fn name(&self, cx: &App) -> SharedString {
        match self.source {
            None => t(Msg::FilesChoose, cx),
            Some(Source::Local) => t(Msg::ThisComputer, cx),
            Some(Source::Host(id)) => match data(cx).host(id) {
                Some(host) => host.name().to_owned().into(),
                None => t(Msg::NavHosts, cx),
            },
        }
    }

    fn open(&mut self, source: Source, window: &mut Window, cx: &mut Context<Self>) {
        self.source = Some(source);
        self.path.clear();
        self.start(window, cx);
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.entries.clear();
        self.rows.clear();
        self.selected.clear();
        self.error = None;
        self.visit += 1;
        self._loading = Task::ready(());
        self._reading = Task::ready(());
        match self.source {
            None => {}
            Some(Source::Local) => {
                self.set_state(State::Ready(Place::local()), window, cx);
                self.go_back(window, cx);
            }
            Some(Source::Host(host)) => {
                let dial = cx.new(|cx| Dial::bulk(host, window, cx));
                let events =
                    cx.subscribe_in(&dial, window, |this, _, event, window, cx| match event {
                        DialEvent::Connected(connection) => {
                            this.start_sftp(connection.clone(), window, cx);
                        }
                        DialEvent::Closed => {
                            this.source = None;
                            this.set_state(State::Empty, window, cx);
                        }
                    });
                let dialing = State::Dialing {
                    dial,
                    _events: events,
                };
                self.set_state(dialing, window, cx);
            }
        }
    }

    fn start_sftp(&mut self, connection: Connection, window: &mut Window, cx: &mut Context<Self>) {
        self.set_state(State::Opening, window, cx);
        let session = connection.clone();
        let opened = cx.background_spawn(async move {
            let stream = session.open_sftp_stream().await;
            let stream = stream.map_err(|err| error_text(&err))?;
            Place::remote(stream).await.map_err(|err| match err {
                // This is all that is seen of a server whose SFTP program does not start.
                Error::Disconnected => Msg::FilesNoSftp,
                err => file_error(&err),
            })
        });
        self._loading = cx.spawn_in(window, async move |this, cx| {
            let result = opened.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok(place) => {
                    this.set_state(State::Ready(place), window, cx);
                    if let Some(Source::Host(host)) = this.source {
                        crate::store::connected(host, cx);
                        crate::system::detect(
                            host,
                            crate::system::Detection::Probe(connection),
                            cx,
                        );
                    }
                    this.go_back(window, cx);
                }
                Err(msg) => this.set_state(State::Failed(t(msg, cx)), window, cx),
            });
        });
    }

    fn set_state(&mut self, state: State, window: &mut Window, cx: &mut Context<Self>) {
        let focused = has_focus(&self.focus, window, cx);
        self.state = state;
        if focused {
            self.focus_handle(cx).focus(window, cx);
        }
        cx.notify();
    }

    /// Shows the directory from before a reconnect, or the home directory.
    fn go_back(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let path = (!self.path.is_empty()).then(|| self.path.clone());
        self.go(path, false, window, cx);
    }

    /// Shows a directory, or the home directory. `typed` paths can contain anything.
    pub fn go(
        &mut self,
        path: Option<String>,
        typed: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let State::Ready(place) = &self.state else {
            return;
        };
        let place = place.clone();
        let listed = cx.background_spawn(async move {
            let path = match path {
                None => place.home().await?,
                Some(path) if path.is_empty() && place.is_local() => {
                    if let Some(drives) = drives() {
                        return Ok((path, drives));
                    }
                    place.home().await?
                }
                Some(path) if typed => place.real_path(&path).await?,
                Some(path) => path,
            };
            let entries = place.list(&path).await?;
            Ok((path, entries))
        });
        // This also ends an older request whose answer nobody needs any more.
        self._loading = cx.spawn_in(window, async move |this, cx| {
            let result = listed.await;
            let _ = this.update_in(cx, |this, window, cx| {
                match result {
                    Ok((path, entries)) => this.show(path, entries, window, cx),
                    Err(err) => this.fail(&err, window, cx),
                }
                cx.notify();
            });
        });
    }

    fn show(
        &mut self,
        path: String,
        entries: Vec<Entry>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let used = [self.cursor, self.anchor].map(|row| self.name_at(row));
        if self.path == path {
            let names: HashSet<_> = entries.iter().map(|e| &e.name).collect();
            self.selected.retain(|name| names.contains(name));
        } else {
            self.selected.clear();
            (self.cursor, self.anchor) = (0, 0);
            self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        }
        let stayed = self.path == path;
        self.path = path;
        self.entries = entries;
        self.error = None;
        self.path_input.update(cx, |input, cx| {
            input.set_value(self.path.clone(), window, cx);
        });
        self.arrange(if stayed { used } else { [None, None] });
    }

    fn fail(&mut self, err: &Error, window: &mut Window, cx: &mut Context<Self>) {
        let text = t(file_error(err), cx);
        if *err == Error::Disconnected {
            self.set_state(State::Failed(text), window, cx);
        } else {
            self.error = Some(text);
            cx.notify();
        }
    }

    pub fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.go(Some(self.path.clone()), false, window, cx);
    }

    fn go_up(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let State::Ready(place) = &self.state else {
            return;
        };
        match place.parent(&self.path) {
            Some(parent) => self.go(Some(parent), false, window, cx),
            None if place.is_local() && cfg!(windows) => {
                self.go(Some(String::new()), false, window, cx);
            }
            None => {}
        }
    }

    fn name_at(&self, row: usize) -> Option<String> {
        self.entry(row).map(|entry| entry.name.clone())
    }

    /// Shows the entries in another order or with others among them.
    fn rearrange(&mut self, cx: &mut Context<Self>) {
        self.arrange([self.cursor, self.anchor].map(|row| self.name_at(row)));
        cx.notify();
    }

    /// `used` are the entries of the cursor and the anchor, which stay on them.
    fn arrange(&mut self, used: [Option<String>; 2]) {
        let entries = &self.entries;
        let shown = |index: &usize| self.show_hidden || !entries[*index].name.starts_with('.');
        self.rows = (0..entries.len()).filter(shown).collect();
        let sort = self.sort;
        self.rows
            .sort_by(|a, b| compare(&entries[*a], &entries[*b], sort));
        self.selected
            .retain(|name| self.show_hidden || !name.starts_with('.'));
        let last = self.rows.len().saturating_sub(1);
        let [cursor, anchor] = used.map(|name| {
            let name = name?;
            (0..self.rows.len()).find(|row| self.entry(*row).is_some_and(|e| e.name == name))
        });
        self.cursor = cursor.unwrap_or(self.cursor.min(last));
        self.anchor = anchor.unwrap_or(self.anchor.min(last));
    }

    fn entry(&self, row: usize) -> Option<&Entry> {
        self.entries.get(*self.rows.get(row)?)
    }

    /// Names that the server made up to lead elsewhere have no path.
    fn path_of(&self, name: &str) -> Option<String> {
        if self.path.is_empty() {
            return Some(name.to_owned());
        }
        match &self.state {
            State::Ready(place) => place.join(&self.path, name).ok(),
            _ => None,
        }
    }

    fn selected_paths(&self) -> Vec<String> {
        // Drives are only there to be opened.
        if self.path.is_empty() {
            return Vec::new();
        }
        let rows = (0..self.rows.len()).filter_map(|row| self.entry(row));
        let selected = rows.filter(|entry| self.selected.contains(&entry.name));
        selected.filter_map(|e| self.path_of(&e.name)).collect()
    }

    fn select(&mut self, row: usize, modifiers: Modifiers, cx: &mut Context<Self>) {
        let Some(name) = self.entry(row).map(|entry| entry.name.clone()) else {
            return;
        };
        self.cursor = row;
        if modifiers.shift {
            let range = self.anchor.min(row)..=self.anchor.max(row);
            let names = range.filter_map(|row| Some(self.entry(row)?.name.clone()));
            self.selected = names.collect();
        } else {
            self.anchor = row;
            if !modifiers.secondary(cx) {
                self.selected.clear();
            }
            if !self.selected.remove(&name) {
                self.selected.insert(name);
            }
        }
        self.scroll.scroll_to_item(row, ScrollStrategy::Nearest);
        cx.notify();
    }

    pub fn select_all(&mut self, cx: &mut Context<Self>) {
        let all = (0..self.rows.len()).filter_map(|row| self.entry(row));
        self.selected = all.map(|entry| entry.name.clone()).collect();
        cx.notify();
    }

    /// Opens the entry that was used last, or the only one that is selected.
    fn open_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let is_selected = |row: &usize| {
            let entry = self.entry(*row);
            entry.is_some_and(|entry| self.selected.contains(&entry.name))
        };
        let row = Some(self.cursor).filter(is_selected).or_else(|| {
            let mut rows = (0..self.rows.len()).filter(is_selected);
            rows.next().filter(|_| rows.next().is_none())
        });
        if let Some(row) = row {
            self.open_row(row, window, cx);
        }
    }

    fn open_row(&mut self, row: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(entry) = self.entry(row) else {
            return;
        };
        let Some(path) = self.path_of(&entry.name) else {
            self.error = Some(t(Msg::FilesInvalidName, cx));
            return cx.notify();
        };
        if is_directory(&entry.metadata) {
            self.go(Some(path), false, window, cx);
        } else {
            self.edit(entry.name.clone(), path, window, cx);
        }
    }

    fn on_click(
        &mut self,
        row: usize,
        event: &ClickEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.list_focus.focus(window, cx);
        match event.click_count() {
            1 => self.select(row, event.modifiers(), cx),
            2 => self.open_row(row, window, cx),
            _ => {}
        }
    }

    fn on_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.list_focus.is_focused(window) {
            return;
        }
        let key = &event.keystroke;
        let last = self.rows.len().saturating_sub(1);
        let only_shift = Modifiers {
            shift: key.modifiers.shift,
            ..Modifiers::default()
        };
        // The first press after opening a directory selects its first entry.
        let started = !self.selected.is_empty();
        match key.key.as_str() {
            "up" => self.select(self.cursor.saturating_sub(1), only_shift, cx),
            "down" => {
                let next = (self.cursor + usize::from(started)).min(last);
                self.select(next, only_shift, cx);
            }
            "home" => self.select(0, only_shift, cx),
            "end" => self.select(last, only_shift, cx),
            "enter" if started => self.open_selected(window, cx),
            "backspace" => self.go_up(window, cx),
            "f2" => self.rename(window, cx),
            "f5" => self.refresh(window, cx),
            "delete" => self.delete(window, cx),
            "a" if key.modifiers.secondary(cx) => {
                self.select_all(cx);
            }
            _ => return,
        }
        cx.stop_propagation();
    }

    /// Runs a change and shows what has become of the directory.
    fn change<F>(
        &mut self,
        spot: &Spot,
        work: impl FnOnce(Spot) -> F,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) where
        F: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let done = cx.background_spawn(work(spot.clone()));
        let spot = spot.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = done.await;
            let _ = this.update_in(cx, |this, window, cx| {
                match result {
                    Ok(()) => this.refresh_at(&spot, window, cx),
                    Err(err) if !this.shows(&spot) => {
                        let text = t(file_error(&err), cx);
                        let note = Notification::error(text).title(spot.directory.clone());
                        window.push_notification(note, cx);
                    }
                    Err(err) => {
                        this.fail(&err, window, cx);
                        // A part of it can have happened. Loading would remove the error.
                        this.reload_quietly(window, cx);
                    }
                }
            });
        })
        .detach();
    }

    fn reload_quietly(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let State::Ready(place) = &self.state else {
            return;
        };
        let (place, path) = (place.clone(), self.path.clone());
        let listed = cx.background_spawn(async move { (place.list(&path).await, path) });
        self._loading = cx.spawn_in(window, async move |this, cx| {
            if let (Ok(entries), path) = listed.await {
                let _ = this.update_in(cx, |this, window, cx| {
                    let error = this.error.take();
                    this.show(path, entries, window, cx);
                    this.error = error;
                    cx.notify();
                });
            }
        });
    }

    /// Asks for one line of text. The answer is for the directory that is shown now.
    fn ask(
        &mut self,
        title: Msg,
        value: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
        done: impl Fn(&mut Self, &Spot, String, &mut Window, &mut Context<Self>) + 'static,
    ) {
        let Some(spot) = self.spot() else {
            return;
        };
        let input = text(value, window, cx);
        let shown = input.clone();
        let this = cx.weak_entity();
        let done = Rc::new(done);
        window.open_alert_dialog(cx, move |dialog, _, cx| {
            let (this, done, input) = (this.clone(), done.clone(), shown.clone());
            let spot = spot.clone();
            dialog
                .title(t(title, cx))
                .child(Input::new(&shown).aria_label(t(title, cx)))
                .ok_text(t(Msg::Ok, cx))
                .cancel_text(t(Msg::Cancel, cx))
                .show_cancel(true)
                .on_ok(move |_, window, cx| {
                    let value = input.read(cx).value().trim().to_owned();
                    if value.is_empty() {
                        return false;
                    }
                    let _ = this.update(cx, |this, cx| done(this, &spot, value, window, cx));
                    true
                })
        });
        input.update(cx, |input, cx| input.focus(window, cx));
    }

    fn create_directory(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.ask(
            Msg::FilesNewFolder,
            "",
            window,
            cx,
            |this, spot, name, window, cx| {
                let work = |spot: Spot| async move {
                    let path = spot.place.join(&spot.directory, &name)?;
                    spot.place.create_directory(&path).await
                };
                this.change(spot, work, window, cx);
            },
        );
    }

    /// The only selected entry.
    fn single(&self) -> Option<&Entry> {
        if self.selected.len() != 1 || self.path.is_empty() {
            return None;
        }
        let entry = |entry: &&Entry| self.selected.contains(&entry.name);
        self.entries.iter().find(entry)
    }

    fn rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(old) = self.single().map(|entry| entry.name.clone()) else {
            return;
        };
        let value = old.clone();
        self.ask(
            Msg::FilesRename,
            &value,
            window,
            cx,
            move |this, spot, name, window, cx| {
                if name == old {
                    return;
                }
                let old = old.clone();
                let work = |spot: Spot| async move {
                    let from = spot.place.join(&spot.directory, &old)?;
                    let to = spot.place.join(&spot.directory, &name)?;
                    spot.place.rename(&from, &to).await
                };
                this.change(spot, work, window, cx);
            },
        );
    }

    fn change_permissions(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(entry) = self.single() else {
            return;
        };
        let (name, mode) = (entry.name.clone(), entry.metadata.permissions);
        let value = mode.map_or(String::new(), |mode| format!("{:o}", mode & 0o7777));
        self.ask(
            Msg::FilesPermissions,
            &value,
            window,
            cx,
            move |this, spot, value, window, cx| {
                let mode = u32::from_str_radix(&value, 8).ok();
                let Some(mode) = mode.filter(|mode| *mode <= 0o7777) else {
                    this.error = Some(t(Msg::FilesInvalidPermissions, cx));
                    return cx.notify();
                };
                let name = name.clone();
                let work = |spot: Spot| async move {
                    let path = spot.place.join(&spot.directory, &name)?;
                    spot.place.set_permissions(&path, mode).await
                };
                this.change(spot, work, window, cx);
            },
        );
    }

    fn delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let paths = self.selected_paths();
        let Some(spot) = self.spot().filter(|_| !paths.is_empty()) else {
            return;
        };
        let question = i18n(cx).text_with(Msg::FilesDeleteQuestion, "count", paths.len());
        let names = match self.single() {
            Some(entry) => entry.name.clone(),
            None => self.path.clone(),
        };
        let this = cx.weak_entity();
        window.open_alert_dialog(cx, move |dialog, _, cx| {
            let (this, spot, paths) = (this.clone(), spot.clone(), paths.clone());
            dialog
                .title(question.clone())
                .description(names.clone())
                .ok_text(t(Msg::Delete, cx))
                .ok_variant(ButtonVariant::Danger)
                .cancel_text(t(Msg::Cancel, cx))
                .show_cancel(true)
                .on_ok(move |_, window, cx| {
                    let paths = paths.clone();
                    let work = |spot: Spot| async move {
                        for path in paths {
                            spot.place.delete(&path).await?;
                        }
                        Ok(())
                    };
                    let _ = this.update(cx, |this, cx| this.change(&spot, work, window, cx));
                    true
                })
        });
    }

    fn edit(&mut self, name: String, path: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(spot) = self.spot() else {
            return;
        };
        let place = spot.place.clone();
        let source = place.clone();
        let file = path.clone();
        let read = cx.background_spawn(async move {
            let before = version(&source, &file).await?;
            let bytes = source.read_small(&file, EDIT_LIMIT).await?;
            Ok((before, bytes))
        });
        self._reading = cx.spawn_in(window, async move |this, cx| {
            let result = read.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                // Nothing may appear above the lock screen.
                _ if !store(cx).read(cx).is_open() => {}
                Err(err) => this.fail(&err, window, cx),
                Ok((before, bytes)) => match editable(bytes) {
                    Some((content, windows_lines)) => {
                        let file = OpenFile {
                            name,
                            path,
                            spot,
                            before,
                            windows_lines,
                            saving: Cell::new(false),
                        };
                        this.show_text(file, &content, window, cx);
                    }
                    None => {
                        this.error = Some(t(Msg::FilesNotText, cx));
                        cx.notify();
                    }
                },
            });
        });
    }

    fn show_text(
        &mut self,
        file: OpenFile,
        content: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let content = area(content, window, cx);
        let shown = content.clone();
        let this = cx.weak_entity();
        let file = Rc::new(file);
        // Escape or a click next to the dialog must not throw the changes away.
        let id = Rc::new(Cell::new(None));
        let opened = id.clone();
        let dialog = window.open_alert_dialog(cx, move |dialog, _, cx| {
            let id = opened.clone();
            let (this, file, content) = (this.clone(), file.clone(), shown.clone());
            dialog
                .title(file.name.clone())
                .width(px(900.))
                .keyboard(false)
                .child(
                    Textarea::new(&shown)
                        // What is typed now would get lost.
                        .disabled(file.saving.get())
                        .h(px(460.))
                        .aria_label(file.name.clone())
                        .font_family(cx.theme().mono_font_family.clone())
                        .text_sm(),
                )
                .ok_text(t(Msg::Save, cx))
                .cancel_text(t(Msg::Cancel, cx))
                .show_cancel(true)
                .on_ok(move |_, window, cx| {
                    if let Some(id) = id.get().filter(|_| !file.saving.replace(true)) {
                        let text = content.read(cx).value().to_string();
                        let _ = this.update(cx, |this, cx| this.save(&file, text, id, window, cx));
                    }
                    // Closed when it is stored.
                    false
                })
        });
        id.set(Some(dialog));
        content.update(cx, |content, cx| content.focus(window, cx));
    }

    fn save(
        &mut self,
        file: &Rc<OpenFile>,
        text: String,
        dialog: DialogId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let text = if file.windows_lines {
            text.replace('\n', "\r\n")
        } else {
            text
        };
        let (place, path, before) = (file.spot.place.clone(), file.path.clone(), file.before);
        let written = cx.background_spawn(async move {
            if version(&place, &path).await? != before {
                return Err(Error::Changed);
            }
            let bytes = text.into_bytes();
            place.write_small(&path, bytes, EDIT_LIMIT).await
        });
        let file = file.clone();
        window.refresh();
        cx.spawn_in(window, async move |this, cx| {
            let result = written.await;
            file.saving.set(false);
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok(()) => {
                    window.close_dialog_by_id(dialog, cx);
                    window.push_notification(Notification::success(t(Msg::Saved, cx)), cx);
                    this.refresh_at(&file.spot, window, cx);
                }
                Err(err) => {
                    window.refresh();
                    let text = t(file_error(&err), cx);
                    window.push_notification(Notification::error(text), cx);
                }
            });
        })
        .detach();
    }

    pub fn send(&mut self, cx: &mut Context<Self>) {
        let paths = self.selected_paths();
        if !paths.is_empty() {
            cx.emit(BrowserEvent::Send(paths));
        }
    }

    /// The menu for the selected entries.
    fn menu(&self, menu: PopupMenu, this: &WeakEntity<Self>, cx: &App) -> PopupMenu {
        type Action = fn(&mut Browser, &mut Window, &mut Context<Browser>);
        let item = |msg, icon, enabled: bool, action: Action| {
            let this = this.clone();
            PopupMenuItem::new(t(msg, cx))
                .icon(icon)
                .disabled(!enabled)
                .on_click(move |_, window, cx| {
                    let _ = this.update(cx, |this, cx| action(this, window, cx));
                })
        };
        let any = !self.selected.is_empty() && !self.path.is_empty();
        let single = self.single();
        let mode = single.is_some_and(|entry| entry.metadata.permissions.is_some());
        menu.item(item(
            Msg::Open,
            IconName::FolderOpen,
            single.is_some(),
            Self::open_selected,
        ))
        .item(item(
            Msg::FilesSend,
            IconName::ArrowLeftRight,
            any,
            |this, _, cx| this.send(cx),
        ))
        .separator()
        .item(item(
            Msg::FilesNewFolder,
            IconName::FolderPlus,
            !self.path.is_empty(),
            Self::create_directory,
        ))
        .item(item(
            Msg::FilesRename,
            IconName::Pencil,
            single.is_some(),
            Self::rename,
        ))
        .item(item(
            Msg::FilesPermissions,
            IconName::LockKeyhole,
            mode,
            Self::change_permissions,
        ))
        .separator()
        .item(item(Msg::Delete, IconName::Trash, any, Self::delete))
    }

    fn render_header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let this = cx.entity();
        let side = self.side;
        let source = Button::new(("source", side))
            .ghost()
            .small()
            .icon(self.icon())
            .label(self.name(cx))
            .dropdown_menu(move |menu, _, cx| {
                let entry = |title: SharedString, icon, source| {
                    let this = this.clone();
                    PopupMenuItem::new(title)
                        .icon(icon)
                        .on_click(move |_, window, cx| {
                            this.update(cx, |this, cx| {
                                this.focus.focus(window, cx);
                                this.open(source, window, cx);
                            });
                        })
                };
                let local = entry(t(Msg::ThisComputer, cx), IconName::HardDrive, Source::Local);
                let hosts = data(cx).ssh_hosts().map(|host| {
                    let name = host.name().to_owned().into();
                    entry(name, IconName::Server, Source::Host(host.id))
                });
                hosts.fold(
                    menu.scrollable(true).max_h(px(420.)).item(local),
                    PopupMenu::item,
                )
            });
        let tool = |id, icon, msg| {
            Button::new((id, side))
                .ghost()
                .small()
                .icon(icon)
                .tooltip(t(msg, cx))
        };
        let ready = matches!(self.state, State::Ready(_));
        let theme = cx.theme();
        v_flex()
            .flex_shrink_0()
            .w_full()
            .px_2()
            .py_2()
            .gap_2()
            .border_b_1()
            .border_color(theme.border)
            .child(
                h_flex()
                    .w_full()
                    .gap_1()
                    .child(source)
                    .child(div().flex_1())
                    .when(ready, |this| {
                        this.child(
                            tool("send", IconName::ArrowLeftRight, Msg::FilesSend)
                                .on_click(cx.listener(|this, _, _, cx| this.send(cx))),
                        )
                        .child(
                            tool("folder", IconName::FolderPlus, Msg::FilesNewFolder).on_click(
                                cx.listener(|this, _, window, cx| {
                                    this.create_directory(window, cx);
                                }),
                            ),
                        )
                        .child(
                            tool("hidden", IconName::Eye, Msg::FilesHidden)
                                .selected(self.show_hidden)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.show_hidden = !this.show_hidden;
                                    this.rearrange(cx);
                                })),
                        )
                    }),
            )
            .when(ready, |this| {
                this.child(
                    h_flex()
                        .w_full()
                        .gap_1()
                        .child(
                            tool("up", IconName::ArrowUp, Msg::FilesUp).on_click(
                                cx.listener(|this, _, window, cx| this.go_up(window, cx)),
                            ),
                        )
                        .child(
                            div().flex_1().min_w_0().child(
                                Input::new(&self.path_input)
                                    .small()
                                    .aria_label(t(Msg::FilesPath, cx)),
                            ),
                        )
                        .child(
                            tool("refresh", IconName::RefreshCw, Msg::FilesRefresh).on_click(
                                cx.listener(|this, _, window, cx| this.refresh(window, cx)),
                            ),
                        ),
                )
            })
    }

    fn icon(&self) -> IconName {
        match self.source {
            Some(Source::Local) => IconName::HardDrive,
            _ => IconName::Server,
        }
    }

    fn render_columns(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let column = |column, msg| {
            let (sorted, ascending) = self.sort;
            let mark = match (sorted == column, ascending) {
                (false, _) => "",
                (true, true) => " ↑",
                (true, false) => " ↓",
            };
            div()
                .id((t(msg, cx), self.side))
                .cursor_pointer()
                .child(format!("{}{mark}", t(msg, cx)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    let same = this.sort.0 == column;
                    this.sort = (column, !same || !this.sort.1);
                    this.rearrange(cx);
                }))
        };
        h_flex()
            .flex_shrink_0()
            .w_full()
            .px_4()
            .py_1()
            .gap_3()
            .text_xs()
            .text_color(cx.theme().muted_foreground)
            .child(column(Column::Name, Msg::Name).flex_1().min_w_0())
            .child(column(Column::Size, Msg::FilesSize).w(px(72.)).text_right())
            .child(column(Column::Modified, Msg::FilesModified).w(px(118.)))
    }

    fn render_rows(&self, range: Range<usize>, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = cx.theme();
        let (accent, radius, muted) = (theme.accent, theme.radius, theme.muted_foreground);
        let primary = theme.primary;
        let locale = i18n(cx).locale();
        let id = cx.entity_id();
        let State::Ready(place) = &self.state else {
            return Vec::new();
        };
        let paths: Rc<[String]> = self.selected_paths().into();
        range
            .filter_map(|row| Some((row, self.entry(row)?)))
            .map(|(row, entry)| {
                let selected = self.selected.contains(&entry.name);
                let metadata = &entry.metadata;
                let icon = match metadata.kind {
                    _ if self.path.is_empty() => IconName::HardDrive,
                    Kind::Directory => IconName::Folder,
                    Kind::Symlink => IconName::FileSymlink,
                    Kind::File | Kind::Other => IconName::File,
                };
                let is_directory = is_directory(metadata);
                let size = metadata.size.filter(|_| !is_directory);
                let modified = metadata
                    .modified
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .map(|time| local_time(time.as_secs()));
                let paths = if selected {
                    paths.clone()
                } else if self.path.is_empty() {
                    Rc::from([])
                } else {
                    self.path_of(&entry.name).into_iter().collect()
                };
                let label: SharedString = match &paths[..] {
                    [_] | [] => entry.name.clone().into(),
                    several => i18n(cx)
                        .text_with(Msg::FilesCount, "count", several.len())
                        .into(),
                };
                let mode = metadata.permissions.map(permissions_text);
                let content = h_flex()
                    .id(("file", row))
                    .h_full()
                    .px_2()
                    .gap_3()
                    .rounded(radius)
                    .text_sm()
                    .hover(move |s| s.bg(accent))
                    .when(selected, |this| this.bg(accent))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_2()
                            .child(Icon::new(icon).small().text_color(if is_directory {
                                primary
                            } else {
                                muted
                            }))
                            .child(div().min_w_0().truncate().child(entry.name.clone())),
                    )
                    .child(
                        div()
                            .w(px(72.))
                            .flex_shrink_0()
                            .text_right()
                            .text_xs()
                            .text_color(muted)
                            .children(size.map(|size| size_text(size, locale))),
                    )
                    .child(
                        div()
                            .w(px(118.))
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(muted)
                            .children(modified),
                    )
                    .when_some(mode, |this, mode| {
                        this.tooltip(move |window, cx| {
                            gpui::component::tooltip::Tooltip::new(mode.clone()).build(window, cx)
                        })
                    })
                    .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                        this.on_click(row, event, window, cx);
                    }))
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, _, window, cx| {
                            this.list_focus.focus(window, cx);
                            let inside = |e: &Entry| this.selected.contains(&e.name);
                            if !this.entry(row).is_some_and(inside) {
                                this.select(row, Modifiers::default(), cx);
                            }
                            this.cursor = row;
                        }),
                    );
                let content = if paths.is_empty() {
                    content
                } else {
                    let dragged = Dragged {
                        from: id,
                        place: place.clone(),
                        paths,
                    };
                    content.on_drag(dragged, move |_, _, _, cx| {
                        cx.new(|_| DragLabel(label.clone()))
                    })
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

    fn render_files(&self, cx: &mut Context<Self>) -> AnyElement {
        let id = cx.entity_id();
        let this = cx.weak_entity();
        let theme = cx.theme();
        let target = theme.primary.opacity(0.12);
        let muted = theme.muted_foreground;
        let accepts = !self.path.is_empty();
        let list = if self.rows.is_empty() {
            div()
                .p_4()
                .text_sm()
                .text_color(muted)
                .child(t(Msg::FilesEmpty, cx))
                .into_any_element()
        } else {
            let rows = cx.processor(|this, range, _, cx| this.render_rows(range, cx));
            uniform_list(("files", self.side), self.rows.len(), rows)
                .track_scroll(&self.scroll)
                .size_full()
                .into_any_element()
        };
        div()
            .id(("list", self.side))
            .flex_1()
            .min_h_0()
            .w_full()
            .track_focus(&self.list_focus)
            .on_key_down(cx.listener(Self::on_key))
            .drag_over::<Dragged>(move |style, dragged, _, _| {
                if accepts && dragged.from != id {
                    style.bg(target)
                } else {
                    style
                }
            })
            .drag_over::<ExternalPaths>(
                move |style, _, _, _| {
                    if accepts { style.bg(target) } else { style }
                },
            )
            .on_drop(cx.listener(move |_, dragged: &Dragged, _, cx| {
                if accepts && dragged.from != id {
                    cx.emit(BrowserEvent::Receive {
                        from: dragged.place.clone(),
                        paths: dragged.paths.to_vec(),
                    });
                }
            }))
            .on_drop(cx.listener(move |this, dropped: &ExternalPaths, _, cx| {
                let paths = dropped.paths().iter();
                let paths: Option<Vec<_>> = paths.map(|p| p.to_str().map(str::to_owned)).collect();
                match paths {
                    Some(paths) if accepts => cx.emit(BrowserEvent::Receive {
                        from: Place::local(),
                        paths,
                    }),
                    Some(_) => {}
                    None => {
                        this.error = Some(t(Msg::FilesInvalidName, cx));
                        cx.notify();
                    }
                }
            }))
            .child(list)
            .context_menu(move |menu, _, cx| match this.upgrade() {
                Some(browser) => browser.read(cx).menu(menu, &this, cx),
                None => menu,
            })
            .into_any_element()
    }

    /// The hosts to choose from, for a side that shows nothing yet.
    fn render_choice(&self, cx: &mut Context<Self>) -> AnyElement {
        let hosts = data(cx).ssh_hosts();
        let hosts: Vec<_> = hosts.map(|h| (h.id, h.name().to_owned())).collect();
        let hint = if hosts.is_empty() {
            Msg::HostsEmptyTitle
        } else {
            Msg::FilesChoose
        };
        let (accent, radius) = (cx.theme().accent, cx.theme().radius);
        let muted = cx.theme().muted_foreground;
        v_flex()
            .id(("choice", self.side))
            .size_full()
            .p_4()
            .gap_1()
            .overflow_y_scroll()
            .child(div().pb_2().text_sm().text_color(muted).child(t(hint, cx)))
            .children(hosts.into_iter().enumerate().map(|(index, (id, name))| {
                h_flex()
                    .id(("host", index))
                    .flex_shrink_0()
                    .w_full()
                    .px_2()
                    .py_1()
                    .gap_2()
                    .rounded(radius)
                    .text_sm()
                    .hover(move |s| s.bg(accent))
                    .child(Icon::new(IconName::Server).small().text_color(muted))
                    .child(div().min_w_0().truncate().child(name))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.focus.focus(window, cx);
                        this.open(Source::Host(id), window, cx);
                    }))
            }))
            .into_any_element()
    }
}

struct OpenFile {
    name: String,
    path: String,
    spot: Spot,
    before: Version,
    windows_lines: bool,
    saving: Cell<bool>,
}

/// Tells whether somebody else has changed a file.
type Version = (Option<u64>, Option<std::time::SystemTime>);

async fn version(place: &Place, path: &str) -> Result<Version, Error> {
    let path = place.real_path(path).await?;
    let metadata = place.stat(&path).await?;
    Ok((metadata.size, metadata.modified))
}

impl Render for Browser {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match &self.state {
            State::Empty => self.render_choice(cx),
            State::Opening => div().into_any_element(),
            State::Dialing { dial, .. } => dial.clone().into_any_element(),
            State::Failed(error) => {
                let again = Button::new(("reconnect", self.side))
                    .primary()
                    .small()
                    .label(t(Msg::Reconnect, cx))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.focus.focus(window, cx);
                        this.start(window, cx);
                    }));
                let content = [
                    error_line(error.clone(), cx),
                    h_flex().child(again).into_any_element(),
                ];
                card(self.icon(), self.name(cx), content, cx).into_any_element()
            }
            State::Ready(_) => v_flex()
                .size_full()
                .when_some(self.error.clone(), |this, error| {
                    this.child(
                        div()
                            .flex_shrink_0()
                            .px_4()
                            .py_2()
                            .child(error_line(error, cx)),
                    )
                })
                .child(self.render_columns(cx))
                .child(self.render_files(cx))
                .into_any_element(),
        };
        v_flex()
            .size_full()
            .track_focus(&self.focus)
            .child(self.render_header(cx))
            .child(div().flex_1().min_h_0().w_full().child(content))
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use termirust_files::{Entry, Kind, Metadata};
    use termirust_i18n::Locale;

    use super::{Column, compare, editable, permissions_text, size_text};

    fn entry(name: &str, kind: Kind, size: u64) -> Entry {
        Entry {
            name: name.into(),
            metadata: Metadata {
                kind,
                size: Some(size),
                modified: Some(SystemTime::UNIX_EPOCH),
                permissions: None,
                target: None,
            },
        }
    }

    #[test]
    fn directories_come_first_in_every_order() {
        let mut entries = [
            entry("b", Kind::File, 1),
            entry("A", Kind::File, 2),
            entry("z", Kind::Directory, 0),
        ];
        let mut order = |sort| {
            entries.sort_by(|a, b| compare(a, b, sort));
            entries.iter().map(|e| e.name.as_str()).collect::<String>()
        };
        assert_eq!(order((Column::Name, true)), "zAb");
        assert_eq!(order((Column::Name, false)), "zbA");
        assert_eq!(order((Column::Size, true)), "zbA");
    }

    #[test]
    fn sizes_and_permissions_are_readable() {
        assert_eq!(size_text(1023, Locale::English), "1023 B");
        assert_eq!(size_text(1536, Locale::Turkish), "1,5 KB");
        assert_eq!(size_text(1024 * 1024 - 1, Locale::English), "1.0 MB");
        assert_eq!(permissions_text(0o100_754), "rwxr-xr--");
    }

    #[test]
    fn only_texts_that_stay_the_same_can_be_edited() {
        let edit = |text: &[u8]| editable(text.to_vec());
        assert_eq!(edit(b"a\nb"), Some(("a\nb".into(), false)));
        assert_eq!(edit(b"a\r\nb\r\n"), Some(("a\nb\n".into(), true)));
        assert_eq!(edit(b"a\r\nb\n"), None);
        assert_eq!(edit(b"a\rb"), None);
        assert_eq!(edit(b"\xff"), None);
        assert_eq!(edit(b"a\0"), None);
    }
}
