pub(crate) mod links;
pub use links::Link;
mod search;
pub use search::{Hit, LIMIT as SEARCH_LIMIT};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::{Duration, Instant};

use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::{Dimensions, Scroll as GridScroll};
use alacritty_terminal::index::{Column, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::{Config, Osc52, TermMode, viewport_to_point};
use alacritty_terminal::vte::ansi::{Processor, Timeout};
use parking_lot::{Mutex, MutexGuard, RwLock};

use crate::frame::{self, Frame};
use crate::guard::{self, Guarded, OscLimit, Replies};
use crate::keys::{Modifiers, encode_key, encode_paste};
use crate::palette::{Palette, Rgb};

/// Output chunks waiting to be parsed. Bounded so a flood of output slows the sender
/// down instead of growing memory.
const OUTPUT_QUEUE: usize = 16;
const READ_BUFFER: usize = 64 * 1024;
/// How long parsing may keep others from using the emulator.
const MAX_HOLD: Duration = Duration::from_millis(1);
/// The most bytes and escape sequences that are parsed between two looks at the clock. One
/// sequence can rewrite the whole screen.
const PARSE_STEP: usize = 128;
const STEP_ESCAPES: usize = 4;
/// How long a program can keep an unfinished screen from being shown.
const MAX_UPDATE: Duration = Duration::from_millis(150);
/// Input waiting to be sent, above which queries from the program stay unanswered. A
/// program that asks but never reads would otherwise fill the memory.
const MAX_UNSENT: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermSize {
    pub columns: u16,
    pub lines: u16,
    pub cell_width: u16,
    pub cell_height: u16,
}

impl Default for TermSize {
    fn default() -> Self {
        Self {
            columns: 80,
            lines: 24,
            cell_width: 8,
            cell_height: 16,
        }
    }
}

impl TermSize {
    /// The emulator needs room for one wide character.
    pub(crate) fn clamped(self) -> Self {
        Self {
            columns: self.columns.max(2),
            lines: self.lines.max(1),
            ..self
        }
    }
}

impl Dimensions for TermSize {
    fn total_lines(&self) -> usize {
        self.lines as usize
    }
    fn screen_lines(&self) -> usize {
        self.lines as usize
    }
    fn columns(&self) -> usize {
        self.columns as usize
    }
}

/// What a session talks to: a local shell now, SSH and serial later.
pub struct Backend {
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
    /// Tells the other side about a new size. Dropping it must release the backend. Both
    /// happen on a background thread and may block.
    pub resize: Box<dyn Fn(TermSize) + Send>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// There is new content to draw. Sent once until the next [`Session::frame`].
    Wakeup,
    /// The title changed. Sent once until the next [`Session::title`].
    TitleChanged,
    /// Sent once until the next [`Session::frame`].
    Bell,
    /// The backend is gone. `None` when no exit code is known.
    Exited(Option<u32>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scroll {
    /// Positive values scroll towards older output.
    Lines(i32),
    PageUp,
    PageDown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionKind {
    Simple,
    Word,
    Line,
}

struct Shared {
    palette: RwLock<Palette>,
    size: Mutex<TermSize>,
    scrolled: std::sync::atomic::AtomicI64,
    dirty: AtomicBool,
    title: Mutex<Option<String>>,
    title_changed: AtomicBool,
    bell: AtomicBool,
    events: async_channel::Sender<SessionEvent>,
    input: mpsc::Sender<Vec<u8>>,
    /// Bytes in `input`.
    unsent: Arc<AtomicUsize>,
    held: Mutex<Option<Held>>,
}

/// What to show and copy while the program is in the middle of an update.
struct Held {
    until: Instant,
    frame: Frame,
    selected: Option<String>,
}

impl Shared {
    fn wake(&self) {
        self.send_once(&self.dirty, SessionEvent::Wakeup);
    }

    /// Sends an event unless the UI has yet to react to the previous one.
    fn send_once(&self, pending: &AtomicBool, event: SessionEvent) {
        if !pending.swap(true, Ordering::AcqRel) {
            self.send(event);
        }
    }

    fn send(&self, event: SessionEvent) {
        // Fails only when the UI side is gone, and then nobody needs the event.
        let _ = self.events.try_send(event);
    }

    fn write(&self, bytes: Vec<u8>) {
        self.unsent.fetch_add(bytes.len(), Ordering::Relaxed);
        // Fails only after the writer stopped; the exit event reports that.
        let _ = self.input.send(bytes);
    }

    fn set_title(&self, title: Option<String>) {
        *self.title.lock() = title;
        self.send_once(&self.title_changed, SessionEvent::TitleChanged);
    }
}

impl Replies for Shared {
    fn color(&self, index: usize) -> Rgb {
        self.palette.read().indexed(index)
    }

    fn update_started(&self, snapshot: impl FnOnce(&Palette) -> (Frame, Option<String>)) {
        let mut held = self.held.lock();
        // Starting again does not extend an update, or it could go on forever.
        if held.is_none() {
            let (mut frame, selected) = snapshot(&self.palette.read());
            frame.first_line += self.scrolled.load(Ordering::Relaxed);
            *held = Some(Held {
                until: Instant::now() + MAX_UPDATE,
                frame,
                selected,
            });
        }
    }

    fn update_ended(&self) {
        *self.held.lock() = None;
    }

    fn reply(&self, text: String) {
        if self.unsent.load(Ordering::Relaxed) < MAX_UNSENT {
            self.write(text.into_bytes());
        }
    }
}

struct Listener(Arc<Shared>);

impl EventListener for Listener {
    fn send_event(&self, event: Event) {
        let shared = &self.0;
        match event {
            Event::PtyWrite(text) => shared.reply(text),
            Event::Title(title) => shared.set_title(Some(title)),
            Event::ResetTitle => shared.set_title(None),
            Event::Bell => shared.send_once(&shared.bell, SessionEvent::Bell),
            Event::TextAreaSizeRequest(format) => {
                let size = *shared.size.lock();
                shared.reply(format(WindowSize {
                    num_lines: size.lines,
                    num_cols: size.columns,
                    cell_width: size.cell_width,
                    cell_height: size.cell_height,
                }));
            }
            // `Guarded` answers color queries and blocks the clipboard.
            Event::ColorRequest(..) | Event::ClipboardStore(..) | Event::ClipboardLoad(..) => {}
            Event::Wakeup
            | Event::MouseCursorDirty
            | Event::CursorBlinkingChange
            | Event::Exit
            | Event::ChildExit(_) => {}
        }
    }
}

/// A running terminal. Input and output happen on background threads, so the methods
/// are cheap enough for the UI thread.
pub struct Session {
    term: Arc<Mutex<Term<Listener>>>,
    shared: Arc<Shared>,
    resize: mpsc::Sender<TermSize>,
}

impl Session {
    pub fn new(
        backend: Backend,
        size: TermSize,
        palette: Palette,
        scrollback: usize,
    ) -> std::io::Result<(Self, async_channel::Receiver<SessionEvent>)> {
        let size = size.clamped();
        let (events, event_rx) = async_channel::unbounded();
        let (input, input_rx) = mpsc::channel::<Vec<u8>>();
        let shared = Arc::new(Shared {
            palette: RwLock::new(palette),
            size: Mutex::new(size),
            scrolled: Default::default(),
            dirty: AtomicBool::new(false),
            title: Mutex::new(None),
            title_changed: AtomicBool::new(false),
            bell: AtomicBool::new(false),
            events,
            input,
            unsent: Arc::default(),
            held: Mutex::new(None),
        });
        let config = Config {
            scrolling_history: scrollback,
            osc52: Osc52::Disabled,
            ..Config::default()
        };
        let term = Term::new(config, &size, Listener(shared.clone()));
        let term = Arc::new(Mutex::new(term));

        let Backend {
            mut reader,
            mut writer,
            resize: apply_size,
        } = backend;

        let unsent = shared.unsent.clone();
        thread::Builder::new()
            .name("term-write".into())
            .spawn(move || {
                while let Ok(bytes) = input_rx.recv() {
                    if writer
                        .write_all(&bytes)
                        .and_then(|()| writer.flush())
                        .is_err()
                    {
                        break;
                    }
                    unsent.fetch_sub(bytes.len(), Ordering::Relaxed);
                }
            })?;

        let (resize, sizes) = mpsc::channel();
        thread::Builder::new()
            .name("term-resize".into())
            .spawn(move || {
                while let Ok(size) = sizes.recv() {
                    // Dragging a window edge produces many sizes; only the last one counts.
                    apply_size(sizes.try_iter().last().unwrap_or(size));
                }
                // The session is gone. Releasing the backend here keeps the UI responsive.
            })?;

        let (output, output_rx) = mpsc::sync_channel::<Vec<u8>>(OUTPUT_QUEUE);
        thread::Builder::new()
            .name("term-read".into())
            .spawn(move || {
                let mut buffer = vec![0; READ_BUFFER];
                loop {
                    match reader.read(&mut buffer) {
                        Ok(0) => break,
                        // Windows waits for all output to be read before it closes a
                        // pseudo console, so continue without the session.
                        Ok(n) if output.send(buffer[..n].to_vec()).is_err() && !cfg!(windows) => {
                            break;
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            })?;

        thread::Builder::new().name("term-parse".into()).spawn({
            // Weak, so that dropping the session also ends this thread.
            let term = Arc::downgrade(&term);
            let shared = Arc::downgrade(&shared);
            move || parse_loop(output_rx, term, shared)
        })?;

        let session = Self {
            term,
            shared,
            resize,
        };
        Ok((session, event_rx))
    }

    /// Lets a backend report that it ended.
    pub fn exit_notifier(&self) -> impl FnOnce(Option<u32>) + Send + 'static {
        let shared = Arc::downgrade(&self.shared);
        move |code| {
            if let Some(shared) = shared.upgrade() {
                shared.send(SessionEvent::Exited(code));
            }
        }
    }

    /// Takes a snapshot of the visible content.
    pub fn frame(&self) -> Frame {
        // Cleared first: output arriving during the snapshot must cause another wakeup.
        self.shared.dirty.store(false, Ordering::Release);
        self.shared.bell.store(false, Ordering::Release);
        let mut term = self.term.lock();
        {
            let mut held = self.shared.held.lock();
            match &*held {
                Some(held) if Instant::now() < held.until => return held.frame.clone(),
                _ => *held = None,
            }
        }
        if term.selection.is_some() {
            guard::repair(&mut term);
        }
        let mut frame = frame::build(&term, &self.shared.palette.read());
        frame.first_line += self.shared.scrolled.load(Ordering::Relaxed);
        frame
    }

    /// The title set by the program, if any.
    pub fn title(&self) -> Option<String> {
        self.shared.title_changed.store(false, Ordering::Release);
        self.shared.title.lock().clone()
    }

    pub fn set_palette(&self, palette: Palette) {
        *self.shared.palette.write() = palette;
    }

    pub fn resize(&self, size: TermSize) {
        let size = size.clamped();
        let previous = std::mem::replace(&mut *self.shared.size.lock(), size);
        if previous != size {
            self.term.lock().resize(size);
            self.shared.update_ended();
            // Fails only when the thread panicked; the old size stays usable.
            let _ = self.resize.send(size);
        }
    }

    pub fn reports_mouse(&self) -> bool {
        self.term.lock().mode().intersects(TermMode::MOUSE_MODE)
    }
    /// Whether a full-screen program such as an editor is open.
    pub fn is_alternate(&self) -> bool {
        self.term.lock().mode().contains(TermMode::ALT_SCREEN)
    }

    /// The visible logical line up to the cursor, only when safe to check echo.
    pub fn prompt_prefix(&self) -> Option<String> {
        use alacritty_terminal::term::cell::Flags;
        let term = self.term.lock();
        let grid = term.grid();
        if grid.display_offset() != 0
            || term.mode().contains(TermMode::ALT_SCREEN)
            || !term.mode().contains(TermMode::SHOW_CURSOR)
            || self.shared.held.lock().is_some()
        {
            return None;
        }
        let cursor = grid.cursor.point;
        let mut start = cursor.line;
        let last = term.last_column();
        while start.0 > 0
            && grid[alacritty_terminal::index::Line(start.0 - 1)][last]
                .flags
                .contains(Flags::WRAPLINE)
        {
            start.0 -= 1;
            if (cursor.line.0 - start.0) as usize * term.columns() > 2048 {
                return None;
            }
        }
        let mut text = String::new();
        for y in start.0..=cursor.line.0 {
            let end = if y == cursor.line.0 {
                cursor.column.0 + usize::from(grid.cursor.input_needs_wrap)
            } else {
                term.columns()
            };
            for x in 0..end {
                let cell = &grid[alacritty_terminal::index::Line(y)][Column(x)];
                if cell.flags.contains(Flags::HIDDEN) || text.len() > 4096 {
                    return None;
                }
                if !cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    text.push(cell.c);
                    text.extend(cell.zerowidth().unwrap_or_default());
                }
            }
        }
        Some(text)
    }

    pub fn key_bytes(&self, key: &str, modifiers: Modifiers) -> Option<Vec<u8>> {
        encode_key(key, modifiers, *self.term.lock().mode())
    }

    /// Sends typed text.
    pub fn input(&self, text: &str) {
        self.send_user_input(text.as_bytes().to_vec());
    }

    /// Sends a special key. Returns `false` when the key produces plain text instead.
    pub fn key(&self, key: &str, modifiers: Modifiers) -> bool {
        let bytes = self.key_bytes(key, modifiers);
        let handled = bytes.is_some();
        if let Some(bytes) = bytes {
            self.send_user_input(bytes);
        }
        handled
    }

    pub fn paste(&self, text: &str) {
        let mode = *self.term.lock().mode();
        self.send_user_input(encode_paste(text, mode));
    }

    fn send_user_input(&self, bytes: Vec<u8>) {
        {
            let mut term = self.term.lock();
            term.selection = None;
            term.scroll_display(GridScroll::Bottom);
        }
        self.shared.write(bytes);
    }

    /// Pastes text and presses Enter.
    pub fn run(&self, script: &str) {
        self.paste(script.trim_end_matches(['\r', '\n']));
        self.input("\r");
    }

    pub fn scroll(&self, scroll: Scroll) {
        let mut term = self.term.lock();
        let mode = *term.mode();
        // With the "one screen at a time" setting, Windows reports huge distances.
        let screen = term.screen_lines() as i32;
        match scroll {
            // Full-screen programs have no scrollback, so the wheel moves their cursor.
            Scroll::Lines(n)
                if mode.contains(TermMode::ALT_SCREEN | TermMode::ALTERNATE_SCROLL) =>
            {
                let key = if n > 0 { "up" } else { "down" };
                let bytes = encode_key(key, Modifiers::default(), mode).unwrap_or_default();
                self.shared
                    .write(bytes.repeat(n.clamp(-screen, screen).unsigned_abs() as usize));
            }
            Scroll::Lines(n) => {
                term.scroll_display(GridScroll::Delta(n.clamp(-screen, screen)));
            }
            Scroll::PageUp => term.scroll_display(GridScroll::PageUp),
            Scroll::PageDown => term.scroll_display(GridScroll::PageDown),
        }
    }

    /// Starts a selection at a cell of the visible area.
    pub fn start_selection(
        &self,
        kind: SelectionKind,
        line: usize,
        column: usize,
        right_half: bool,
    ) {
        let mut term = self.term.lock();
        let point = clamp_point(&term, line, column);
        let kind = match kind {
            SelectionKind::Simple => SelectionType::Simple,
            SelectionKind::Word => SelectionType::Semantic,
            SelectionKind::Line => SelectionType::Lines,
        };
        term.selection = Some(Selection::new(kind, point, side(right_half)));
        self.shared.update_ended();
    }

    pub fn update_selection(&self, line: usize, column: usize, right_half: bool) {
        let mut term = self.term.lock();
        let point = clamp_point(&term, line, column);
        if let Some(selection) = term.selection.as_mut() {
            selection.update(point, side(right_half));
            self.shared.update_ended();
        }
    }

    /// Everything on the screen and above it.
    pub fn select_all(&self) {
        let mut term = self.term.lock();
        let start = Point::new(term.topmost_line(), Column(0));
        let end = Point::new(term.bottommost_line(), term.last_column());
        let mut selection = Selection::new(SelectionType::Simple, start, Side::Left);
        selection.update(end, Side::Right);
        term.selection = Some(selection);
        self.shared.update_ended();
    }

    pub fn clear_selection(&self) {
        self.term.lock().selection = None;
        self.shared.update_ended();
    }

    pub fn selected_text(&self) -> Option<String> {
        let mut term = self.term.lock();
        let held = self.shared.held.lock();
        let selected = match &*held {
            // The same text that is on the screen.
            Some(held) if Instant::now() < held.until => held.selected.clone(),
            _ => guard::copy(&mut term),
        };
        selected.filter(|s| !s.is_empty())
    }
}

fn side(right_half: bool) -> Side {
    if right_half { Side::Right } else { Side::Left }
}

fn clamp_point(term: &Term<Listener>, line: usize, column: usize) -> Point {
    let point = Point::new(
        line.min(term.screen_lines() - 1),
        Column(column.min(term.columns() - 1)),
    );
    viewport_to_point(term.grid().display_offset(), point)
}

fn parse_loop(
    output: mpsc::Receiver<Vec<u8>>,
    term: Weak<Mutex<Term<Listener>>>,
    shared: Weak<Shared>,
) {
    let mut links = guard::Links::default();
    let mut parser = Processor::<NoBuffer>::new();
    let mut limit = OscLimit::default();
    loop {
        let Some(until) = shared
            .upgrade()
            .map(|shared| shared.held.lock().as_ref().map(|held| held.until))
        else {
            return;
        };
        let chunk = match until {
            // The program may never end the update.
            Some(until) => output.recv_timeout(until.saturating_duration_since(Instant::now())),
            None => output.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        let bytes = chunk.as_deref().map(|bytes| limit.filter(bytes));
        let mut rest = bytes.as_deref().unwrap_or_default();
        while !rest.is_empty() {
            // Upgraded each time, so that closing the session does not wait for the rest.
            let (Some(term), Some(shared)) = (term.upgrade(), shared.upgrade()) else {
                return;
            };
            let mut term = term.lock();
            let start = Instant::now();
            // Alacritty rotates row buffers even when history is full. Follow the
            // newest history buffer during this locked batch, without dereferencing a saved address.
            let previous = term.history_size();
            let row_id = |term: &Term<Listener>, n: i32| {
                std::ptr::from_ref(&term.grid()[alacritty_terminal::index::Line(-n)][Column(0)])
                    .addr()
            };
            let marker = (previous > 0).then(|| row_id(&term, 1));
            let mut handler = Guarded::new(&mut links, &mut *term, &*shared, PARSE_STEP);
            while !rest.is_empty() && start.elapsed() < MAX_HOLD {
                let (step, next) = rest.split_at(step_len(rest));
                handler.start_step();
                parser.advance(&mut handler, step);
                rest = next;
            }
            let history = term.history_size();
            let moved = if let Some(id) = marker
                && history >= previous
            {
                (1..=history as i32)
                    .find(|&n| row_id(&term, n) == id)
                    .map_or(history, |n| (n - 1) as usize)
            } else {
                history
            };
            shared.scrolled.fetch_add(moved as i64, Ordering::Relaxed);
            // A drawing UI thread must not lose the race for the lock over and over.
            MutexGuard::unlock_fair(term);
        }
        let Some(shared) = shared.upgrade() else {
            return;
        };
        match chunk {
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => shared.update_ended(),
            Err(RecvTimeoutError::Disconnected) => {
                shared.update_ended();
                shared.wake();
                return;
            }
        }
        shared.wake();
    }
}

/// How much of `bytes` to parse at once.
fn step_len(bytes: &[u8]) -> usize {
    let mut escapes = 0;
    // The digits can be at the end of the step before.
    let mut previous = b'0';
    for (i, &byte) in bytes.iter().take(PARSE_STEP).enumerate() {
        if byte == 0x1b {
            escapes += 1;
            if escapes > STEP_ESCAPES {
                return i;
            }
        }
        // The end of a repetition. The limit on it must not affect what comes next.
        if byte == b'b' && previous.is_ascii_digit() {
            return i + 1;
        }
        previous = byte;
    }
    bytes.len().min(PARSE_STEP)
}

/// Keeps the parser from collecting synchronized updates to parse them in one go.
/// [`Shared::held`] hides unfinished updates instead.
#[derive(Default)]
struct NoBuffer;

impl Timeout for NoBuffer {
    fn set_timeout(&mut self, _: Duration) {}
    fn clear_timeout(&mut self) {}
    fn pending_timeout(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ChannelReader(mpsc::Receiver<Vec<u8>>);

    impl Read for ChannelReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Ok(bytes) = self.0.recv() else {
                return Ok(0);
            };
            buf[..bytes.len()].copy_from_slice(&bytes);
            Ok(bytes.len())
        }
    }

    struct ChannelWriter(mpsc::Sender<Vec<u8>>);

    impl Write for ChannelWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.send(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Harness {
        session: Session,
        events: async_channel::Receiver<SessionEvent>,
        output: mpsc::Sender<Vec<u8>>,
        input: mpsc::Receiver<Vec<u8>>,
    }

    fn harness() -> Harness {
        let (output, reader) = mpsc::channel();
        let (writer, input) = mpsc::channel();
        let backend = Backend {
            reader: Box::new(ChannelReader(reader)),
            writer: Box::new(ChannelWriter(writer)),
            resize: Box::new(|_| {}),
        };
        let size = TermSize {
            columns: 20,
            lines: 4,
            ..TermSize::default()
        };
        let (session, events) =
            Session::new(backend, size, Palette::DARK, 100).expect("session starts");
        Harness {
            session,
            events,
            output,
            input,
        }
    }

    impl Harness {
        /// Feeds output and returns the frame after it was parsed.
        fn feed(&self, text: &str) -> Frame {
            self.output
                .send(text.as_bytes().to_vec())
                .expect("reader is alive");
            while self.events.recv_blocking().expect("session is alive") != SessionEvent::Wakeup {}
            self.session.frame()
        }
    }

    #[test]
    fn balanced_links() {
        let h = harness();
        h.feed("(https://x.org/a_(b))");
        assert_eq!(
            h.session.link_at(0, 5).expect("link").url,
            "https://x.org/a_(b)"
        );
        assert!(h.session.link_at(1, 0).is_none());
    }
    #[test]
    fn terminal_links() {
        let h = harness();
        h.feed("https://example.org/path.");
        assert_eq!(
            h.session.link_at(1, 1).expect("wrapped").url,
            "https://example.org/path"
        );
        assert!(h.session.link_at(1, 4).is_none());
        h.feed("\r\n\x1b]8;;https://example.org/real\x07fake\x1b]8;;\x07");
        let l = h.session.link_at(2, 0).expect("osc");
        assert!(l.osc);
        assert_eq!(l.url, "https://example.org/real");
    }
    #[test]
    fn search_history_full() {
        let h = harness();
        h.feed(&"abc\r\n".repeat(110));
        let hits = h.session.search("abc".into())();
        assert!(hits[0].start > hits[1].start);
        let before = h.session.frame().first_line;
        h.feed("abc\r\n");
        let after = h.session.search("abc".into())();
        assert_eq!(after[1], hits[0]);
        assert_eq!(h.session.frame().first_line, before + 1);
    }
    #[test]
    fn search_history() {
        let h = harness();
        h.feed("1234567890123456789abc\r\n1\r\n2\r\n3\r\n4");
        let hits = h.session.search("AbC".into())();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].start.0 < h.session.frame().first_line);
        h.session.reveal(hits[0]);
        assert!(h.session.offset() > 0);
    }
    #[test]
    fn select_all_includes_the_history() {
        let h = harness();
        let lines: Vec<_> = (0..40).map(|n| n.to_string()).collect();
        h.feed(&lines.join("\r\n"));
        h.session.select_all();
        let text = h.session.selected_text().expect("selected");
        let selected: Vec<_> = text.lines().filter(|line| !line.is_empty()).collect();
        assert_eq!(selected, lines);
    }

    #[test]
    fn completion_sees_only_visible_echo() {
        let h = harness();
        h.feed("1234567890123456789ağ界");
        assert_eq!(
            h.session.prompt_prefix().as_deref(),
            Some("1234567890123456789ağ界")
        );
        h.feed("\x1b[8mhidden");
        assert_eq!(h.session.prompt_prefix(), None);
        h.feed("\x1b[0m\r\n$ ");
        assert_eq!(h.session.prompt_prefix().as_deref(), Some("$ "));
        h.feed("\x1b[?1049h");
        assert_eq!(h.session.prompt_prefix(), None);
    }

    #[test]
    fn neighbouring_cells_with_one_style_share_a_run() {
        let frame = harness().feed("ab \x1b[1;31mcd\x1b[0m ef");
        let runs: Vec<_> = frame
            .runs
            .iter()
            .map(|r| (r.column, r.text.trim(), r.style.bold))
            .collect();
        assert_eq!(runs, [(0, "ab", false), (3, "cd", true), (6, "ef", false)]);
        assert_eq!(frame.runs[1].style.foreground, Palette::DARK.ansi[1]);
        assert_eq!(frame.cursor.map(|c| (c.line, c.column)), Some((0, 8)));
    }

    #[test]
    fn wide_and_turkish_characters_keep_their_columns() {
        let frame = harness().feed("ğİ世x");
        let runs: Vec<_> = frame
            .runs
            .iter()
            .map(|r| (r.column, r.text.trim(), r.monospace))
            .collect();
        assert_eq!(runs, [(0, "ğİ", true), (2, "世", false), (4, "x", true)]);
        assert_eq!(frame.runs[1].cells, 2);
    }

    #[test]
    fn terminal_queries_are_answered() {
        let h = harness();
        h.feed("\x1b[6n");
        let reply = h.input.recv_timeout(Duration::from_secs(5));
        assert_eq!(reply.as_deref(), Ok(b"\x1b[1;1R".as_slice()));
    }

    #[test]
    fn remote_programs_cannot_write_to_the_clipboard() {
        let h = harness();
        h.feed("\x1b]52;c;aGFja2Vk\x07ok");
        assert!(h.events.try_recv().is_err());
    }

    #[test]
    fn unfinished_synchronized_update_is_shown_after_the_timeout() {
        let h = harness();
        assert!(h.feed("\x1b[?2026hhello").runs.is_empty());
        while h.events.recv_blocking().expect("session is alive") != SessionEvent::Wakeup {}
        assert_eq!(h.session.frame().runs[0].text.trim(), "hello");
    }

    #[test]
    fn only_finished_updates_are_shown() {
        let h = harness();
        h.feed("old");
        // The second update has already begun when the first one is drawn.
        let frame = h.feed("\x1b[?2026h\rnew\x1b[?2026l\x1b[?2026h\rbad");
        assert_eq!(frame.runs[0].text.trim(), "new");
        let frame = h.feed("\rend\x1b[?2026l");
        assert_eq!(frame.runs[0].text.trim(), "end");
    }

    #[test]
    fn copying_during_an_update_gives_the_visible_text() {
        let h = harness();
        h.feed("shown");
        h.session.start_selection(SelectionKind::Word, 0, 1, false);
        h.feed("\x1b[?2026h\rother");
        assert_eq!(h.session.selected_text().as_deref(), Some("shown"));
    }

    #[test]
    fn word_selection_returns_the_word() {
        let h = harness();
        h.feed("hello world");
        h.session.start_selection(SelectionKind::Word, 0, 7, false);
        assert_eq!(h.session.selected_text().as_deref(), Some("world"));
    }

    #[test]
    fn color_queries_see_changed_colors_in_order() {
        let h = harness();
        h.feed("\x1b]10;?\x07\x1b[6n\x1b]10;#010203\x07\x1b]10;?\x07");
        let mut reply = Vec::new();
        while reply.iter().filter(|&&b| b == 0x07).count() < 2 {
            reply.extend(h.input.recv_timeout(Duration::from_secs(5)).expect("reply"));
        }
        let expected = "\x1b]10;rgb:d7d7/dada/e6e6\x07\x1b[1;1R\x1b]10;rgb:0101/0202/0303\x07";
        assert_eq!(String::from_utf8_lossy(&reply), expected);
    }

    #[test]
    fn half_of_a_wide_character_in_the_first_column_is_harmless() {
        let h = harness();
        // Deleting the first cell moves the second half of the character there.
        let frame = h.feed("世x\r\x1b[P");
        assert_eq!(frame.cursor.map(|c| c.column), Some(0));
        for kind in [
            SelectionKind::Simple,
            SelectionKind::Word,
            SelectionKind::Line,
        ] {
            h.session.start_selection(kind, 0, 0, false);
            h.session.update_selection(0, 1, true);
            h.session.frame();
            let text = h.session.selected_text();
            assert_eq!(text.as_deref().map(str::trim), Some("x"));
        }
    }

    #[test]
    fn wrapped_wide_character_on_the_last_line_can_be_selected() {
        let h = harness();
        // The character wraps to the next line, which is then pushed off the screen.
        h.feed("0123456789012345678世\x1b[H\x1b[3L");
        h.session.start_selection(SelectionKind::Word, 3, 19, false);
        h.session.frame();
        h.session.selected_text();
    }

    #[test]
    fn selecting_the_second_half_highlights_a_wide_character() {
        let h = harness();
        h.feed("a世b");
        h.session
            .start_selection(SelectionKind::Simple, 0, 2, false);
        h.session.update_selection(0, 3, true);
        let frame = h.session.frame();
        let run = frame.runs.iter().find(|r| r.text == "世").expect("run");
        assert_eq!(run.style.background, Some(Palette::DARK.selection));
    }

    #[test]
    fn copying_across_the_start_of_the_history_adds_no_space() {
        let h = harness();
        // Exactly fills the history, so the wrapped line is its first one.
        h.feed(&format!("0123456789012345678世{}", "\r\n".repeat(102)));
        for _ in 0..25 {
            h.session.scroll(Scroll::Lines(4));
        }
        h.session
            .start_selection(SelectionKind::Simple, 0, 17, false);
        h.session.update_selection(1, 1, true);
        let copied = h.session.selected_text();
        assert_eq!(copied.as_deref().map(str::trim), Some("78世"));
        // Ends on the empty cell in front of the wrapped character.
        h.session.update_selection(0, 19, true);
        let copied = h.session.selected_text();
        assert_eq!(copied.as_deref().map(str::trim), Some("78世"));
    }

    #[test]
    fn text_after_many_repetitions_is_kept() {
        let h = harness();
        let frame = h.feed("\x1b[20Gx\x1b[65535b\rxxx");
        assert_eq!(frame.cursor.map(|c| c.column), Some(3));
        // The sequence can arrive in two parts.
        h.feed("\x1bc\x1b[20Gx\x1b[65535");
        let frame = h.feed("b\rxxx");
        assert_eq!(frame.cursor.map(|c| c.column), Some(3));
        let frame = h.feed("\x1bcx\x1b[65535b\x1b[65535b\x1b[65535b\x1b[65535b\r\nfooter");
        let last = frame.runs.last().expect("text");
        assert_eq!((last.line, last.text.trim()), (3, "footer"));
    }

    #[test]
    fn long_lines_of_one_character_are_complete() {
        let h = harness();
        // Without repetitions, so nothing may be left out.
        let frame = h.feed(&"x".repeat(20 * 1000 + 7));
        assert_eq!(frame.cursor.map(|c| c.column), Some(7));
    }

    #[test]
    fn heavy_output_leaves_the_emulator_available() {
        for heavy in ["\x1b[65535b", "\x1b#8", "\x1b[?2026h\x1b[?2026l"] {
            let h = harness();
            h.session.resize(TermSize {
                columns: 200,
                lines: 60,
                ..TermSize::default()
            });
            let flood = format!("x{}", heavy.repeat(60_000 / heavy.len()));
            h.output.send(flood.into_bytes()).expect("reader is alive");
            let start = Instant::now();
            for _ in 0..20 {
                h.session.key("a", Modifiers::default());
                thread::sleep(Duration::from_millis(1));
            }
            // Generous: the tests also run unoptimised and on slow machines.
            assert!(start.elapsed() < Duration::from_secs(5), "{heavy:?}");
        }
    }

    #[test]
    fn repeated_characters_do_not_block_for_long() {
        let h = harness();
        let start = Instant::now();
        h.feed(&format!("x{}", "\x1b[65535b".repeat(5000)));
        // Several billion characters would take minutes.
        assert!(start.elapsed() < Duration::from_secs(20));
        h.feed("\x1bc\x1b[1;1Ha\x1b[5b");
        assert_eq!(h.session.frame().runs[0].text.trim(), "aaaaaa");
    }

    #[test]
    fn changed_cursor_and_background_colors_are_drawn() {
        let frame = harness().feed("\x1b]12;#010203\x07\x1b]11;#040506\x07x");
        let color = |r, g, b| Rgb { r, g, b };
        assert_eq!(frame.cursor.expect("cursor").color, color(1, 2, 3));
        assert_eq!(frame.background, color(4, 5, 6));
        assert_eq!(frame.runs[0].style.background, None);
    }

    #[test]
    fn huge_scroll_distances_are_limited() {
        let h = harness();
        h.feed("\x1b[?1049h");
        h.session.scroll(Scroll::Lines(i32::MAX));
        let sent = h.input.recv_timeout(Duration::from_secs(5)).expect("input");
        assert_eq!(sent, b"\x1b[A".repeat(4));
        h.feed("\x1b[?1049l1\r\n2\r\n3\r\n4\r\n5\r\n6");
        h.session.scroll(Scroll::Lines(i32::MAX));
        h.session.scroll(Scroll::Lines(i32::MAX));
        assert_eq!(h.session.frame().runs[0].text.trim(), "1");
    }

    #[test]
    fn events_do_not_pile_up() {
        let h = harness();
        h.feed(&"\x07\x1b]0;first\x07\x1b]0;last\x07".repeat(100));
        assert_eq!(h.session.title().as_deref(), Some("last"));
        assert!(h.events.len() < 3);
        h.feed("\x1b]0;again\x07");
        assert_eq!(h.session.title().as_deref(), Some("again"));
    }

    #[test]
    fn combining_characters_per_cell_are_limited() {
        let frame = harness().feed(&format!("e{}x", "\u{301}".repeat(1000)));
        assert_eq!(frame.runs[0].text.chars().count(), 17);
    }

    #[test]
    fn unread_replies_do_not_pile_up() {
        struct Stuck(mpsc::Receiver<()>);
        impl Write for Stuck {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.recv();
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (output, reader) = mpsc::channel();
        let (_release, stuck) = mpsc::channel();
        let backend = Backend {
            reader: Box::new(ChannelReader(reader)),
            writer: Box::new(Stuck(stuck)),
            resize: Box::new(|_| {}),
        };
        let (session, events) =
            Session::new(backend, TermSize::default(), Palette::DARK, 0).expect("session starts");
        for _ in 0..40 {
            output
                .send(b"\x1b[6n".repeat(10_000))
                .expect("reader is alive");
            while events.recv_blocking().expect("session is alive") != SessionEvent::Wakeup {}
            session.frame();
        }
        let unsent = session.shared.unsent.load(Ordering::Relaxed);
        assert!((MAX_UNSENT..MAX_UNSENT + 16).contains(&unsent), "{unsent}");
    }

    #[test]
    fn dropping_a_session_releases_the_backend_elsewhere() {
        struct Tracked(mpsc::Sender<thread::ThreadId>);
        impl Drop for Tracked {
            fn drop(&mut self) {
                let _ = self.0.send(thread::current().id());
            }
        }
        let (dropped, released) = mpsc::channel();
        let tracked = Tracked(dropped);
        let backend = Backend {
            reader: Box::new(std::io::empty()),
            writer: Box::new(std::io::sink()),
            resize: Box::new(move |_| {
                let _ = &tracked;
            }),
        };
        let session = Session::new(backend, TermSize::default(), Palette::DARK, 0);
        drop(session.expect("session starts"));
        let thread = released.recv_timeout(Duration::from_secs(5));
        assert_ne!(thread.expect("released"), thread::current().id());
    }

    #[test]
    fn tiny_sizes_do_not_panic() {
        let h = harness();
        h.session.resize(TermSize {
            columns: 0,
            lines: 0,
            ..TermSize::default()
        });
        h.feed("世界\r\nabc");
    }
}
