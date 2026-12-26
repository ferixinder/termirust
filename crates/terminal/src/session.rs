use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::Instant;

use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::{Dimensions, Scroll as GridScroll};
use alacritty_terminal::index::{Column, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::{Config, Osc52, TermMode, viewport_to_point};
use alacritty_terminal::vte::ansi::Processor;
use parking_lot::{Mutex, RwLock};

use crate::frame::{self, Frame};
use crate::keys::{Modifiers, encode_key, encode_paste};
use crate::palette::Palette;

/// Output chunks waiting to be parsed. Bounded so a flood of output slows the sender
/// down instead of growing memory.
const OUTPUT_QUEUE: usize = 16;
const READ_BUFFER: usize = 64 * 1024;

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
    /// Tells the other side about a new size. Dropping it must release the backend.
    pub resize: Box<dyn Fn(TermSize) + Send>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// There is new content to draw. Sent once until the next [`Session::frame`].
    Wakeup,
    /// The program changed the title; `None` restores the default.
    Title(Option<String>),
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
    dirty: AtomicBool,
    events: async_channel::Sender<SessionEvent>,
    input: mpsc::Sender<Vec<u8>>,
}

impl Shared {
    fn wake(&self) {
        if !self.dirty.swap(true, Ordering::AcqRel) {
            self.send(SessionEvent::Wakeup);
        }
    }

    fn send(&self, event: SessionEvent) {
        // Fails only when the UI side is gone, and then nobody needs the event.
        let _ = self.events.try_send(event);
    }

    fn write(&self, bytes: Vec<u8>) {
        // Fails only after the writer stopped; the exit event reports that.
        let _ = self.input.send(bytes);
    }
}

struct Listener(Arc<Shared>);

impl EventListener for Listener {
    fn send_event(&self, event: Event) {
        let shared = &self.0;
        match event {
            Event::PtyWrite(text) => shared.write(text.into_bytes()),
            Event::Title(title) => shared.send(SessionEvent::Title(Some(title))),
            Event::ResetTitle => shared.send(SessionEvent::Title(None)),
            Event::Bell => shared.send(SessionEvent::Bell),
            Event::ColorRequest(index, format) => {
                let color = shared.palette.read().indexed(index);
                shared.write(format(color).into_bytes());
            }
            Event::TextAreaSizeRequest(format) => {
                let size = *shared.size.lock();
                let reply = format(WindowSize {
                    num_lines: size.lines,
                    num_cols: size.columns,
                    cell_width: size.cell_width,
                    cell_height: size.cell_height,
                });
                shared.write(reply.into_bytes());
            }
            // Remote programs must not touch the clipboard; see `Osc52::Disabled` below.
            Event::ClipboardStore(..) | Event::ClipboardLoad(..) => {}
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
    resize: Box<dyn Fn(TermSize) + Send>,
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
            dirty: AtomicBool::new(false),
            events,
            input,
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
            resize,
        } = backend;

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
                }
            })?;

        let (output, output_rx) = mpsc::sync_channel::<Vec<u8>>(OUTPUT_QUEUE);
        thread::Builder::new()
            .name("term-read".into())
            .spawn(move || {
                let mut buffer = vec![0; READ_BUFFER];
                loop {
                    match reader.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(n) if output.send(buffer[..n].to_vec()).is_err() => break,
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
    pub(crate) fn exit_notifier(&self) -> impl FnOnce(Option<u32>) + Send + 'static {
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
        let term = self.term.lock();
        frame::build(&term, &self.shared.palette.read())
    }

    pub fn set_palette(&self, palette: Palette) {
        *self.shared.palette.write() = palette;
    }

    pub fn resize(&self, size: TermSize) {
        let size = size.clamped();
        let previous = std::mem::replace(&mut *self.shared.size.lock(), size);
        if previous != size {
            self.term.lock().resize(size);
            (self.resize)(size);
        }
    }

    /// Sends typed text.
    pub fn input(&self, text: &str) {
        self.send_user_input(text.as_bytes().to_vec());
    }

    /// Sends a special key. Returns `false` when the key produces plain text instead.
    pub fn key(&self, key: &str, modifiers: Modifiers) -> bool {
        let mode = *self.term.lock().mode();
        let bytes = encode_key(key, modifiers, mode);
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

    pub fn scroll(&self, scroll: Scroll) {
        let mut term = self.term.lock();
        let mode = *term.mode();
        match scroll {
            // Full-screen programs have no scrollback, so the wheel moves their cursor.
            Scroll::Lines(n)
                if mode.contains(TermMode::ALT_SCREEN | TermMode::ALTERNATE_SCROLL) =>
            {
                let key = if n > 0 { "up" } else { "down" };
                let bytes = encode_key(key, Modifiers::default(), mode).unwrap_or_default();
                self.shared.write(bytes.repeat(n.unsigned_abs() as usize));
            }
            Scroll::Lines(n) => term.scroll_display(GridScroll::Delta(n)),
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
    }

    pub fn update_selection(&self, line: usize, column: usize, right_half: bool) {
        let mut term = self.term.lock();
        let point = clamp_point(&term, line, column);
        if let Some(selection) = term.selection.as_mut() {
            selection.update(point, side(right_half));
        }
    }

    pub fn selected_text(&self) -> Option<String> {
        self.term
            .lock()
            .selection_to_string()
            .filter(|s| !s.is_empty())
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
    let mut parser: Processor = Processor::new();
    loop {
        // During a synchronized update the parser holds output back. Release it at the
        // deadline in case the program never ends the update.
        let chunk = match parser.sync_timeout().sync_timeout() {
            Some(deadline) => {
                output.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            }
            None => output.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        let (Some(term), Some(shared)) = (term.upgrade(), shared.upgrade()) else {
            return;
        };
        match &chunk {
            Ok(bytes) => parser.advance(&mut *term.lock(), bytes),
            Err(_) => parser.stop_sync(&mut *term.lock()),
        }
        shared.wake();
        if chunk == Err(RecvTimeoutError::Disconnected) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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
    fn word_selection_returns_the_word() {
        let h = harness();
        h.feed("hello world");
        h.session.start_selection(SelectionKind::Word, 0, 7, false);
        assert_eq!(h.session.selected_text().as_deref(), Some("world"));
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
