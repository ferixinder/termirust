//! Records what a session shows, and shows it again.

use std::io::{self, Cursor, Read};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use gpui::*;
use termirust_i18n::Msg;
use termirust_terminal::{Backend, Session, TermSize};
use termirust_vault::{LogId, LogWriter, SessionLog};
use zeroize::Zeroizing;

use crate::editor::{Editor, EditorEvent, commit, delete_button, editor, vault_error};
use crate::form::frame;
use crate::i18n::t;
use crate::settings;
use crate::store::data;
use crate::terminal_view::{SCROLLBACK, TerminalView};
use crate::theme::terminal_palette;

/// Output waits this long for more, so that single key presses do not become chunks of
/// their own. After a crash this much is missing.
const DELAY: Duration = Duration::from_secs(1);
const FULL: usize = 32 * 1024;

pub fn log_dir(cx: &App) -> Option<PathBuf> {
    settings::dir(cx).map(|dir| dir.join("logs"))
}

/// Passes everything on that is read and keeps a copy.
struct Recorder {
    reader: Box<dyn Read + Send>,
    copy: SyncSender<Zeroizing<Vec<u8>>>,
}

impl Read for Recorder {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.reader.read(buffer)?;
        // Fails when the log is full or the disk is. The user is told about it.
        let _ = self.copy.send(Zeroizing::new(buffer[..count].to_vec()));
        Ok(count)
    }
}

/// Why a session is not recorded any more.
pub enum Stopped {
    Full,
    Failed(termirust_vault::Error),
}

pub type Recorded = (Box<dyn Read + Send>, async_channel::Receiver<Stopped>);

/// Also gives a channel that says when the recording ends before the session does.
pub fn record(reader: Box<dyn Read + Send>, log: LogWriter) -> io::Result<Recorded> {
    let (copy, output) = sync_channel(16);
    let (stop, stopped) = async_channel::bounded(1);
    thread::Builder::new()
        .name("session-log".into())
        .spawn(move || {
            let reason = match write(log, &output) {
                Ok(true) => return,
                Ok(false) => Stopped::Full,
                Err(err) => Stopped::Failed(err),
            };
            let _ = stop.try_send(reason);
        })?;
    Ok((Box::new(Recorder { reader, copy }), stopped))
}

/// Returns `false` when the log is full.
fn write(
    mut log: LogWriter,
    output: &Receiver<Zeroizing<Vec<u8>>>,
) -> termirust_vault::Result<bool> {
    // Nothing is written while nothing happens.
    while let Ok(mut waiting) = output.recv() {
        let deadline = Instant::now() + DELAY;
        while waiting.len() < FULL {
            let rest = deadline.saturating_duration_since(Instant::now());
            let Ok(bytes) = output.recv_timeout(rest) else {
                break;
            };
            waiting = Zeroizing::new([waiting.as_slice(), &bytes].concat());
        }
        if !log.write(&waiting)? {
            log.finish()?;
            return Ok(false);
        }
    }
    log.finish()?;
    Ok(true)
}

/// The date and time in the user's time zone.
pub fn local_time(seconds: u64) -> String {
    let time = i64::try_from(seconds).ok();
    let time = time.and_then(|s| jiff::Timestamp::from_second(s).ok());
    time.map(|time| {
        let zone = jiff::tz::TimeZone::system();
        time.to_zoned_datetime(zone)
            .strftime("%Y-%m-%d %H:%M")
            .to_string()
    })
    .unwrap_or_default()
}

pub struct LogView {
    log: SessionLog,
    terminal: Option<Entity<TerminalView>>,
    error: Option<SharedString>,
}

editor!(LogView);

impl LogView {
    pub fn new(log: SessionLog, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let palette = terminal_palette(cx);
        let (dir, source) = (log_dir(cx), log.clone());
        let opened = cx.background_spawn(async move {
            let dir = dir.ok_or(io::Error::from(io::ErrorKind::NotFound))?;
            let content = source.read(&dir)?;
            let backend = Backend {
                reader: Box::new(Cursor::new(content.output)),
                // Answers to questions the program asked back then.
                writer: Box::new(io::sink()),
                resize: Box::new(|_| {}),
            };
            let started = Session::new(backend, TermSize::default(), palette, SCROLLBACK)?;
            Ok::<_, termirust_vault::Error>((started, content.complete))
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = opened.await;
            let _ = this.update_in(cx, |this, _, cx| {
                match result {
                    Ok(((session, events), complete)) => {
                        let palette = terminal_palette(cx);
                        this.terminal = Some(
                            cx.new(|cx| TerminalView::new(session, events, palette, None, cx)),
                        );
                        if !complete {
                            this.error = Some(t(Msg::LogIncomplete, cx));
                        }
                    }
                    Err(err) => this.error = Some(vault_error(&err, cx)),
                }
                cx.notify();
            });
        })
        .detach();
        Self {
            log,
            terminal: None,
            error: None,
        }
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        let log = self.log.clone();
        let dir = log_dir(cx);
        commit(self, cx, EditorEvent::Closed, move |w| {
            w.delete::<SessionLog>(log.id.uuid())?;
            // Without its key the file is worthless, so a leftover does no harm.
            dir.map_or(Ok(()), |dir| log.delete(&dir))
        });
    }
}

impl Render for LogView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        frame(
            self.log.name.clone().into(),
            Some(local_time(self.log.started).into()),
            [delete_button(cx, Self::delete)],
            self.error.clone(),
            cx,
        )
        .child(
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .children(self.terminal.clone()),
        )
    }
}

pub fn find(id: LogId, cx: &App) -> Option<SessionLog> {
    data(cx).logs.iter().find(|log| log.id == id).cloned()
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read as _};
    use std::time::{Duration, Instant};

    use termirust_vault::{Host, HostId, Protocol, SessionLog, Settings};

    use super::record;

    #[test]
    fn recorded_output_is_passed_on_and_kept() {
        let host = Host {
            id: HostId::new(),
            label: String::new(),
            address: "web".into(),
            protocol: Protocol::Ssh,
            group: None,
            tags: Vec::new(),
            notes: String::new(),
            settings: Settings::default(),
        };
        let dir = tempfile::tempdir().expect("temp dir");
        let log = SessionLog::new(&host).expect("log");
        let writer = log.create(dir.path()).expect("file");
        let output = vec![b'x'; 100_000];
        let reader = Box::new(Cursor::new(output.clone()));
        let (mut reader, stopped) = record(reader, writer).expect("thread");
        let mut seen = Vec::new();
        reader.read_to_end(&mut seen).expect("output");
        assert!(seen == output);
        drop(reader);
        let start = Instant::now();
        loop {
            let content = log.read(dir.path()).expect("log");
            if content.complete {
                assert!(content.output[..] == output);
                assert!(stopped.recv_blocking().is_err());
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
