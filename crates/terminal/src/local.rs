//! Local shell sessions.

use std::path::PathBuf;
use std::thread;

use anyhow::{Context, Result};
use parking_lot::Mutex;
use portable_pty::{ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};

use crate::palette::Palette;
use crate::session::{Backend, Session, SessionEvent, TermSize};

/// Which shell to start. The default is the user's own shell.
#[derive(Clone, Debug, Default)]
pub struct Shell {
    pub program: Option<PathBuf>,
    pub args: Vec<String>,
}

/// Keeps the PTY open and ends the shell when the session is dropped.
struct Pty {
    master: Mutex<Box<dyn MasterPty + Send>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
}

impl Drop for Pty {
    fn drop(&mut self) {
        // Fails when the shell already exited.
        let _ = self.killer.lock().kill();
    }
}

fn pty_size(size: TermSize) -> PtySize {
    let size = size.clamped();
    PtySize {
        rows: size.lines,
        cols: size.columns,
        pixel_width: size.columns.saturating_mul(size.cell_width),
        pixel_height: size.lines.saturating_mul(size.cell_height),
    }
}

pub fn spawn(
    shell: &Shell,
    size: TermSize,
    palette: Palette,
    scrollback: usize,
) -> Result<(Session, async_channel::Receiver<SessionEvent>)> {
    let pair = native_pty_system()
        .openpty(pty_size(size))
        .context("could not open a pseudo terminal")?;

    let mut command = match shell.program.clone().or_else(default_shell) {
        Some(program) => {
            let mut command = CommandBuilder::new(program);
            command.args(&shell.args);
            command
        }
        None => CommandBuilder::new_default_prog(),
    };
    command.env("TERM", "xterm-256color");
    command.env("COLORTERM", "truecolor");
    command.env("TERM_PROGRAM", "termirust");
    if let Some(home) = std::env::home_dir() {
        command.cwd(home);
    }

    let mut child = pair
        .slave
        .spawn_command(command)
        .context("could not start the shell")?;
    // Held open, the slave would keep the reader from ever seeing the end of output.
    drop(pair.slave);

    let reader = pair.master.try_clone_reader()?;
    let writer = pair.master.take_writer()?;
    let pty = Pty {
        master: Mutex::new(pair.master),
        killer: Mutex::new(child.clone_killer()),
    };
    let backend = Backend {
        reader,
        writer,
        resize: Box::new(move |size| {
            // A failed resize leaves the old size, which is still usable.
            let _ = pty.master.lock().resize(pty_size(size));
        }),
    };
    let (session, events) = Session::new(backend, size, palette, scrollback)?;

    let notify = session.exit_notifier();
    thread::Builder::new()
        .name("term-wait".into())
        .spawn(move || notify(child.wait().ok().map(|status| status.exit_code())))?;
    Ok((session, events))
}

#[cfg(windows)]
fn default_shell() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    ["pwsh.exe", "powershell.exe"].iter().find_map(|name| {
        std::env::split_paths(&path)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

#[cfg(not(windows))]
fn default_shell() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn local_shell_runs_and_reports_its_exit_code() {
        let (program, flag, script) = if cfg!(windows) {
            ("cmd.exe", "/c", "echo termirust-ok& exit 7")
        } else {
            ("/bin/sh", "-c", "echo termirust-ok; exit 7")
        };
        let shell = Shell {
            program: Some(program.into()),
            args: vec![flag.into(), script.into()],
        };
        let (session, events) =
            spawn(&shell, TermSize::default(), Palette::DARK, 100).expect("shell starts");
        let code = loop {
            if let SessionEvent::Exited(code) = events.recv_blocking().expect("event") {
                break code;
            }
        };
        assert_eq!(code, Some(7));

        // The exit can be reported before the last output was parsed.
        let seen = (0..500).any(|_| {
            thread::sleep(Duration::from_millis(10));
            let frame = session.frame();
            frame.runs.iter().any(|r| r.text.contains("termirust-ok"))
        });
        assert!(seen, "output stays visible after the exit");
    }
}
