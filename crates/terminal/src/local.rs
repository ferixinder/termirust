//! Local shell sessions.

use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};

use crate::palette::Palette;
use crate::session::{Backend, Session, SessionEvent, TermSize};

/// Which shell to start. The default is the user's own shell.
#[derive(Clone, Debug, Default)]
pub struct Shell {
    pub program: Option<PathBuf>,
    pub args: Vec<String>,
}

/// How often the shell is checked for its end.
const EXIT_POLL: Duration = Duration::from_millis(100);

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
    let master = pair.master;
    let (open, closed) = mpsc::channel::<()>();
    let backend = Backend {
        reader,
        writer,
        resize: Box::new(move |size| {
            // Dropped together with the terminal, which tells the thread below to stop.
            let _ = &open;
            // A failed resize leaves the old size, which is still usable.
            let _ = master.resize(pty_size(size));
        }),
    };
    let (session, events) = Session::new(backend, size, palette, scrollback)?;

    let notify = session.exit_notifier();
    // Only this thread touches the process. Killing it from elsewhere could hit another
    // process that got the same id after this one ended.
    thread::Builder::new()
        .name("term-wait".into())
        .spawn(move || {
            let status = loop {
                match child.try_wait() {
                    Ok(None) => {}
                    status => break status.ok().flatten(),
                }
                if closed.recv_timeout(EXIT_POLL) == Err(RecvTimeoutError::Disconnected) {
                    // Fails when the shell has just ended by itself.
                    let _ = child.kill();
                    break child.wait().ok();
                }
            };
            notify(status.map(|status| status.exit_code()));
        })?;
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
    use std::time::Instant;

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

    #[test]
    fn closing_a_busy_shell_does_not_block() {
        let (program, args): (_, &[&str]) = if cfg!(windows) {
            (
                "cmd.exe",
                &["/q", "/c", "for /l %i in (0,0,1) do echo busy"],
            )
        } else {
            (
                "/bin/sh",
                &["-c", "trap '' HUP; while :; do echo busy; done"],
            )
        };
        let shell = Shell {
            program: Some(program.into()),
            args: args.iter().map(|&arg| arg.into()).collect(),
        };
        let (session, events) =
            spawn(&shell, TermSize::default(), Palette::DARK, 100).expect("shell starts");
        while events.recv_blocking().expect("event") != SessionEvent::Wakeup {}
        let start = Instant::now();
        drop(session);
        assert!(start.elapsed() < Duration::from_millis(200));
    }
}
