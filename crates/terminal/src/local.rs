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

    #[cfg(unix)]
    let (reader, writer, stop) = unix::open(&*pair.master)?;
    #[cfg(not(unix))]
    let (reader, writer) = (pair.master.try_clone_reader()?, pair.master.take_writer()?);
    let master = pair.master;
    let (open, closed) = mpsc::channel::<()>();
    let backend = Backend {
        reader,
        writer,
        resize: Box::new(move |size| {
            // Dropped together with the terminal, which tells the thread below to stop.
            let _ = &open;
            #[cfg(unix)]
            let _ = &stop;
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

/// Programs that outlive the shell can keep a pseudo terminal open. Reading and writing
/// would then block forever after the tab was closed.
#[cfg(unix)]
mod unix {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::BorrowedFd;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use polling::{Event, Events, Poller};
    use portable_pty::MasterPty;
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

    struct Shared {
        poller: Poller,
        stopped: AtomicBool,
    }

    /// Ends the reader and the writer when dropped.
    pub struct Stop([Arc<Shared>; 2]);

    impl Drop for Stop {
        fn drop(&mut self) {
            for shared in &self.0 {
                shared.stopped.store(true, Ordering::Release);
                // Fails only if the poller is broken, and then its user has ended already.
                let _ = shared.poller.notify();
            }
        }
    }

    /// One direction of the pseudo terminal.
    pub struct Pty {
        file: File,
        shared: Arc<Shared>,
        events: Events,
    }

    #[allow(unsafe_code)]
    pub fn open(master: &dyn MasterPty) -> io::Result<(Box<Pty>, Box<Pty>, Stop)> {
        let fd = master.as_raw_fd().ok_or(io::ErrorKind::Unsupported)?;
        // SAFETY: `master` keeps the descriptor open during this call.
        let master = unsafe { BorrowedFd::borrow_raw(fd) };
        // Shared by all copies of the descriptor. Without it, a read could still block
        // when another program takes the data or reopens the terminal after the wait.
        fcntl_setfl(master, fcntl_getfl(master)? | OFlags::NONBLOCK)?;
        let direction = || {
            let file = File::from(master.try_clone_to_owned()?);
            let shared = Arc::new(Shared {
                poller: Poller::new()?,
                stopped: AtomicBool::new(false),
            });
            // SAFETY: `Pty` owns the descriptor and removes it before closing it.
            unsafe { shared.poller.add(&file, Event::none(0))? };
            io::Result::Ok(Box::new(Pty {
                file,
                shared,
                events: Events::new(),
            }))
        };
        let (reader, writer) = (direction()?, direction()?);
        let stop = Stop([reader.shared.clone(), writer.shared.clone()]);
        Ok((reader, writer, stop))
    }

    impl Pty {
        /// Tries until the operation does not have to wait. `None` when stopped.
        fn when_ready(
            &mut self,
            interest: Event,
            mut operation: impl FnMut(&mut File) -> io::Result<usize>,
        ) -> io::Result<Option<usize>> {
            let Shared { poller, stopped } = &*self.shared;
            while !stopped.load(Ordering::Acquire) {
                match operation(&mut self.file) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    result => return result.map(Some),
                }
                poller.modify(&self.file, interest)?;
                self.events.clear();
                poller.wait(&mut self.events, None)?;
            }
            Ok(None)
        }
    }

    impl Read for Pty {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let result = self.when_ready(Event::readable(0), |file| file.read(buffer));
            match result {
                // Linux reports the end of all programs this way.
                Err(e) if e.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()) => Ok(0),
                result => Ok(result?.unwrap_or(0)),
            }
        }
    }

    impl Write for Pty {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.when_ready(Event::writable(0), |file| file.write(buffer))?
                .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Pty {
        fn drop(&mut self) {
            let _ = self.shared.poller.delete(&self.file);
        }
    }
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

    #[cfg(unix)]
    #[test]
    fn closing_ends_reads_and_writes_while_the_terminal_is_still_in_use() {
        use std::io::{Read as _, Write as _};
        let pair = native_pty_system()
            .openpty(pty_size(TermSize::default()))
            .expect("pseudo terminal");
        let (mut reader, mut writer, stop) = unix::open(&*pair.master).expect("open");
        let (done, ended) = mpsc::channel();
        thread::spawn({
            let done = done.clone();
            move || {
                // The terminal echoes what is written until its buffer is full.
                while reader.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {}
                done.send("reader")
            }
        });
        thread::spawn(move || {
            // Nobody reads this on the other side.
            while writer.write(&[b'x'; 4096]).is_ok() {}
            done.send("writer")
        });
        assert!(ended.recv_timeout(Duration::from_millis(300)).is_err());
        drop(stop);
        let mut threads = [(); 2].map(|()| ended.recv_timeout(Duration::from_secs(5)));
        threads.sort_unstable_by_key(|name| name.ok());
        assert_eq!(threads, [Ok("reader"), Ok("writer")]);
        drop(pair);
    }
}
