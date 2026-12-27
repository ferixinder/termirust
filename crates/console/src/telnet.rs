//! Telnet sends all data, including passwords, in clear text.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use socket2::SockRef;
use termirust_terminal::{Backend, TermSize};

use crate::{Error, Exit};

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const BINARY: u8 = 0;
const ECHO: u8 = 1;
const SGA: u8 = 3;
const TTYPE: u8 = 24;
const NAWS: u8 = 31;
const SEND: u8 = 1;

/// Blocking. Run on a background thread. The timeout includes name resolution.
pub fn connect(
    host: &str,
    port: u16,
    size: TermSize,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<(Backend, Exit), Error> {
    let host = host.to_owned();
    crate::open(cancel, timeout, move |stop, start| {
        let mut addresses = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|_| Error::Connect)?;
        let mut error = Error::Connect;
        while let Some(address) = addresses.next() {
            if stop.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let remaining = timeout.checked_sub(start.elapsed()).ok_or(Error::Timeout)?;
            let attempts = u32::try_from(addresses.len())
                .unwrap_or(u32::MAX)
                .saturating_add(1);
            match TcpStream::connect_timeout(&address, remaining / attempts) {
                Ok(stream) => return backend(stream, size).map_err(|_| Error::Connect),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => error = Error::Timeout,
                Err(_) => {}
            }
        }
        Err(error)
    })
}

fn backend(stream: TcpStream, size: TermSize) -> io::Result<(Backend, Exit)> {
    stream.set_nodelay(true)?;
    SockRef::from(&stream).set_keepalive(true)?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    let (exit, rx) = async_channel::bounded(1);
    let link = Arc::new(Link {
        stream,
        exit,
        output: Mutex::new(Output {
            size,
            naws: false,
            binary: false,
            cr: false,
        }),
    });
    let close = Close(link.clone());
    let backend = Backend {
        reader: Box::new(Reader {
            link: link.clone(),
            state: State::Data,
            cr: false,
            local: [false; 256],
            remote: [false; 256],
            replies: 0,
            window: Instant::now(),
        }),
        writer: Box::new(Writer(link)),
        resize: Box::new(move |size| close.resize(size)),
    };
    Ok((backend, rx))
}

struct Link {
    stream: TcpStream,
    exit: async_channel::Sender<()>,
    output: Mutex<Output>,
}

impl Link {
    fn close(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
        let _ = self.exit.try_send(());
        self.exit.close();
    }

    // Serialize user input, replies and resizes. A peer that stops reading
    // must not trap the resize thread behind the writer forever.
    fn send(&self, mut bytes: &[u8]) -> io::Result<()> {
        let start = Instant::now();
        while !bytes.is_empty() {
            match (&self.stream).write(bytes) {
                Ok(n) if n > 0 && start.elapsed() < Duration::from_secs(2) => bytes = &bytes[n..],
                _ => {
                    self.close();
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            }
        }
        Ok(())
    }
}

struct Close(Arc<Link>);

impl Drop for Close {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl Close {
    fn resize(&self, size: TermSize) {
        let mut out = self.0.output.lock();
        out.size = size;
        if out.naws {
            let _ = self.0.send(&naws(size));
        }
    }
}

fn escaped(bytes: &mut Vec<u8>, byte: u8) {
    bytes.push(byte);
    if byte == IAC {
        bytes.push(IAC);
    }
}

fn naws(size: TermSize) -> Vec<u8> {
    let mut bytes = vec![IAC, SB, NAWS];
    for byte in size
        .columns
        .to_be_bytes()
        .into_iter()
        .chain(size.lines.to_be_bytes())
    {
        escaped(&mut bytes, byte);
    }
    bytes.extend([IAC, SE]);
    bytes
}

struct Output {
    size: TermSize,
    naws: bool,
    binary: bool,
    cr: bool,
}

impl Output {
    fn finish_cr(&mut self, link: &Link) -> io::Result<()> {
        if std::mem::take(&mut self.cr) {
            link.send(b"\r\0")?;
        }
        Ok(())
    }

    fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(data.len() + 2);
        for &byte in data {
            if std::mem::take(&mut self.cr) {
                if byte == b'\n' {
                    bytes.extend(b"\r\n");
                    continue;
                }
                bytes.extend(b"\r\0");
            }
            match byte {
                b'\r' if !self.binary => self.cr = true,
                b'\n' if !self.binary => bytes.extend(b"\r\n"),
                _ => escaped(&mut bytes, byte),
            }
        }
        bytes
    }
}

struct Writer(Arc<Link>);

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut out = self.0.output.lock();
        let n = buf.len().min(8192);
        self.0.send(&out.encode(&buf[..n]))?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.output.lock().finish_cr(&self.0)
    }
}

#[derive(Clone, Copy)]
enum State {
    Data,
    Command,
    Option(u8),
    // Match exactly TTYPE SEND without buffering arbitrary subnegotiations.
    Sub,
    TerminalType,
    TypeRequested,
    Discard,
    SubCommand(bool),
}

struct Reader {
    link: Arc<Link>,
    state: State,
    cr: bool,
    local: [bool; 256],
    remote: [bool; 256],
    replies: usize,
    window: Instant,
}

impl Reader {
    fn allow_reply(&mut self) -> io::Result<()> {
        if self.window.elapsed() >= Duration::from_secs(1) {
            self.window = Instant::now();
            self.replies = 0;
        }
        if self.replies >= 128 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.replies += 1;
        Ok(())
    }

    fn negotiate(&mut self, verb: u8, option: u8) -> io::Result<()> {
        let local = matches!(verb, DO | DONT);
        let request = matches!(verb, DO | WILL);
        let (options, supported, yes, no) = if local {
            (
                &mut self.local,
                matches!(option, BINARY | SGA | NAWS | TTYPE),
                WILL,
                WONT,
            )
        } else {
            (
                &mut self.remote,
                matches!(option, BINARY | SGA | ECHO),
                DO,
                DONT,
            )
        };
        // We never initiate a change, so there are no pending requests.
        // Ignore duplicates, including negative acknowledgements of refusals.
        let active = &mut options[usize::from(option)];
        if *active == request {
            return Ok(());
        }
        let enable = request && supported;
        *active = enable;
        self.allow_reply()?;
        let mut out = self.link.output.lock();
        if local && option == BINARY {
            out.finish_cr(&self.link)?;
            out.binary = enable;
        }
        self.link
            .send(&[IAC, if enable { yes } else { no }, option])?;
        if local && option == NAWS {
            out.naws = enable;
            if enable {
                self.link.send(&naws(out.size))?;
            }
        }
        Ok(())
    }

    fn decode(&mut self, byte: u8) -> io::Result<Option<u8>> {
        self.state = match (self.state, byte) {
            (State::Data, IAC) => State::Command,
            (State::Data, _) | (State::Command, IAC) => {
                self.state = State::Data;
                let nul = self.cr && byte == 0;
                self.cr = !self.remote[usize::from(BINARY)] && byte == b'\r';
                return Ok((!nul).then_some(byte));
            }
            (State::Command, WILL | WONT | DO | DONT) => State::Option(byte),
            (State::Command, SB) => State::Sub,
            (State::Option(verb), _) => {
                self.negotiate(verb, byte)?;
                State::Data
            }
            (State::Sub, TTYPE) => State::TerminalType,
            (State::TerminalType, SEND) => State::TypeRequested,
            (State::SubCommand(requested), SE) => {
                if requested && self.local[usize::from(TTYPE)] {
                    self.allow_reply()?;
                    let _guard = self.link.output.lock();
                    self.link.send(b"\xff\xfa\x18\x00xterm-256color\xff\xf0")?;
                }
                State::Data
            }
            (State::Command, _) => State::Data,
            (State::SubCommand(_), _) => State::Discard,
            (state, IAC) => State::SubCommand(matches!(state, State::TypeRequested)),
            _ => State::Discard,
        };
        Ok(None)
    }
}

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let n = match (&self.link.stream).read(buf) {
                Ok(n) if n > 0 => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                _ => {
                    self.link.close();
                    return Ok(0);
                }
            };
            let mut used = 0;
            for i in 0..n {
                match self.decode(buf[i]) {
                    Ok(Some(byte)) => {
                        buf[used] = byte;
                        used += 1;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        self.link.close();
                        return Err(e);
                    }
                }
            }
            if used != 0 {
                return Ok(used);
            }
        }
    }
}
