//! Hosts that are reached without SSH: over Telnet or a serial line.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use termirust_console::serial::{self, Break};
use termirust_console::{Error, Exit, telnet};
use termirust_i18n::Msg;
use termirust_terminal::{Backend, TermSize};
use termirust_vault::{FlowControl, Host, Parity, Protocol, SerialLine};

use crate::store::Data;

pub const TELNET_PORT: u16 = 23;
const TIMEOUT: Duration = Duration::from_secs(20);
/// Long enough for every speed that is still in use.
const BREAK: Duration = Duration::from_millis(400);

pub enum Line {
    Telnet { address: String, port: u16 },
    Serial(PathBuf, serial::Config),
}

pub struct Opened {
    pub backend: Backend,
    pub exit: Exit,
    pub break_signal: Option<Arc<Break>>,
}

/// Stops connecting when nobody waits for it any more.
#[derive(Default)]
pub struct Cancel(pub Arc<AtomicBool>);

impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Returns `None` for hosts that use SSH. The error says why a host cannot be reached.
pub fn line(data: &Data, host: &Host) -> Option<Result<Line, Msg>> {
    match host.protocol {
        Protocol::Ssh | Protocol::Mosh => None,
        Protocol::Telnet => {
            let settings = data.effective(host);
            // Going there directly could be exactly what the user wants to avoid.
            let detour = settings.proxy.is_some()
                || settings.jump_hosts.is_some_and(|hosts| !hosts.is_empty());
            Some(if detour {
                Err(Msg::ErrorTelnetRoute)
            } else {
                Ok(Line::Telnet {
                    address: host.address.trim_matches(['[', ']']).to_owned(),
                    port: telnet_port(host),
                })
            })
        }
        Protocol::Serial(line) => Some(match config(line) {
            Some(config) => Ok(Line::Serial(host.address.as_str().into(), config)),
            None => Err(Msg::ErrorSerial),
        }),
    }
}

/// The port of a group is meant for SSH.
pub fn telnet_port(host: &Host) -> u16 {
    host.settings.port.unwrap_or(TELNET_PORT)
}

fn config(line: SerialLine) -> Option<serial::Config> {
    use serial::{DataBits, StopBits};
    Some(serial::Config {
        baud: line.baud,
        data_bits: match line.data_bits {
            5 => DataBits::Bits5,
            6 => DataBits::Bits6,
            7 => DataBits::Bits7,
            8 => DataBits::Bits8,
            _ => return None,
        },
        parity: match line.parity {
            Parity::None => serial::Parity::None,
            Parity::Odd => serial::Parity::Odd,
            Parity::Even => serial::Parity::Even,
        },
        stop_bits: match line.stop_bits {
            1 => StopBits::One,
            2 => StopBits::Two,
            _ => return None,
        },
        flow_control: match line.flow_control {
            FlowControl::None => serial::FlowControl::None,
            FlowControl::Software => serial::FlowControl::XonXoff,
            FlowControl::Hardware => serial::FlowControl::RtsCts,
        },
    })
}

impl Line {
    /// Where it leads to, for the progress.
    pub fn target(&self) -> String {
        match self {
            Self::Telnet { address, .. } => address.clone(),
            Self::Serial(path, _) => path.display().to_string(),
        }
    }

    /// Blocks until the line is open.
    pub fn open(self, cancel: &AtomicBool) -> Result<Opened, Error> {
        match self {
            Self::Telnet { address, port } => {
                let size = TermSize::default();
                let (backend, exit) = telnet::connect(&address, port, size, TIMEOUT, cancel)?;
                Ok(Opened {
                    backend,
                    exit,
                    break_signal: None,
                })
            }
            Self::Serial(path, config) => {
                let (backend, break_signal, exit) = serial::open(&path, config, cancel)?;
                Ok(Opened {
                    backend,
                    exit,
                    break_signal: Some(Arc::new(break_signal)),
                })
            }
        }
    }
}

/// Blocks as long as the signal takes.
pub fn send_break(signal: &Break) -> Result<(), Error> {
    signal.set(true)?;
    std::thread::sleep(BREAK);
    signal.set(false)
}

pub fn error_text(err: &Error) -> Msg {
    match err {
        Error::Cancelled => Msg::SshErrorCancelled,
        Error::Timeout => Msg::SshErrorTimeout,
        Error::Connect => Msg::SshErrorConnect,
        Error::Serial => Msg::ErrorSerial,
        Error::Worker => Msg::SshErrorProtocol,
    }
}
