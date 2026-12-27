//! A client for `mosh-server`, written from the published protocol and from the
//! behaviour of the released server program. See `SOURCES.md`.
//!
//! Start the server over SSH with [`server_command`], read its answer with [`parse`] and
//! call [`connect`]. The SSH connection is not needed after that.
//!
//! There is no local echo: typed text shows up after one round trip.

mod backend;
mod bootstrap;
mod client;
#[cfg(test)]
mod tests;
mod wire;

use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

pub use backend::connect;
pub use bootstrap::{Key, ServerOptions, parse, server_command};

/// Receive once, then call the session's exit notifier with `None`. After the backend was
/// dropped, this arrives when the server confirmed the end of the session or did not
/// answer for four seconds. A program that quits earlier leaves the server running.
pub type Exit = async_channel::Receiver<()>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The output does not have exactly one valid line with a port and a key.
    #[error("no answer from mosh-server")]
    NoAnswer,
    #[error("cannot open a UDP socket")]
    Socket,
    #[error("cannot start worker")]
    Worker,
}

/// Lets the UI watch a connection. Give a new one to [`connect`] and keep a clone.
#[derive(Clone, Default)]
pub struct Link(Arc<Mutex<Shown>>);

#[derive(Default)]
struct Shown {
    phase: Phase,
    contact: Option<Instant>,
    rtt: Option<Duration>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub phase: Phase,
    /// The time since the server was last heard. It sends something every three seconds,
    /// so a larger value means that the network or the server is gone. The clock of Linux
    /// and macOS does not count the time that the computer slept.
    pub last_contact: Option<Duration>,
    /// The smoothed round trip time.
    pub rtt: Option<Duration>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    /// The server has not answered yet.
    #[default]
    Connecting,
    /// Stays like this while the server is out of reach, because it may come back.
    Connected,
    Closed(End),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The backend was dropped.
    Local,
    /// The program on the server ended.
    Remote,
    /// The server never answered. Often a firewall blocks UDP.
    NoReply,
    /// The server sent something that is not valid or too large.
    Protocol,
    /// The key was used for as much data as is safe.
    KeyExhausted,
}

impl Link {
    pub fn status(&self) -> Status {
        let shown = self.0.lock();
        Status {
            phase: shown.phase,
            last_contact: shown.contact.map(|at| at.elapsed()),
            rtt: shown.rtt,
        }
    }
}
