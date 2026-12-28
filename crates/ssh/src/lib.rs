//! SSH connections and channels for termirust. Network work runs on a shared
//! runtime. Public futures can be polled from any executor.
//!
//! Applications that install a logger should filter out russh and its agent
//! transport diagnostics. Upstream debug logs can include agent request data.

mod auth;
mod channel;
mod connect;
mod forward;
pub mod key_tools;
mod known_hosts;
mod proxy;
mod runtime;
#[cfg(test)]
mod tests;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

pub use channel::{ExecOutput, ExitStatus, SftpStream};
pub use connect::{Connection, connect};
pub use forward::{Forward, ForwardEvent};
pub use known_hosts::{HostKeyStatus, KnownHost, KnownHosts, check as check_host_key};
pub use runtime::runtime;
pub use russh::MethodKind;
use zeroize::Zeroizing;

/// Auth and proxy secret text, erased when dropped.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

#[derive(Clone)]
pub struct Endpoint {
    /// Hostname or IP address without brackets.
    pub host: String,
    pub port: u16,
}

/// Authentication methods are attempted in order. An absent password or an
/// encrypted key without a passphrase opens a prompt.
pub enum Auth {
    Agent,
    Key {
        private_key: Secret,
        passphrase: Option<Secret>,
        certificate: Option<String>,
    },
    Password(Option<Secret>),
    KeyboardInteractive,
}

/// A jump host or the final SSH server.
pub struct Hop {
    pub endpoint: Endpoint,
    pub username: String,
    pub auth: Vec<Auth>,
    /// Appends legacy algorithms to the secure preferences for this hop.
    pub legacy_algorithms: bool,
}

pub enum Proxy {
    /// SOCKS5 with proxy-side DNS. RFC 1929 credentials travel in cleartext to the proxy.
    Socks5 {
        endpoint: Endpoint,
        credentials: Option<ProxyCredentials>,
    },
    /// Plain HTTP CONNECT. Basic credentials travel in cleartext to the proxy.
    HttpConnect {
        endpoint: Endpoint,
        credentials: Option<ProxyCredentials>,
    },
    /// Runs a program directly. Each argument is expanded independently
    /// (%h, %p, %%). Supply a native executable that treats arguments as data.
    Command { program: PathBuf, args: Vec<String> },
}

pub struct ProxyCredentials {
    pub username: Secret,
    pub password: Secret,
}

pub struct Target {
    pub destination: Hop,
    /// Keepalive interval for every hop. None disables keepalives.
    pub keepalive: Option<Duration>,
    /// Exposes the local agent to the final server while an enabled shell is open.
    pub agent_forwarding: bool,
    pub environment: Vec<(String, String)>,
    /// Deadline for reaching and key-exchanging with each hop, excluding UI prompts.
    /// Authentication I/O uses this deadline per operation, including all
    /// rounds of one keyboard-interactive exchange, excluding UI prompts.
    pub connect_timeout: Duration,
    /// In traversal order. Each jump uses its own authentication and trust policy.
    pub jumps: Vec<Hop>,
    /// Applied before the first SSH server. Further hops travel inside SSH.
    pub proxy: Option<Proxy>,
    /// For files and port forwards, which send more at once than terminals.
    pub bulk: bool,
    /// Fails if the destination lets anybody in without checking one of the given methods.
    pub require_credential: bool,
}

impl Target {
    pub fn new(destination: Hop) -> Self {
        Self {
            destination,
            keepalive: Some(Duration::from_secs(15)),
            require_credential: false,
            agent_forwarding: false,
            environment: Vec::new(),
            connect_timeout: Duration::from_secs(15),
            jumps: Vec::new(),
            proxy: None,
            bulk: false,
        }
    }
}

/// Identifies a prompt or progress event. Hop indices start at zero.
#[derive(Clone)]
pub struct Peer {
    pub endpoint: Endpoint,
    pub username: String,
    pub hop_index: usize,
    pub is_destination: bool,
}

pub struct HostKeyPrompt {
    pub peer: Peer,
    pub key_type: String,
    pub fingerprint: String,
    pub openssh_key: String,
    pub status: HostKeyStatus,
}

pub struct InteractivePrompt {
    pub peer: Peer,
    pub name: String,
    pub instructions: String,
    pub questions: Vec<Question>,
}

pub struct Question {
    pub text: String,
    pub echo: bool,
}

pub type PromptFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Called from the SSH runtime. A UI can enqueue each prompt and return a
/// future reading a reply channel. Returning None cancels a credential prompt.
pub trait Prompter: Send + Sync + 'static {
    /// The destination's untrusted SSH identification, before authentication.
    fn identification(&self, _id: &[u8]) {}
    fn verify_host_key(&self, prompt: HostKeyPrompt) -> PromptFuture<'_, bool>;
    fn password(&self, peer: Peer) -> PromptFuture<'_, Option<Secret>>;
    fn key_passphrase(&self, peer: Peer) -> PromptFuture<'_, Option<Secret>>;
    fn keyboard_interactive(
        &self,
        prompt: InteractivePrompt,
    ) -> PromptFuture<'_, Option<Vec<Secret>>>;
}

pub enum Progress {
    Connecting(Peer),
    Authenticating(Peer),
    /// Server-provided authentication notice, with terminal controls removed.
    Banner(Peer, String),
    Connected(Peer),
}

/// Error variants contain no addresses, command text, or credentials.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("runtime")]
    Runtime,
    #[error("dns")]
    Dns,
    #[error("connect")]
    Connect,
    #[error("timeout")]
    Timeout,
    #[error("proxy")]
    Proxy,
    #[error("host key rejected")]
    HostKeyRejected,
    #[error("authentication failed")]
    AuthFailed { remaining: Vec<MethodKind> },
    #[error("key unreadable")]
    KeyUnreadable,
    #[error("wrong passphrase")]
    WrongPassphrase,
    #[error("agent unavailable")]
    AgentUnavailable,
    #[error("cancelled")]
    Cancelled,
    #[error("disconnected")]
    Disconnected,
    #[error("protocol")]
    Protocol,
    #[error("output limit")]
    OutputLimit,
    #[error("forwarding")]
    Forward,
}

impl From<russh::Error> for Error {
    fn from(error: russh::Error) -> Self {
        match error {
            russh::Error::UnknownKey => Self::HostKeyRejected,
            russh::Error::NoAuthMethod => Self::AuthFailed {
                remaining: Vec::new(),
            },
            russh::Error::HUP => Self::Disconnected,
            russh::Error::KeepaliveTimeout | russh::Error::InactivityTimeout => Self::Timeout,
            russh::Error::Disconnect
            | russh::Error::RecvError
            | russh::Error::SendError
            | russh::Error::IO(_) => Self::Disconnected,
            _ => Self::Protocol,
        }
    }
}
