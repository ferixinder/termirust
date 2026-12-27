//! Syncs a vault with the other devices of its owner. See docs/SYNC.md.

mod account;
mod convert;
mod engine;
mod https;
mod join;
mod merge;
mod remote;
mod scope;
mod signin;
mod walk;

#[cfg(test)]
mod tests;

pub use account::{Device, News};
pub use engine::{Engine, Problem, Report, SignedIn, Status};
pub use https::Https;
pub use join::{Compare, Draft, Recovery, join};
pub use merge::{Batch, Choice, Conflict, Links};
pub use signin::{SignIn, check_password, generate_password};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Vault(#[from] termirust_vault::Error),
    #[error(transparent)]
    Protocol(#[from] termirust_sync_protocol::Error),
    #[error("the vault is too large to sync")]
    Full,
    #[error("the sync server cannot be reached: {0}")]
    Offline(String),
    #[error("the sync server is busy")]
    Busy {
        /// How long it wants to be left alone, in seconds.
        wait: u32,
    },
    #[error("the sync server refused the request ({0})")]
    Refused(u16),
    #[error("the sync server does not let this device in any more")]
    Removed,
    #[error("this device is locked on the page of the sync server")]
    Locked,
    #[error("another device removed this one, and the synced records were deleted here")]
    Left,
    #[error("the sync server shows an older or different history")]
    Rollback,
    #[error("syncing is not set up")]
    Off,
    #[error("the code is not the one that was shown")]
    WrongCode,
    #[error("the setup code has expired")]
    Expired,
    #[error("stopped")]
    Cancelled,
    #[error("a problem with the synced data has to be solved first")]
    Paused,
    #[error("too many attempts, wait ten minutes")]
    TooOften,
    #[error("a version in the conflict has changed in the meantime")]
    Changed,
    #[error("this is not the address of a server")]
    BadAddress,
    #[error("a user name has 3 to 32 letters, digits, dots, hyphens or underscores")]
    BadName,
    #[error("the password is too easy to guess")]
    WeakPassword,
    #[error("the user name or the password is wrong")]
    WrongPassword,
    #[error("somebody else on this server has this user name")]
    NameTaken,
    #[error("the account has no room for another device")]
    NoRoom,
    #[error("the sync server is too old for this")]
    OldServer,
}

pub use remote::{Answer, Ask, Transport};
pub use termirust_sync_protocol::records::{Kind, Value};
pub use termirust_sync_protocol::{Endpoint, Hash, Id};
pub use walk::Fault;

pub type Result<T, E = Error> = std::result::Result<T, E>;
