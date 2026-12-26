//! Encrypted storage for hosts, identities and keys.
//!
//! Every record is encrypted on its own with a random vault key. That key is stored
//! wrapped, either by a key in the operating system's keychain or by a key derived from
//! the user's master password, never both: with a master password the keychain alone
//! cannot open the vault.
//!
//! Whoever can change the file but does not know the key can delete records or put back an
//! older state of the file, but can neither read nor forge anything.

mod backup;
mod crypto;
mod device;
mod log;
mod model;
mod secret;
mod store;

pub use backup::{BackupError, Restored};
pub use device::{DeviceKeys, OsKeychain};
pub use log::{LogContent, LogWriter};
pub use model::*;
pub use secret::Secret;
pub use store::{LockedVault, Opened, Vault, Writer};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the vault is locked")]
    Locked,
    #[error("wrong master password")]
    WrongPassword,
    #[error("the master password must not be empty")]
    EmptyPassword,
    #[error("the vault's key is missing from the system keychain")]
    DeviceKeyMissing,
    #[error("the system keychain is not available: {0}")]
    Keychain(String),
    #[error("the vault is damaged or was changed from outside")]
    Damaged,
    #[error("the vault was created by a newer version of termirust")]
    NewerFormat,
    #[error("the record no longer exists")]
    NotFound,
    #[error("vault file: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("vault file: {0}")]
    Io(#[from] std::io::Error),
    #[error("no secure random numbers available")]
    Random,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
