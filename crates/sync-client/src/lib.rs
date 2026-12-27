//! Syncs a vault with the other devices of its owner. See docs/SYNC.md.

mod convert;
mod merge;

#[cfg(test)]
mod tests;

pub use merge::{Batch, Choice, Conflict, Links};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Vault(#[from] termirust_vault::Error),
    #[error(transparent)]
    Protocol(#[from] termirust_sync_protocol::Error),
    #[error("the vault is too large to sync")]
    Full,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
