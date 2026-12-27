//! Personal vault sync v1. See docs/SYNC.md.

mod chain;
mod codes;
mod content;
mod keys;
mod login;
pub mod pairing;
pub mod records;
pub mod relay;
pub mod signin;
mod wire;

#[cfg(test)]
mod tests;

pub use chain::{
    Action, Chain, EpochKey, MAX_DEVICES, Proposal, Roster, VerifiedBatch, VerifiedManifest,
    listed_devices,
};
pub use codes::{Code, EndpointChange, Invitation, RecoveryCode, SetupCode, Slot};
pub use content::Plaintext;
pub use keys::{Bundle, Keys, Secret, hash, signin_id};
pub use login::Login;
pub use wire::{Context, Decoder, Encoder, Endpoint, Id, MAX_COUNTER, Pin};

pub const MAX_HEADER: usize = 8 * 1024;
pub const MAX_BATCH: usize = 2 * 1024 * 1024;
pub const MAX_SNAPSHOT: usize = 16 * 1024 * 1024;
pub type Hash = [u8; 32];
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid framing, key or size")]
    Framing,
    #[error("unsupported protocol version")]
    UnsupportedVersion,
    #[error("invalid signature, chain or blob digest")]
    InvalidChain,
    #[error("forbidden action")]
    Forbidden,
    #[error("unusable encrypted content")]
    Unusable,
    /// An update may help, so this is not the same as unusable content.
    #[error("content from a newer version")]
    Newer,
    #[error("secure randomness unavailable")]
    Random,
}
