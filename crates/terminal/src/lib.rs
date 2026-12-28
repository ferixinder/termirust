//! Terminal engine for termirust.
//!
//! This crate knows nothing about the UI. A [`Session`] owns the emulator state and
//! exchanges bytes with a [`Backend`]; [`local::spawn`] provides the local shell.

mod frame;
mod guard;
mod keys;
pub mod local;
mod palette;
mod session;

pub use frame::{Cursor, CursorStyle, Frame, Run, RunStyle};
pub use keys::Modifiers;
pub use palette::{Palette, Rgb};
pub use session::{
    Backend, Hit, Link, SEARCH_LIMIT, Scroll, SelectionKind, Session, SessionEvent, TermSize,
};
