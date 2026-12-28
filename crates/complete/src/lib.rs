//! Local shell line tracking and completion.
//!
//! Pass outgoing bytes to [Line::input] before writing to the terminal. Record
//! any returned [Submitted] with [History::record]. On redraw, call [suggest]
//! only with the fresh result of [Line::confirmed]. Hide previous results if
//! confirmation fails. Notify [Line::invalidate] when output moves the prompt.

mod catalog;
mod history;
mod line;
mod recipes;
mod secret;
mod shell;
mod suggest;

pub use history::{History, HostId};
pub use line::{Line, Submitted};
pub use suggest::{Context, Kind, Language, Snippet, Suggestion, suggest};

const MAX_BYTES: usize = 1024;

fn printable(text: &str) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}
