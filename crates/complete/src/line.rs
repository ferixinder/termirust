use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use zeroize::{Zeroize, Zeroizing};

use crate::MAX_BYTES;

/// Only a matching screen snapshot at Enter can produce a submission.
pub struct Submitted(pub(crate) Zeroizing<String>);

/// Tracks readline-style editing. Give both methods the same logical row prefix,
/// including the prompt and any wrapped rows, without padding or line breaks.
#[derive(Default)]
pub struct Line {
    text: Zeroizing<String>,
    cursor: usize,
    prompt: Option<u64>,
    unknown: bool,
    // The right side of the cursor must have been visible before moving left.
    verified_suffix: usize,
    pending: Zeroizing<Vec<u8>>,
    paste: bool,
}

fn fingerprint(text: &str) -> u64 {
    let mut hash = DefaultHasher::new();
    text.hash(&mut hash);
    hash.finish()
}

impl Line {
    /// Call on output that moves the prompt, a session change, or loss of input.
    /// Only a subsequent Enter or interrupt can establish a new line.
    pub fn invalidate(&mut self) {
        self.text.zeroize();
        self.cursor = 0;
        self.prompt = None;
        self.unknown = true;
        self.verified_suffix = 0;
        self.pending.zeroize();
    }

    /// Whether [`Self::confirmed`] could succeed. Cheap, so that a busy screen needs no
    /// snapshot while nothing is being typed.
    pub fn is_typed(&self) -> bool {
        !self.unknown && !self.paste && self.pending.is_empty() && !self.text.is_empty()
    }

    /// Returns the line and byte cursor only while the visible prefix matches.
    /// A mismatch can be transient on a remote connection. Never cache this result.
    pub fn confirmed(&mut self, left: &str, alternate: bool) -> Option<(&str, usize)> {
        if alternate {
            self.invalidate();
            self.paste = false;
        }
        if !self.is_typed() {
            return None;
        }
        let prompt = left.strip_suffix(&self.text[..self.cursor])?;
        if self.text.len() - self.cursor > self.verified_suffix
            || self.prompt != Some(fingerprint(prompt))
        {
            return None;
        }
        self.verified_suffix = self.text.len();
        Some((&self.text, self.cursor))
    }

    /// Feed outgoing bytes with the screen snapshot **before** sending them.
    /// Only a separate Enter event can submit a command. A batch containing
    /// multiple lines has no intermediate echo evidence.
    pub fn input(&mut self, bytes: &[u8], left: &str, alternate: bool) -> Option<Submitted> {
        let echoed = self.confirmed(left, alternate).is_some();
        if alternate {
            return None;
        }
        let mut submitted = None;
        if echoed && matches!(bytes, b"\r" | b"\n" | b"\r\n") {
            // Keep erased input in the buffer we are about to wipe, never
            // in the spare capacity of a long-lived history entry.
            submitted = Some(Submitted(self.text.clone()));
        }
        for (i, &byte) in bytes.iter().enumerate() {
            if !self.paste && matches!(byte, b'\r' | b'\n' | 3) {
                self.invalidate();
                // The rest of an unbracketed paste has no fresh prompt snapshot.
                self.unknown = i + 1 != bytes.len();
            } else if byte == 27 || self.pending.first() == Some(&27) {
                self.escape(byte);
            } else if !self.unknown {
                self.prompt.get_or_insert_with(|| fingerprint(left));
                self.edit(byte);
            }
        }
        submitted
    }

    fn escape(&mut self, byte: u8) {
        const KEYS: &[(&[u8], u8)] = &[
            (b"\x1b[D", 2),
            (b"\x1bOD", 2),
            (b"\x1b[C", 6),
            (b"\x1bOC", 6),
            (b"\x1b[H", 1),
            (b"\x1bOH", 1),
            (b"\x1b[1~", 1),
            (b"\x1b[7~", 1),
            (b"\x1b[F", 5),
            (b"\x1bOF", 5),
            (b"\x1b[4~", 5),
            (b"\x1b[8~", 5),
            (b"\x1b[200~", 200),
            (b"\x1b[201~", 201),
        ];
        if byte == 27 && !self.pending.is_empty() {
            self.invalidate();
        }
        self.pending.push(byte);
        for &(seq, key) in KEYS {
            if seq == self.pending.as_slice() {
                self.pending.zeroize();
                match key {
                    200 if !self.paste => self.paste = true,
                    201 if self.paste => self.paste = false,
                    1 | 2 | 5 | 6 if !self.paste => self.move_cursor(key),
                    _ => self.invalidate(),
                }
                return;
            }
            if seq.starts_with(&self.pending) {
                return;
            }
        }
        self.invalidate();
    }

    fn move_cursor(&mut self, key: u8) {
        self.cursor = match key {
            1 => 0,
            2 => self.text[..self.cursor]
                .char_indices()
                .next_back()
                .map_or(0, |(i, _)| i),
            6 => self.text[self.cursor..]
                .chars()
                .next()
                .map_or(self.cursor, |c| self.cursor + c.len_utf8()),
            _ => self.text.len(),
        };
    }

    fn edit(&mut self, byte: u8) {
        if self.pending.is_empty() && !self.paste {
            match byte {
                1 | 5 => return self.move_cursor(byte),
                11 => {
                    self.verified_suffix = self
                        .verified_suffix
                        .saturating_sub(self.text.len() - self.cursor);
                    self.text.truncate(self.cursor);
                    return;
                }
                8 | 127 | 21 | 23 => {
                    let before = &self.text[..self.cursor];
                    let start = match byte {
                        21 => 0,
                        23 => before
                            .trim_end()
                            .trim_end_matches(|c: char| !c.is_whitespace())
                            .len(),
                        _ => before.char_indices().next_back().map_or(0, |(i, _)| i),
                    };
                    self.verified_suffix = self.verified_suffix.min(self.text.len() - self.cursor);
                    self.text.replace_range(start..self.cursor, "");
                    self.cursor = start;
                    return;
                }
                _ => {}
            }
        }
        self.pending.push(byte);
        match std::str::from_utf8(&self.pending) {
            Ok(s) if crate::printable(s) && self.text.len() + s.len() <= MAX_BYTES => {
                if self.text.capacity() == 0 {
                    self.text.reserve(MAX_BYTES);
                }
                self.verified_suffix = self.verified_suffix.min(self.text.len() - self.cursor);
                self.text.insert_str(self.cursor, s);
                self.cursor += s.len();
                self.pending.zeroize();
            }
            Err(e) if e.error_len().is_none() => {}
            _ => self.invalidate(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_bytes_arrows_and_edits() {
        let mut line = Line::default();
        for b in "aç🙂".bytes() {
            line.input(&[b], "$ ", false);
        }
        assert_eq!(line.confirmed("$ aç🙂", false), Some(("aç🙂", 7)));
        line.input(b"\x1b[", "$ aç🙂", false);
        assert!(line.confirmed("$ aç🙂", false).is_none());
        line.input(b"D", "$ aç🙂", false);
        assert_eq!(line.confirmed("$ aç", false), Some(("aç🙂", 3)));
        line.input(b"\x7f", "$ aç", false);
        assert_eq!(line.confirmed("$ a", false), Some(("a🙂", 1)));
        line.input(b"b", "$ a", false);
        line.input(b"\x1bOC", "$ ab", false);
        assert_eq!(line.confirmed("$ ab🙂", false), Some(("ab🙂", 6)));
        line.input(b"\x1bOH", "$ ab🙂", false);
        assert_eq!(line.confirmed("$ ", false), Some(("ab🙂", 0)));
        line.input(b"\x1b[4~", "$ ", false);
        line.input(b"\x08", "$ ab🙂", false);
        assert_eq!(line.confirmed("$ ab", false), Some(("ab", 2)));
        line.input(b"\x1b[D\x1b[D", "$ ab", false);
        assert_eq!(line.confirmed("$ ", false), Some(("ab", 0)));
    }

    #[test]
    fn readline_kills_before_and_after_cursor() {
        let mut line = Line::default();
        line.input(b"git hi  ", "", false);
        line.input(b"\x17", "git hi  ", false);
        assert_eq!(line.confirmed("git ", false), Some(("git ", 4)));
        line.input(b"\x01", "git ", false);
        line.input(b"sudo ", "", false);
        assert_eq!(line.confirmed("sudo ", false), Some(("sudo git ", 5)));
        line.input(b"\x15", "sudo ", false);
        line.input(b"\x05", "", false);
        assert_eq!(line.confirmed("git ", false), Some(("git ", 4)));
        line.input(b"\x1b[D", "git ", false);
        line.input(b"\x0b", "git", false);
        let submitted = line.input(b"\r\n", "git", false).expect("confirmed");
        assert_eq!(submitted.0.as_str(), "git");
        assert!(line.confirmed("", false).is_none());
    }

    #[test]
    fn never_exposes_a_hidden_password_even_after_cursor_motion() {
        for password in ["word:", "Password:", "sensitive"] {
            let mut line = Line::default();
            let prompt = "Password:";
            line.input(password.as_bytes(), prompt, false);
            assert!(line.confirmed(prompt, false).is_none());
            line.input(b"\x01", prompt, false);
            assert!(line.confirmed(prompt, false).is_none());
            assert!(line.input(b"\r", prompt, false).is_none());
        }
        let mut line = Line::default();
        line.input(b"git", "$ ", false);
        line.input(b"hidden", "$ git", false);
        line.input(b"\x1b[H", "$ git", false);
        assert!(line.confirmed("$ ", false).is_none());
        assert!(line.input(b"\r", "$ ", false).is_none());
    }

    #[test]
    fn unknown_input_requires_a_boundary() {
        for key in [
            b"\t".as_slice(),
            b"\x1b[A",
            b"\x1bOB",
            b"\x12",
            b"\x1bz",
            b"\x1b[99~",
            b"\xff",
        ] {
            let mut line = Line::default();
            line.input(key, "", false);
            line.input(b"ls", "", false);
            assert!(line.confirmed("ls", false).is_none());
            assert!(line.input(b"\r", "ls", false).is_none());
            line.input(b"git", "", false);
            assert!(line.confirmed("git", false).is_some());
            line.invalidate();
            line.input(b"ls", "", false);
            assert!(line.confirmed("ls", false).is_none());
            line.input(b"\x03", "", false);
            line.input(b"ls", "", false);
            assert!(line.confirmed("ls", false).is_some());
        }
    }

    #[test]
    fn alternate_screen_drops_state_and_never_submits() {
        let mut line = Line::default();
        line.input(b"ls", "", false);
        assert!(line.confirmed("ls", true).is_none());
        assert!(line.input(b"git\r", "git", true).is_none());
        line.input(b"ls", "", false);
        assert!(line.confirmed("ls", false).is_none());
        line.input(b"\r", "", false);
        line.input(b"ls", "", false);
        assert!(line.confirmed("ls", false).is_some());
    }

    #[test]
    fn paste_must_finish_and_be_single_line() {
        let mut line = Line::default();
        line.input(b"\x1b[20", "", false);
        line.input(b"0~git status\x1b[2", "", false);
        assert!(line.confirmed("git status", false).is_none());
        line.input(b"01~", "git status", false);
        assert!(line.input(b"\r", "git status", false).is_some());
        line.input(b"\x1b[200~ls\rsecret\npwd\x1b[201~", "", false);
        assert!(line.confirmed("pwd", false).is_none());
        assert!(line.input(b"\r", "pwd", false).is_none());
        line.input(b"ls\rpwd", "", false);
        assert!(line.confirmed("pwd", false).is_none());
        assert!(line.input(b"\r", "pwd", false).is_none());
        line.input(&[b'x'; MAX_BYTES + 1], "", false);
        assert!(line.confirmed(&"x".repeat(MAX_BYTES + 1), false).is_none());
    }
}
