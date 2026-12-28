//! Limits on what terminal output can make the emulator do.
//!
//! Output comes from machines the user may not trust, and the emulator itself stores some
//! of it without any bound.

use std::borrow::Cow;

use alacritty_terminal::Term;
use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::vte::ansi::{
    Attr, CharsetIndex, ClearMode, CursorShape, CursorStyle, Handler, Hyperlink, KeyboardModes,
    KeyboardModesApplyBehavior, LineClearMode, Mode, ModifyOtherKeys, NamedPrivateMode,
    PrivateMode, Rgb, ScpCharPath, ScpUpdateMode, StandardCharset, TabulationClearMode,
};
use unicode_width::UnicodeWidthChar as _;

use crate::frame::{self, Frame};
use crate::palette::Palette;

/// Longer than any operating system command (OSC) that is supported.
const MAX_OSC: usize = 64 * 1024;
const MAX_TITLE_CHARS: usize = 256;
/// Combining characters per cell. Real text needs only a few.
const MAX_MARKS: usize = 16;

const BEL: u8 = 0x07;
const CANCEL: u8 = 0x18;
const SUBSTITUTE: u8 = 0x1a;
const ESCAPE: u8 = 0x1b;

/// Ends operating system commands that never end themselves. The parser would collect
/// them in memory forever.
#[derive(Default)]
pub(crate) struct OscLimit(OscState, bool);

#[derive(Default)]
enum OscState {
    #[default]
    Text,
    Escape,
    /// Inside a command, with its length so far.
    Command(usize),
    /// Inside a command that was too long.
    Skip,
}

impl OscLimit {
    pub(crate) fn filter<'a>(&mut self, bytes: &'a [u8]) -> Cow<'a, [u8]> {
        // Allocated only once something has to be left out.
        let mut kept: Option<Vec<u8>> = None;
        let mut i = 0;
        while let Some(&byte) = bytes.get(i) {
            let mut keep = true;
            if matches!(self.0, OscState::Command(0)) {
                self.1 = byte == b'8';
            }
            // VTE silently discards C0 inside OSC. Preserve evidence of a malformed URL.
            if self.1
                && matches!(self.0, OscState::Command(_))
                && matches!(byte,0..=6|8..=23|25|28..=31)
            {
                kept.get_or_insert_with(|| bytes[..i].to_vec()).push(0x7f);
                keep = false;
            }
            self.0 = match (&self.0, byte) {
                (OscState::Text, ESCAPE) => OscState::Escape,
                (OscState::Text, _) => {
                    // Plain output is by far the most common case, so skip ahead.
                    let rest = &bytes[i..];
                    let len = rest.iter().position(|&b| b == ESCAPE).unwrap_or(rest.len());
                    if let Some(kept) = &mut kept {
                        kept.extend_from_slice(&rest[..len]);
                    }
                    i += len;
                    continue;
                }
                (OscState::Escape, b']') => OscState::Command(0),
                (OscState::Escape, CANCEL | SUBSTITUTE) => OscState::Text,
                // The parser does not end an escape sequence at these.
                (OscState::Escape, 0x00..=0x1f | 0x7f..) => OscState::Escape,
                (OscState::Escape, _) => OscState::Text,
                (OscState::Command(_), ESCAPE) => OscState::Escape,
                (OscState::Command(_), BEL | CANCEL | SUBSTITUTE) => OscState::Text,
                (OscState::Command(len), _) if *len < MAX_OSC => OscState::Command(len + 1),
                (OscState::Command(_), _) => {
                    kept.get_or_insert_with(|| bytes[..i].to_vec()).push(CANCEL);
                    keep = false;
                    OscState::Skip
                }
                (OscState::Skip, ESCAPE) => OscState::Escape,
                (OscState::Skip, _) => {
                    kept.get_or_insert_with(|| bytes[..i].to_vec());
                    keep = false;
                    match byte {
                        BEL | CANCEL | SUBSTITUTE => OscState::Text,
                        _ => OscState::Skip,
                    }
                }
            };
            if keep && let Some(kept) = &mut kept {
                kept.push(byte);
            }
            i += 1;
        }
        kept.map_or(Cow::Borrowed(bytes), Cow::Owned)
    }
}

/// Removes halves of wide characters that lost their other half at the edge of the grid.
///
/// The emulator can leave them behind and then steps outside the grid when it expands a
/// selection over them.
pub(crate) fn repair<T: EventListener>(term: &mut Term<T>) {
    let (top, bottom) = (term.topmost_line(), term.bottommost_line());
    let last = term.last_column();
    let grid = term.grid_mut();
    for line in (top.0..=bottom.0).map(Line) {
        // Read first: writing marks the row as used.
        if grid[line][Column(0)]
            .flags
            .contains(Flags::WIDE_CHAR_SPACER)
        {
            grid[line][Column(0)].flags.remove(Flags::WIDE_CHAR_SPACER);
        }
    }
    // The placeholder of a wide character on the next line, but there is no next line.
    if grid[bottom][last]
        .flags
        .contains(Flags::LEADING_WIDE_CHAR_SPACER)
    {
        grid[bottom][last]
            .flags
            .remove(Flags::LEADING_WIDE_CHAR_SPACER);
    }
}

/// Copies the selected text.
pub(crate) fn copy<T: EventListener>(term: &mut Term<T>) -> Option<String> {
    term.selection.as_ref()?;
    repair(term);
    let end = term.selection.as_ref()?.to_range(term)?.end;
    let cell = term.grid()[end].clone();
    if !cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER) {
        return term.selection_to_string();
    }
    // A wide character did not fit here and is on the next line. The emulator would look
    // for it on the line before.
    let next = &term.grid()[end.line + 1i32][Column(0)];
    let mut wide = next.clone();
    if !next.flags.contains(Flags::WIDE_CHAR) {
        wide.c = ' ';
    }
    wide.flags = cell.flags - Flags::LEADING_WIDE_CHAR_SPACER;
    term.grid_mut()[end] = wide;
    let text = term.selection_to_string();
    term.grid_mut()[end] = cell;
    text
}

/// The side of the program's requests that the emulator cannot handle itself.
pub(crate) trait Replies {
    /// The program starts to change the screen and wants the current one to stay visible.
    fn update_started(&self, snapshot: impl FnOnce(&Palette) -> (Frame, Option<String>));
    fn update_ended(&self);
    fn color(&self, index: usize) -> Rgb;
    fn reply(&self, text: String);
}

/// Charged per allocation for the lifetime of both grids.
#[derive(Default)]
pub(crate) struct Links {
    used: usize,
    last: Option<alacritty_terminal::term::cell::Hyperlink>,
}
impl Links {
    const MAX: usize = 16 * 1024 * 1024;
    fn admit(&mut self, raw: &str) -> Option<alacritty_terminal::term::cell::Hyperlink> {
        let uri = crate::session::links::target(raw).unwrap_or_default();
        if let Some(last) = &self.last
            && last.uri() == uri
        {
            return Some(last.clone());
        }
        let cost = uri.len() + 100;
        if cost > Self::MAX - self.used {
            return None;
        }
        self.used += cost;
        self.last = Some(Hyperlink { id: None, uri }.into());
        self.last.clone()
    }
}
#[test]
fn link_budget() {
    let mut links = Links {
        used: Links::MAX - 125,
        last: None,
    };
    let first = links.admit("https://example.org").expect("fits");
    let next = links.admit("https://example.org/").expect("shared");
    assert!(std::ptr::eq(first.uri(), next.uri()));
    assert!(links.admit("https://example.com").is_none());
}
pub(crate) struct Guarded<'a, T, R> {
    links: &'a mut Links,
    term: &'a mut Term<T>,
    replies: &'a R,
    /// The last character and how often it was printed in this step.
    last: char,
    count: usize,
    max_count: usize,
}

/// Lines that may be filled with one character per step.
const MIN_REPEATED_LINES: usize = 32;

impl<'a, T: EventListener, R: Replies> Guarded<'a, T, R> {
    /// `step` is the most bytes that are parsed after each [`Self::start_step`].
    pub(crate) fn new(
        links: &'a mut Links,
        term: &'a mut Term<T>,
        replies: &'a R,
        step: usize,
    ) -> Self {
        // A few bytes can ask for a character to be repeated 65535 times. Beyond a full
        // screen that only costs time. Adding `step` keeps characters that were really
        // sent.
        let max_count = step + term.columns() * term.screen_lines().max(MIN_REPEATED_LINES);
        Self {
            term,
            links,
            replies,
            last: '\0',
            count: 0,
            max_count,
        }
    }

    pub(crate) fn start_step(&mut self) {
        self.count = 0;
    }
}

macro_rules! forward {
    ($(fn $name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(#[inline]
        fn $name(&mut self, $($arg: $ty),*) {
            self.term.$name($($arg),*)
        })*
    };
}

/// Every method has to be listed: the trait's own defaults ignore the call.
impl<T: EventListener, R: Replies> Handler for Guarded<'_, T, R> {
    #[inline]
    fn input(&mut self, c: char) {
        if c != self.last {
            self.last = c;
            self.count = 0;
        }
        self.count += 1;
        if self.count > self.max_count {
            return;
        }
        if c.width() == Some(0) {
            let grid = self.term.grid();
            let cursor = &grid.cursor;
            let mut column = cursor.point.column;
            // The emulator attaches the character to the one before the cursor.
            if !cursor.input_needs_wrap {
                column.0 = column.0.saturating_sub(1);
            }
            let row = &grid[cursor.point.line];
            if row[column].flags.contains(Flags::WIDE_CHAR_SPACER) {
                column.0 = column.0.saturating_sub(1);
            }
            let marks = row[column].zerowidth().unwrap_or_default();
            if marks.len() >= MAX_MARKS {
                return;
            }
        }
        self.term.input(c);
    }

    fn set_title(&mut self, title: Option<String>) {
        // The emulator keeps a stack of thousands of titles.
        self.term
            .set_title(title.map(|title| title.chars().take(MAX_TITLE_CHARS).collect()));
    }

    // Keep invalid links inert even if their labels look like URLs.
    fn set_hyperlink(&mut self, link: Option<Hyperlink>) {
        self.term
            .grid_mut()
            .cursor
            .template
            .set_hyperlink(link.and_then(|l| self.links.admit(&l.uri)));
    }

    /// Remote programs must not touch the clipboard.
    fn clipboard_store(&mut self, _: u8, _: &[u8]) {}
    fn clipboard_load(&mut self, _: u8, _: &str) {}

    fn dynamic_color_sequence(&mut self, prefix: String, index: usize, terminator: &str) {
        let Rgb { r, g, b } =
            self.term.colors()[index].unwrap_or_else(|| self.replies.color(index));
        self.replies.reply(format!(
            "\x1b]{prefix};rgb:{r:02x}{r:02x}/{g:02x}{g:02x}/{b:02x}{b:02x}{terminator}"
        ));
    }

    fn set_private_mode(&mut self, mode: PrivateMode) {
        if mode == NamedPrivateMode::SyncUpdate.into() {
            let term = &mut *self.term;
            self.replies.update_started(|palette| {
                let selected = copy(term);
                (frame::build(term, palette), selected)
            });
        }
        self.term.set_private_mode(mode);
    }

    fn unset_private_mode(&mut self, mode: PrivateMode) {
        if mode == NamedPrivateMode::SyncUpdate.into() {
            self.replies.update_ended();
        }
        self.term.unset_private_mode(mode);
    }

    fn reset_state(&mut self) {
        self.term.reset_state();
        *self.links = Links::default();
    }
    forward! {
        fn set_cursor_style(style: Option<CursorStyle>);
        fn set_cursor_shape(shape: CursorShape);
        fn goto(line: i32, col: usize);
        fn goto_line(line: i32);
        fn goto_col(col: usize);
        fn insert_blank(count: usize);
        fn move_up(count: usize);
        fn move_down(count: usize);
        fn identify_terminal(intermediate: Option<char>);
        fn device_status(arg: usize);
        fn move_forward(count: usize);
        fn move_backward(count: usize);
        fn move_down_and_cr(count: usize);
        fn move_up_and_cr(count: usize);
        fn put_tab(count: u16);
        fn backspace();
        fn carriage_return();
        fn linefeed();
        fn bell();
        fn substitute();
        fn newline();
        fn set_horizontal_tabstop();
        fn scroll_up(count: usize);
        fn scroll_down(count: usize);
        fn insert_blank_lines(count: usize);
        fn delete_lines(count: usize);
        fn erase_chars(count: usize);
        fn delete_chars(count: usize);
        fn move_backward_tabs(count: u16);
        fn move_forward_tabs(count: u16);
        fn save_cursor_position();
        fn restore_cursor_position();
        fn clear_line(mode: LineClearMode);
        fn clear_screen(mode: ClearMode);
        fn clear_tabs(mode: TabulationClearMode);
        fn set_tabs(interval: u16);

        fn reverse_index();
        fn terminal_attribute(attr: Attr);
        fn set_mode(mode: Mode);
        fn unset_mode(mode: Mode);
        fn report_mode(mode: Mode);
        fn report_private_mode(mode: PrivateMode);
        fn set_scrolling_region(top: usize, bottom: Option<usize>);
        fn set_keypad_application_mode();
        fn unset_keypad_application_mode();
        fn set_active_charset(index: CharsetIndex);
        fn configure_charset(index: CharsetIndex, charset: StandardCharset);
        fn set_color(index: usize, color: Rgb);
        fn reset_color(index: usize);
        fn decaln();
        fn push_title();
        fn pop_title();
        fn text_area_size_pixels();
        fn text_area_size_chars();
        fn report_keyboard_mode();
        fn push_keyboard_mode(mode: KeyboardModes);
        fn pop_keyboard_modes(count: u16);
        fn set_keyboard_mode(mode: KeyboardModes, behavior: KeyboardModesApplyBehavior);
        fn set_modify_other_keys(mode: ModifyOtherKeys);
        fn report_modify_other_keys();
        fn set_scp(path: ScpCharPath, update: ScpUpdateMode);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_output_is_not_changed() {
        let text = "a\x1b]0;title\x07b\x1b]8;;x\x1b\\ğ\x1b[1m".as_bytes();
        for size in 1..text.len() {
            let mut limit = OscLimit::default();
            for chunk in text.chunks(size) {
                assert!(matches!(limit.filter(chunk), Cow::Borrowed(b) if b == chunk));
            }
        }
    }

    /// Compares when both believe to be inside a command, on random input.
    #[test]
    fn commands_are_recognised_like_the_parser_does() {
        use alacritty_terminal::vte::{Parser, Perform};

        struct Count(usize);
        impl Perform for Count {
            fn osc_dispatch(&mut self, _: &[&[u8]], _: bool) {
                self.0 += 1;
            }
        }
        const BYTES: &[u8] = b"\x1b\x1b\x1b]]]\x07\x18\x1a\n\x7f\x80\xc5\x9f\xff[P_X\\ (0m;a";
        let mut random = 1u64;
        let mut parser = Parser::new();
        let mut parsed = Count(0);
        let mut limit = OscLimit::default();
        for i in 0..200_000 {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let byte = [BYTES[(random >> 40) as usize % BYTES.len()]];
            let inside = matches!(limit.0, OscState::Command(_));
            let before = parsed.0;
            limit.filter(&byte);
            parser.advance(&mut parsed, &byte);
            let ended = inside && !matches!(limit.0, OscState::Command(_));
            assert_eq!(parsed.0 > before, ended, "at {i}");
        }
        assert!(parsed.0 > 1000);
    }

    #[test]
    fn endless_commands_are_cut_off() {
        let mut limit = OscLimit::default();
        // A line break does not end the escape sequence, so this is a command too.
        let mut passed = limit.filter(b"\x1b\n]0;").len();
        for _ in 0..100 {
            passed += limit.filter(&[b'x'; 4096]).len();
        }
        assert!(passed < MAX_OSC + 16, "{passed}");
        assert_eq!(limit.filter(b"xx\x07after").as_ref(), b"after");

        limit.filter(&[b"\x1b]".as_slice(), &[b'x'; MAX_OSC + 9]].concat());
        assert_eq!(limit.filter(b"x\x1b\\after").as_ref(), b"\x1b\\after");
    }
}
