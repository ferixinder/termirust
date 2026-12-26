use alacritty_terminal::Term;
use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::Point;
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{TermMode, point_to_viewport};
use alacritty_terminal::vte::ansi::CursorShape;

use crate::palette::{Palette, Rgb, dim};

/// Everything needed to draw the visible part of a terminal.
#[derive(Clone, Debug, Default)]
pub struct Frame {
    pub columns: usize,
    pub lines: usize,
    pub runs: Vec<Run>,
    pub cursor: Option<Cursor>,
}

/// Neighbouring cells of one line that share a style.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub line: usize,
    pub column: usize,
    /// Width in cells, which differs from the character count for wide text.
    pub cells: usize,
    pub text: String,
    pub style: RunStyle,
    /// Whether every character occupies exactly one cell.
    pub monospace: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunStyle {
    pub foreground: Rgb,
    /// `None` when the default background shows through.
    pub background: Option<Rgb>,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strikeout: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub line: usize,
    pub column: usize,
    pub cells: usize,
    pub style: CursorStyle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorStyle {
    Block,
    Underline,
    Beam,
}

pub(crate) fn build<T: EventListener>(term: &Term<T>, palette: &Palette) -> Frame {
    let content = term.renderable_content();
    let offset = content.display_offset;
    let mut frame = Frame {
        columns: term.columns(),
        lines: term.screen_lines(),
        ..Frame::default()
    };

    for indexed in content.display_iter {
        let cell = indexed.cell;
        if cell
            .flags
            .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
        {
            continue;
        }
        let Some(Point { line, column }) = point_to_viewport(offset, indexed.point) else {
            continue;
        };
        let column = column.0;

        let mut fg = palette.resolve(cell.fg, content.colors);
        let mut bg = palette.resolve(cell.bg, content.colors);
        if cell.flags.contains(Flags::DIM) {
            fg = dim(fg);
        }
        if cell.flags.contains(Flags::INVERSE) {
            std::mem::swap(&mut fg, &mut bg);
        }
        if content.selection.is_some_and(|s| s.contains(indexed.point)) {
            bg = palette.selection;
        }
        let style = RunStyle {
            foreground: fg,
            background: (bg != palette.background).then_some(bg),
            bold: cell.flags.contains(Flags::BOLD),
            italic: cell.flags.contains(Flags::ITALIC),
            underline: cell.flags.intersects(Flags::ALL_UNDERLINES),
            strikeout: cell.flags.contains(Flags::STRIKEOUT),
        };

        let hidden = cell.flags.contains(Flags::HIDDEN);
        let c = if hidden || cell.c == '\t' {
            ' '
        } else {
            cell.c
        };
        let zerowidth = match cell.zerowidth() {
            Some(chars) if !hidden => chars,
            _ => &[],
        };
        let wide = cell.flags.contains(Flags::WIDE_CHAR);
        let monospace = !wide && zerowidth.is_empty();

        if let Some(run) = frame.runs.last_mut()
            && run.line == line
            && run.column + run.cells == column
            && run.monospace
            && monospace
            && run.style == style
        {
            run.text.push(c);
            run.cells += 1;
            continue;
        }
        let blank = c == ' '
            && monospace
            && style.background.is_none()
            && !style.underline
            && !style.strikeout;
        if blank {
            continue;
        }
        let mut text = String::from(c);
        text.extend(zerowidth);
        frame.runs.push(Run {
            line,
            column,
            cells: if wide { 2 } else { 1 },
            text,
            style,
            monospace,
        });
    }

    let cursor = content.cursor;
    if content.mode.contains(TermMode::SHOW_CURSOR)
        && let Some(Point { line, column }) = point_to_viewport(offset, cursor.point)
        && line < frame.lines
    {
        let style = match cursor.shape {
            CursorShape::Hidden => None,
            CursorShape::Underline => Some(CursorStyle::Underline),
            CursorShape::Beam => Some(CursorStyle::Beam),
            CursorShape::Block | CursorShape::HollowBlock => Some(CursorStyle::Block),
        };
        let wide = term.grid()[cursor.point].flags.contains(Flags::WIDE_CHAR);
        frame.cursor = style.map(|style| Cursor {
            line,
            column: column.0,
            cells: if wide { 2 } else { 1 },
            style,
        });
    }
    frame
}
