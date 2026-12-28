use alacritty_terminal::Term;
use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::Point;
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{TermMode, point_to_viewport};
use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor};

use crate::palette::{Palette, Rgb, dim};

/// Everything needed to draw the visible part of a terminal.
#[derive(Clone, Debug)]
pub struct Frame {
    pub first_line: i64,
    pub columns: usize,
    pub lines: usize,
    pub background: Rgb,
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
    pub color: Rgb,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorStyle {
    Block,
    Underline,
    Beam,
}

pub(crate) fn build<T: EventListener>(term: &Term<T>, palette: &Palette) -> Frame {
    // `Term::renderable_content` is not used because its cursor panics on half a wide
    // character in the first column.
    let grid = term.grid();
    let offset = grid.display_offset();
    let colors = term.colors();
    let selection = term.selection.as_ref().and_then(|s| s.to_range(term));
    let mut frame = Frame {
        first_line: -(offset as i64),
        columns: term.columns(),
        lines: term.screen_lines(),
        background: palette.resolve(Color::Named(NamedColor::Background), colors),
        runs: Vec::new(),
        cursor: None,
    };

    for indexed in grid.display_iter() {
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

        let mut fg = palette.resolve(cell.fg, colors);
        let mut bg = palette.resolve(cell.bg, colors);
        if cell.flags.contains(Flags::DIM) {
            fg = dim(fg);
        }
        if cell.flags.contains(Flags::INVERSE) {
            std::mem::swap(&mut fg, &mut bg);
        }
        if selection.is_some_and(|s| s.contains_cell(&indexed, indexed.point, CursorShape::Beam)) {
            bg = palette.selection;
        }
        let style = RunStyle {
            foreground: fg,
            background: (bg != frame.background).then_some(bg),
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

    let mut cursor = grid.cursor.point;
    if cursor.column > 0 && grid[cursor].flags.contains(Flags::WIDE_CHAR_SPACER) {
        cursor.column -= 1;
    }
    if term.mode().contains(TermMode::SHOW_CURSOR)
        && let Some(Point { line, column }) = point_to_viewport(offset, cursor)
        && line < frame.lines
    {
        let style = match term.cursor_style().shape {
            CursorShape::Hidden => None,
            CursorShape::Underline => Some(CursorStyle::Underline),
            CursorShape::Beam => Some(CursorStyle::Beam),
            CursorShape::Block | CursorShape::HollowBlock => Some(CursorStyle::Block),
        };
        let wide = grid[cursor].flags.contains(Flags::WIDE_CHAR);
        frame.cursor = style.map(|style| Cursor {
            line,
            column: column.0,
            cells: if wide { 2 } else { 1 },
            style,
            color: palette.resolve(Color::Named(NamedColor::Cursor), colors),
        });
    }
    frame
}
