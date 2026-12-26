use alacritty_terminal::term::color::Colors;
pub use alacritty_terminal::vte::ansi::Rgb;
use alacritty_terminal::vte::ansi::{Color, NamedColor};

/// The colors a terminal is drawn with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Palette {
    pub foreground: Rgb,
    pub background: Rgb,
    pub cursor: Rgb,
    pub selection: Rgb,
    /// The 8 normal colors followed by the 8 bright ones.
    pub ansi: [Rgb; 16],
}

const fn rgb(hex: u32) -> Rgb {
    Rgb {
        r: (hex >> 16) as u8,
        g: (hex >> 8) as u8,
        b: hex as u8,
    }
}

impl Palette {
    pub const DARK: Self = Self {
        foreground: rgb(0xd7dae6),
        background: rgb(0x16171a),
        cursor: rgb(0xe0713c),
        selection: rgb(0x43362f),
        ansi: [
            rgb(0x2c2e34),
            rgb(0xf0717b),
            rgb(0x4cc38a),
            rgb(0xe5b567),
            rgb(0x6ca4f8),
            rgb(0xc58af9),
            rgb(0x4fc1d6),
            rgb(0xc3c8d8),
            rgb(0x6f717c),
            rgb(0xff929a),
            rgb(0x72dda6),
            rgb(0xf6cd87),
            rgb(0x91bdff),
            rgb(0xd9adff),
            rgb(0x7bd9ea),
            rgb(0xf2f4fb),
        ],
    };

    pub const LIGHT: Self = Self {
        foreground: rgb(0x26241f),
        background: rgb(0xfaf9f7),
        cursor: rgb(0xb4481a),
        selection: rgb(0xf3d9cb),
        ansi: [
            rgb(0x23283a),
            rgb(0xc0303c),
            rgb(0x16794c),
            rgb(0x8a5a00),
            rgb(0x2160c4),
            rgb(0x8038b8),
            rgb(0x0d7185),
            rgb(0x6b7188),
            rgb(0x565d75),
            rgb(0xd4404c),
            rgb(0x1b8a58),
            rgb(0x9c6800),
            rgb(0x2f72dd),
            rgb(0x944bce),
            rgb(0x138298),
            rgb(0x3a4056),
        ],
    };

    /// Color for an entry of the terminal's color table (0-255 plus the named extras).
    pub(crate) fn indexed(&self, index: usize) -> Rgb {
        const DIM_FIRST: usize = NamedColor::DimBlack as usize;
        const DIM_LAST: usize = NamedColor::DimWhite as usize;
        match index {
            0..=15 => self.ansi[index],
            16..=231 => {
                let i = index - 16;
                let level = |n: usize| if n == 0 { 0 } else { (n * 40 + 55) as u8 };
                Rgb {
                    r: level(i / 36),
                    g: level(i / 6 % 6),
                    b: level(i % 6),
                }
            }
            232..=255 => {
                let v = ((index - 232) * 10 + 8) as u8;
                Rgb { r: v, g: v, b: v }
            }
            DIM_FIRST..=DIM_LAST => dim(self.ansi[index - DIM_FIRST]),
            i if i == NamedColor::Background as usize => self.background,
            i if i == NamedColor::Cursor as usize => self.cursor,
            i if i == NamedColor::DimForeground as usize => dim(self.foreground),
            _ => self.foreground,
        }
    }

    /// `overrides` are the colors the program changed.
    pub(crate) fn resolve(&self, color: Color, overrides: &Colors) -> Rgb {
        let index = match color {
            Color::Spec(rgb) => return rgb,
            Color::Indexed(i) => i as usize,
            Color::Named(n) => n as usize,
        };
        overrides[index].unwrap_or_else(|| self.indexed(index))
    }
}

pub(crate) fn dim(c: Rgb) -> Rgb {
    let f = |v: u8| (v as u16 * 2 / 3) as u8;
    Rgb {
        r: f(c.r),
        g: f(c.g),
        b: f(c.b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_cube_and_grayscale_match_xterm() {
        let p = Palette::DARK;
        assert_eq!(p.indexed(16), rgb(0x000000));
        assert_eq!(p.indexed(196), rgb(0xff0000));
        assert_eq!(p.indexed(231), rgb(0xffffff));
        assert_eq!(p.indexed(232), rgb(0x080808));
        assert_eq!(p.indexed(255), rgb(0xeeeeee));
    }

    #[test]
    fn every_table_entry_resolves() {
        for i in 0..alacritty_terminal::term::color::COUNT {
            Palette::LIGHT.indexed(i);
        }
    }
}
