use std::rc::Rc;

use gpui::component::{ActiveTheme, Theme, ThemeMode, ThemeSet};
use gpui::*;
use serde::{Deserialize, Serialize};
use termirust_terminal::Palette;

use crate::settings;

const THEMES: &str = include_str!("../assets/themes/termirust.json");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
    Dracula,
    Nord,
    TokyoNight,
    OneDark,
    GruvboxDark,
    CatppuccinMocha,
    CatppuccinLatte,
    SolarizedDark,
    SolarizedLight,
}

impl ThemeChoice {
    pub const ALL: [Self; 12] = [
        Self::System,
        Self::Light,
        Self::Dark,
        Self::Dracula,
        Self::Nord,
        Self::TokyoNight,
        Self::OneDark,
        Self::GruvboxDark,
        Self::CatppuccinMocha,
        Self::CatppuccinLatte,
        Self::SolarizedDark,
        Self::SolarizedLight,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Termirust Light",
            Self::Dark => "Termirust Dark",
            Self::Dracula => "Dracula",
            Self::Nord => "Nord",
            Self::TokyoNight => "Tokyo Night",
            Self::OneDark => "One Dark",
            Self::GruvboxDark => "Gruvbox Dark",
            Self::CatppuccinMocha => "Catppuccin Mocha",
            Self::CatppuccinLatte => "Catppuccin Latte",
            Self::SolarizedDark => "Solarized Dark",
            Self::SolarizedLight => "Solarized Light",
        }
    }
}

pub fn init(cx: &mut App) {
    // The buttons of the pages are in the upper corner.
    Theme::update(cx, |theme| {
        theme.notification.placement = Anchor::BottomRight;
    });
    apply(cx);
}

fn load() -> serde_json::Result<Vec<gpui::component::ThemeConfig>> {
    serde_json::from_str::<ThemeSet>(THEMES).map(|set| set.themes)
}

pub fn choice(cx: &App) -> ThemeChoice {
    settings::settings(cx).theme
}

pub fn set_choice(choice: ThemeChoice, cx: &mut App) {
    settings::update(cx, |settings| settings.theme = choice);
    apply(cx);
}

/// Applies the chosen theme. Also called when the system switches between light and dark.
pub fn apply(cx: &mut App) {
    let system: ThemeMode = cx.window_appearance().into();
    let selected = match choice(cx) {
        ThemeChoice::System if system.is_dark() => ThemeChoice::Dark,
        ThemeChoice::System => ThemeChoice::Light,
        other => other,
    };
    let mut mode = system;
    match load() {
        Ok(themes) => {
            if let Some(config) = themes.into_iter().find(|t| t.name == selected.name()) {
                mode = config.mode;
                Theme::update(cx, |theme| {
                    if mode.is_dark() {
                        theme.dark_theme = Rc::new(config);
                    } else {
                        theme.light_theme = Rc::new(config);
                    }
                });
            }
        }
        Err(err) => eprintln!("could not load the built-in themes: {err}"),
    }
    Theme::change(mode, None, cx);
    cx.refresh_windows();
}

fn palette(
    foreground: u32,
    background: u32,
    cursor: u32,
    selection: u32,
    ansi: [u32; 16],
) -> Palette {
    let rgb = |hex: u32| termirust_terminal::Rgb {
        r: (hex >> 16) as u8,
        g: (hex >> 8) as u8,
        b: hex as u8,
    };
    Palette {
        foreground: rgb(foreground),
        background: rgb(background),
        cursor: rgb(cursor),
        selection: rgb(selection),
        ansi: ansi.map(rgb),
    }
}

pub fn terminal_palette(cx: &App) -> Palette {
    named_palette(choice(cx)).unwrap_or(if cx.theme().is_dark() {
        Palette::DARK
    } else {
        Palette::LIGHT
    })
}

/// The published colors, except for grays that would vanish on the background.
fn named_palette(choice: ThemeChoice) -> Option<Palette> {
    Some(match choice {
        ThemeChoice::System | ThemeChoice::Light | ThemeChoice::Dark => return None,
        ThemeChoice::Dracula => palette(
            0xf8f8f2,
            0x282a36,
            0xf8f8f2,
            0x44475a,
            [
                0x21222c, 0xff5555, 0x50fa7b, 0xf1fa8c, 0xbd93f9, 0xff79c6, 0x8be9fd, 0xf8f8f2,
                0x6272a4, 0xff6e6e, 0x69ff94, 0xffffa5, 0xd6acff, 0xff92df, 0xa4ffff, 0xffffff,
            ],
        ),
        ThemeChoice::Nord => palette(
            0xd8dee9,
            0x2e3440,
            0xd8dee9,
            0x434c5e,
            [
                0x3b4252, 0xbf616a, 0xa3be8c, 0xebcb8b, 0x81a1c1, 0xb48ead, 0x88c0d0, 0xe5e9f0,
                0x616e88, 0xbf616a, 0xa3be8c, 0xebcb8b, 0x81a1c1, 0xb48ead, 0x8fbcbb, 0xeceff4,
            ],
        ),
        // Enkia publishes a translucent selection. Composite it over the terminal background.
        ThemeChoice::TokyoNight => palette(
            0x787c99,
            0x16161e,
            0xc0caf5,
            0x282b3b,
            [
                0x363b54, 0xf7768e, 0x73daca, 0xe0af68, 0x7aa2f7, 0xbb9af7, 0x7dcfff, 0x787c99,
                0x565f89, 0xf7768e, 0x73daca, 0xe0af68, 0x7aa2f7, 0xbb9af7, 0x7dcfff, 0xacb0d0,
            ],
        ),
        ThemeChoice::OneDark => palette(
            0xabb2bf,
            0x282c34,
            0x528bff,
            0x3e4452,
            [
                0x282c34, 0xe06c75, 0x98c379, 0xe5c07b, 0x61afef, 0xc678dd, 0x56b6c2, 0xabb2bf,
                0x5c6370, 0xbe5046, 0x98c379, 0xd19a66, 0x61afef, 0xc678dd, 0x56b6c2, 0xffffff,
            ],
        ),
        ThemeChoice::GruvboxDark => palette(
            0xebdbb2,
            0x282828,
            0xebdbb2,
            0x504945,
            [
                0x282828, 0xcc241d, 0x98971a, 0xd79921, 0x458588, 0xb16286, 0x689d6a, 0xa89984,
                0x928374, 0xfb4934, 0xb8bb26, 0xfabd2f, 0x83a598, 0xd3869b, 0x8ec07c, 0xebdbb2,
            ],
        ),
        ThemeChoice::CatppuccinMocha => palette(
            0xcdd6f4,
            0x1e1e2e,
            0xf5e0dc,
            0x585b70,
            [
                0x45475a, 0xf38ba8, 0xa6e3a1, 0xf9e2af, 0x89b4fa, 0xf5c2e7, 0x94e2d5, 0xa6adc8,
                0x585b70, 0xf37799, 0x89d88b, 0xebd391, 0x74a8fc, 0xf2aede, 0x6bd7ca, 0xbac2de,
            ],
        ),
        ThemeChoice::CatppuccinLatte => palette(
            0x4c4f69,
            0xeff1f5,
            0xdc8a78,
            0xacb0be,
            [
                0x232634, 0xd20f39, 0x40a02b, 0xdf8e1d, 0x1e66f5, 0xea76cb, 0x179299, 0x8c8fa1,
                0x6c6f85, 0xde293e, 0x49af3d, 0xeea02d, 0x456eff, 0xfe85d8, 0x2d9fa8, 0x7c7f93,
            ],
        ),
        ThemeChoice::SolarizedDark => palette(
            0x839496,
            0x002b36,
            0x93a1a1,
            0x073642,
            [
                0x073642, 0xdc322f, 0x859900, 0xb58900, 0x268bd2, 0xd33682, 0x2aa198, 0xeee8d5,
                0x586e75, 0xcb4b16, 0x586e75, 0x657b83, 0x839496, 0x6c71c4, 0x93a1a1, 0xfdf6e3,
            ],
        ),
        ThemeChoice::SolarizedLight => palette(
            0x657b83,
            0xfdf6e3,
            0x586e75,
            0xeee8d5,
            [
                0x073642, 0xdc322f, 0x859900, 0xb58900, 0x268bd2, 0xd33682, 0x2aa198, 0x93a1a1,
                0x002b36, 0xcb4b16, 0x586e75, 0x657b83, 0x839496, 0x6c71c4, 0x93a1a1, 0x586e75,
            ],
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::{THEMES, ThemeChoice, load, named_palette};
    use serde_json::Value;
    fn themes() -> Vec<Value> {
        let file: Value = serde_json::from_str(THEMES).expect("themes");
        file["themes"].as_array().expect("array").clone()
    }
    #[test]
    fn same_color_keys() {
        let configs = load().expect("theme file");
        assert_eq!(configs.len(), ThemeChoice::ALL.len() - 1);
        for choice in &ThemeChoice::ALL[1..] {
            assert!(configs.iter().any(|t| t.name == choice.name()));
        }
        let themes = themes();
        let keys = |t: &Value| {
            t["colors"]
                .as_object()
                .expect("colors")
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
        };
        for t in &themes {
            assert_eq!(keys(t), keys(&themes[0]));
        }
    }
    fn luminance(color: &Value) -> f64 {
        let s = color.as_str().expect("hex");
        let channel = |i: usize| u8::from_str_radix(&s[i..i + 2], 16).expect("channel");
        relative_luminance([channel(1), channel(3), channel(5)])
    }

    fn relative_luminance(rgb: [u8; 3]) -> f64 {
        let channel = |i: usize| {
            let c = f64::from(rgb[i]) / 255.;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(0) + 0.7152 * channel(1) + 0.0722 * channel(2)
    }
    #[test]
    fn text_contrast() {
        for t in themes() {
            let c = &t["colors"];
            for (fg, bg, min) in [
                ("foreground", "background", 4.5),
                ("muted.foreground", "background", 3.),
                ("muted.foreground", "muted.background", 3.),
                ("primary.foreground", "primary.background", 4.5),
            ] {
                let a = luminance(&c[fg]);
                let b = luminance(&c[bg]);
                let ratio = (a.max(b) + 0.05) / (a.min(b) + 0.05);
                assert!(ratio >= min, "{} {fg} on {bg}: {ratio}", t["name"]);
            }
        }
    }

    #[test]
    fn terminal_colors_are_visible() {
        for choice in ThemeChoice::ALL {
            let Some(palette) = named_palette(choice) else {
                continue;
            };
            let luminance = |c: termirust_terminal::Rgb| relative_luminance([c.r, c.g, c.b]);
            let ansi = palette.ansi.map(luminance);
            let visible = |color: f64, on: f64, what: &str| {
                let ratio = (color.max(on) + 0.05) / (color.min(on) + 0.05);
                assert!(ratio >= 1.8, "{} {what}: {ratio}", choice.name());
            };
            let background = luminance(palette.background);
            // Black is close to the background of dark themes on purpose.
            for (i, color) in ansi.into_iter().enumerate().skip(1) {
                visible(color, background, &i.to_string());
            }
            for white in [7, 15] {
                visible(ansi[white], ansi[0], &format!("{white} on black"));
            }
        }
    }
}
