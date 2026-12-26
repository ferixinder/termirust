use std::rc::Rc;

use gpui::component::{ActiveTheme, Theme, ThemeMode, ThemeSet};
use gpui::*;
use termirust_terminal::Palette;

const THEMES: &str = include_str!("../assets/themes/termirust.json");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    System,
    Light,
    Dark,
}

struct CurrentChoice(ThemeChoice);

impl Global for CurrentChoice {}

pub fn init(cx: &mut App) {
    match load() {
        Ok(themes) => Theme::update(cx, |theme| {
            for config in themes {
                let config = Rc::new(config);
                if config.mode.is_dark() {
                    theme.dark_theme = config;
                } else {
                    theme.light_theme = config;
                }
            }
        }),
        // The component library's own themes still work.
        Err(err) => eprintln!("could not load the built-in themes: {err}"),
    }
    set_choice(ThemeChoice::System, cx);
}

fn load() -> serde_json::Result<Vec<gpui::component::ThemeConfig>> {
    serde_json::from_str::<ThemeSet>(THEMES).map(|set| set.themes)
}

pub fn choice(cx: &App) -> ThemeChoice {
    cx.global::<CurrentChoice>().0
}

pub fn set_choice(choice: ThemeChoice, cx: &mut App) {
    cx.set_global(CurrentChoice(choice));
    apply(cx);
}

/// Applies the chosen theme. Also called when the system switches between light and dark.
pub fn apply(cx: &mut App) {
    let mode = match choice(cx) {
        ThemeChoice::System => cx.window_appearance().into(),
        ThemeChoice::Light => ThemeMode::Light,
        ThemeChoice::Dark => ThemeMode::Dark,
    };
    Theme::change(mode, None, cx);
}

pub fn terminal_palette(cx: &App) -> Palette {
    if cx.theme().is_dark() {
        Palette::DARK
    } else {
        Palette::LIGHT
    }
}

#[cfg(test)]
mod tests {
    // Not a glob: gpui exports its own `test` macro.
    use super::load;

    #[test]
    fn built_in_file_has_a_light_and_a_dark_theme() {
        let themes = load().expect("valid theme file");
        let dark: Vec<_> = themes.iter().map(|t| t.mode.is_dark()).collect();
        assert_eq!(dark, [false, true]);
    }
}
