//! Preferences of this device. Nothing here is secret, so it is a plain JSON file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use gpui::*;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};

use crate::theme::ThemeChoice;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    #[serde(deserialize_with = "or_default")]
    pub terminal_font: Option<String>,
    #[serde(deserialize_with = "font_size")]
    pub terminal_size: Option<u8>,
    /// The first start was not finished yet.
    #[serde(deserialize_with = "or_default")]
    pub setup_pending: bool,
    #[serde(deserialize_with = "or_default")]
    pub theme: ThemeChoice,
    #[serde(deserialize_with = "or_default")]
    pub disable_completion: bool,
    /// Opens the menu with a right click. Otherwise it copies the selection or pastes.
    #[serde(deserialize_with = "or_default")]
    pub right_click_menu: bool,
    #[serde(deserialize_with = "or_default")]
    pub disable_update_check: bool,
    /// The newest version the user was told about.
    #[serde(deserialize_with = "or_default")]
    pub announced_version: Option<String>,
    /// A language tag. `None` follows the system.
    #[serde(deserialize_with = "or_default")]
    pub language: Option<String>,
    /// Custom keyboard shortcuts, keyed by action id. Missing entries use defaults.
    #[serde(deserialize_with = "text_entries")]
    pub shortcuts: BTreeMap<String, String>,
}

/// One unreadable value must not reset the other settings.
fn or_default<'de, D: Deserializer<'de>, T: DeserializeOwned + Default>(
    from: D,
) -> Result<T, D::Error> {
    let value = serde_json::Value::deserialize(from)?;
    Ok(serde_json::from_value(value).unwrap_or_default())
}

fn text_entries<'de, D: Deserializer<'de>>(from: D) -> Result<BTreeMap<String, String>, D::Error> {
    let entries: BTreeMap<String, serde_json::Value> = or_default(from)?;
    Ok(entries
        .into_iter()
        .filter_map(|(id, value)| Some((id, value.as_str()?.to_owned())))
        .collect())
}

fn font_size<'de, D: Deserializer<'de>>(from: D) -> Result<Option<u8>, D::Error> {
    let size: Option<u8> = or_default(from)?;
    Ok(size.filter(|n| (8..=32).contains(n)))
}
pub fn zoom(delta: i8, cx: &mut App) {
    let s = &mut cx.global_mut::<Current>().settings;
    s.terminal_size = (delta != 0).then(|| {
        s.terminal_size
            .unwrap_or(14)
            .saturating_add_signed(delta)
            .clamp(8, 32)
    });
    let task = cx.spawn(async move |cx| {
        cx.background_executor()
            .timer(std::time::Duration::from_millis(300))
            .await;
        cx.update(|cx| update(cx, |_| {}));
    });
    cx.global_mut::<Current>().pending = Some(task);
    cx.refresh_windows();
}
#[cfg(test)]
mod font_tests {
    use super::Settings;
    #[test]
    fn font_fallback() {
        for bad in ["33", "7", "false", "{}"] {
            let s: Settings = serde_json::from_str(&format!(
                r#"{{"terminal_size":{bad},"terminal_font":4,"disable_completion":true}}"#
            ))
            .expect("valid JSON");
            assert!(s.disable_completion && s.terminal_size.is_none() && s.terminal_font.is_none());
        }
    }
}
struct Current {
    pending: Option<Task<()>>,
    settings: Settings,
    dir: Option<PathBuf>,
}

impl Global for Current {}

/// Where settings and the vault are stored. `TERMIRUST_DIR` allows separate profiles.
pub fn data_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("TERMIRUST_DIR").filter(|dir| !dir.is_empty()) {
        return Some(dir.into());
    }
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from)?;
    #[cfg(target_os = "macos")]
    let base = std::env::home_dir()?.join("Library/Application Support");
    #[cfg(not(any(windows, target_os = "macos")))]
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .or_else(|| Some(std::env::home_dir()?.join(".local/share")))?;
    Some(base.join("termirust"))
}

fn file(dir: &Path) -> PathBuf {
    dir.join("settings.json")
}

/// `dir` is where this app keeps its files, usually [`data_dir`].
pub fn init(dir: Option<PathBuf>, cx: &mut App) {
    // Older versions may have left a vault without any settings.
    let first = dir
        .as_deref()
        .is_some_and(|dir| !file(dir).exists() && !dir.join("vault.db").exists());
    // A missing or damaged file must not keep the app from starting.
    let mut settings: Settings = dir
        .as_deref()
        .and_then(|dir| std::fs::read(file(dir)).ok())
        .and_then(|text| serde_json::from_slice(&text).ok())
        .unwrap_or_default();
    settings.terminal_font = settings
        .terminal_font
        .filter(|name| cx.text_system().all_font_names().contains(name));
    cx.set_global(Current {
        settings,
        dir,
        pending: None,
    });
    if first {
        // Stored at once: the vault exists from now on.
        update(cx, |settings| settings.setup_pending = true);
    }
}

pub fn settings(cx: &App) -> &Settings {
    &cx.global::<Current>().settings
}

pub fn dir(cx: &App) -> Option<PathBuf> {
    cx.global::<Current>().dir.clone()
}

/// Changes the settings and stores them in the background.
pub fn update(cx: &mut App, change: impl FnOnce(&mut Settings)) {
    let current = cx.global_mut::<Current>();
    change(&mut current.settings);
    let (settings, dir) = (current.settings.clone(), current.dir.clone());
    cx.background_spawn(async move {
        if let Err(err) = save(&settings, dir) {
            eprintln!("could not save the settings: {err}");
        }
    })
    .detach();
}

fn save(settings: &Settings, dir: Option<PathBuf>) -> std::io::Result<()> {
    let dir = dir.ok_or(std::io::ErrorKind::NotFound)?;
    std::fs::create_dir_all(&dir)?;
    let file = file(&dir);
    // Replaced in one step, so a crash cannot leave half a file.
    let new = file.with_extension("json.new");
    std::fs::write(&new, serde_json::to_vec_pretty(settings)?)?;
    std::fs::rename(new, file)
}

#[cfg(test)]
mod tests {
    use super::{Settings, ThemeChoice};

    #[test]
    fn theme_settings_round_trip() {
        for theme in ThemeChoice::ALL {
            let settings = Settings {
                theme,
                ..Settings::default()
            };
            let json = serde_json::to_string(&settings).expect("serialize");
            assert_eq!(
                serde_json::from_str::<Settings>(&json).expect("settings"),
                settings
            );
        }
        let settings: Settings =
            serde_json::from_str(r#"{"theme":"future","language":"tr"}"#).expect("settings");
        assert_eq!(settings.theme, ThemeChoice::System);
        assert_eq!(settings.language.as_deref(), Some("tr"));
    }

    #[test]
    fn an_unreadable_value_keeps_the_other_settings() {
        let text = r#"{"theme": 5, "language": "tr", "disable_completion": true,
            "shortcuts": {"copy": "ctrl-shift-x", "paste": 123}}"#;
        let settings: Settings = serde_json::from_str(text).expect("settings");
        assert_eq!(settings.theme, ThemeChoice::default());
        assert_eq!(settings.language.as_deref(), Some("tr"));
        assert!(settings.disable_completion);
        assert_eq!(settings.shortcuts.len(), 1);

        let text = r#"{"language": "tr", "shortcuts": null}"#;
        let settings: Settings = serde_json::from_str(text).expect("settings");
        assert_eq!(settings.language.as_deref(), Some("tr"));
        assert!(settings.shortcuts.is_empty());
    }
}
