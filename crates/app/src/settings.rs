//! Preferences of this device. Nothing here is secret, so it is a plain JSON file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use gpui::*;
use serde::{Deserialize, Serialize};

use crate::theme::ThemeChoice;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: ThemeChoice,
    pub disable_completion: bool,
    /// A language tag. `None` follows the system.
    pub language: Option<String>,
    /// Custom keyboard shortcuts, keyed by action id. Missing entries use defaults.
    pub shortcuts: BTreeMap<String, String>,
}

struct Current {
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
    // A missing or damaged file must not keep the app from starting.
    let settings = dir
        .as_deref()
        .and_then(|dir| std::fs::read(file(dir)).ok())
        .and_then(|text| serde_json::from_slice(&text).ok())
        .unwrap_or_default();
    cx.set_global(Current { settings, dir });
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
