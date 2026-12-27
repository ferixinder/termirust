use crate::{Error, Result};

const MAX_PATH: usize = 16 * 1024;
const MAX_NAME: usize = 1024;

pub(crate) fn check_path(path: &str) -> Result<()> {
    if path.is_empty() || path.contains('\0') || path.len() > MAX_PATH {
        return Err(Error::InvalidName);
    }
    Ok(())
}

/// Accepts a name that stays inside its directory on any Unix-like system.
pub(crate) fn check_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > MAX_NAME
        || matches!(name, "." | "..")
        || name.contains(['/', '\0'])
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

/// Windows gives some names a special meaning: separators, drives, alternate
/// data streams, devices, and trailing dots or spaces, which it drops.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn check_windows_name(name: &str) -> Result<()> {
    check_name(name)?;
    let stem = name.split('.').next().unwrap_or_default();
    let stem = stem.trim_end_matches(' ').to_uppercase();
    let numbered_device = ["COM", "LPT"].iter().any(|device| {
        stem.strip_prefix(device).is_some_and(|number| {
            let mut chars = number.chars();
            matches!(chars.next(), Some('0'..='9' | '¹' | '²' | '³')) && chars.next().is_none()
        })
    });
    if numbered_device
        || matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
        )
        || name.ends_with(['.', ' '])
        || name.contains(['\\', ':', '*', '?', '"', '<', '>', '|'])
        || name.chars().any(char::is_control)
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

/// "report.txt" becomes "report (2).txt".
pub(crate) fn numbered(name: &str, number: usize) -> String {
    match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => format!("{stem} ({number}).{extension}"),
        _ => format!("{name} ({number})"),
    }
}
