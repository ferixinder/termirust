//! Read a local profile or a selected file, then add new entries in one transaction.

use std::path::PathBuf;

use gpui::component::{WindowExt as _, notification::Notification};
use gpui::*;
use termirust_i18n::Msg;
use termirust_import::{Added, Error, Import, Skipped, csv, openssh, putty, termius};
use termirust_vault::{OsKeychain, Vault};

use crate::editor::vault_error;
use crate::i18n::{i18n, t};
use crate::store::store;

#[derive(Clone, Copy)]
pub enum Source {
    Termius,
    OpenSsh,
    Putty,
    Csv,
}

#[derive(Debug)]
pub enum Failure {
    Message(Msg),
    Vault(termirust_vault::Error),
}

impl From<termirust_vault::Error> for Failure {
    fn from(err: termirust_vault::Error) -> Self {
        Self::Vault(err)
    }
}

impl From<Error> for Failure {
    fn from(err: Error) -> Self {
        Self::Message(match err {
            Error::NotFound => Msg::ImportMissing,
            Error::Io(_) => Msg::ImportIo,
            Error::TooLarge => Msg::ImportLarge,
            Error::NotText => Msg::ImportEncoding,
            Error::NoAddressColumn => Msg::ImportAddress,
        })
    }
}

type Report = Result<(Added, Skipped), Failure>;

fn read(source: Source, path: Option<PathBuf>) -> Result<Import, Failure> {
    match source {
        Source::Termius => {
            use termius::Error::*;
            let dir = termius::find().ok_or(Failure::Message(Msg::ImportNotInstalled))?;
            let keys = OsKeychain::default();
            termius::read(&dir, |service| keys.foreign(service, termius::ACCOUNT)).map_err(|err| {
                Failure::Message(match err {
                    NotInstalled => Msg::ImportNotInstalled,
                    KeyMissing | WrongKey => Msg::ImportNoKey,
                    Keychain(_) => Msg::VaultErrorKeychain,
                    Database(_) | Unreadable | UnknownEncryption => Msg::ImportIo,
                })
            })
        }
        Source::OpenSsh => {
            let p = openssh::find().ok_or(Error::NotFound)?;
            Ok(openssh::read(&p.config, &p.known_hosts, &p.home)?)
        }
        Source::Putty => Ok(putty::read()?),
        Source::Csv => Ok(csv::read(&path.ok_or(Error::NotFound)?)?),
    }
}

pub fn pick_file(cx: &App) -> Task<Result<Option<PathBuf>, ()>> {
    let picked = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: None,
    });
    cx.background_spawn(async move {
        match picked.await {
            Ok(Ok(paths)) => Ok(paths.and_then(|mut paths| paths.pop())),
            _ => Err(()),
        }
    })
}

pub fn start(source: Source, window: &mut Window, cx: &mut App) -> Task<Option<Report>> {
    let picked = matches!(source, Source::Csv).then(|| pick_file(cx));
    let store = store(cx);
    let window = window.window_handle();
    cx.spawn(async move |cx| {
        let path = if let Some(picked) = picked {
            match picked.await {
                Ok(path) => Some(path?),
                Err(()) => return Some(Err(Failure::Message(Msg::FilePickerFailed))),
            }
        } else {
            None
        };
        let _ = window.update(cx, |_, window, cx| {
            if !store.read(cx).is_open() {
                return;
            }
            window.push_notification(Notification::info(t(Msg::ImportRunning, cx)), cx);
        });
        let work = store.update(cx, |store, cx| {
            store.with_vault(cx, move |vault| save(vault, read(source, path)?))
        });
        Some(work.await)
    })
}

fn save(vault: &Vault, import: Import) -> Report {
    Ok((import.save(vault)?, import.skipped))
}

fn counts(a: Added, s: Skipped) -> [(Msg, usize); 13] {
    [
        (Msg::ImportedHosts, a.hosts),
        (Msg::ImportedGroups, a.groups),
        (Msg::ImportedLogins, a.identities),
        (Msg::ImportedKeys, a.keys),
        (Msg::ImportedKnown, a.known_hosts),
        (Msg::ImportedProxies, a.proxies),
        (Msg::ImportedForwards, a.forwards),
        (Msg::ImportedSnippets, a.snippets),
        (Msg::ImportSkipped, s.unreadable),
        (Msg::SkippedKnown, s.known_hosts),
        (Msg::SkippedProtocols, s.other_protocols),
        (Msg::SkippedMatch, s.match_blocks),
        (Msg::SkippedProxies, s.unsupported_proxies),
    ]
}

pub fn notification(result: Report, cx: &App) -> Notification {
    match result {
        Ok((added, skipped)) => {
            let lines = counts(added, skipped).map(|(msg, n)| i18n(cx).text_with(msg, "count", n));
            Notification::success(lines.join("\n")).title(t(Msg::ImportDone, cx))
        }
        Err(err) => {
            let reason = match err {
                Failure::Message(msg) => t(msg, cx),
                Failure::Vault(err) => vault_error(&err, cx),
            };
            Notification::error(reason).title(t(Msg::ImportFailed, cx))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Added, Skipped, Source, counts, read};

    #[test]
    fn selected_csv_and_separate_counts() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("hosts.csv");
        std::fs::write(&file, "address,username\nbox,me\n").expect("csv");
        let import = read(Source::Csv, Some(file)).expect("read");
        assert_eq!(import.hosts[0].address, "box");
        let skipped = Skipped {
            unreadable: 1,
            known_hosts: 2,
            other_protocols: 3,
            match_blocks: 4,
            unsupported_proxies: 5,
        };
        let report = counts(Added::default(), skipped);
        assert_eq!(&report.map(|(_, n)| n)[8..], &[1, 2, 3, 4, 5]);
        assert_eq!(
            report
                .map(|(msg, _)| msg)
                .into_iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            13
        );
    }
}
