//! Looks for a newer release on GitHub, and installs it when the user wants that. The requests
//! carry nothing about the user or this device.

pub mod install;

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use gpui::component::WindowExt as _;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::notification::Notification;
use gpui::*;
use serde::Deserialize;
use termirust_i18n::Msg;

use crate::i18n::{i18n, t};
use crate::settings::{settings, update};

const LATEST: &str = "https://api.github.com/repos/ferixinder/termirust/releases/latest";
const RELEASES: &str = "https://github.com/ferixinder/termirust/releases/tag/v";
const DOWNLOADS: &str = "https://github.com/ferixinder/termirust/releases/download/v";
const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// After a check that failed, for example because the network was not up yet.
const RETRY: Duration = Duration::from_secs(60 * 60);
const TIMEOUT: Duration = Duration::from_secs(15);
/// For a whole program over a slow connection.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const MAX_ANSWER: u64 = 1024 * 1024;
const MAX_PACKAGE: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u32, u32, u32);

impl Version {
    /// Only finished versions such as `1.2.3`: a page address is built from it.
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.').map(|part| {
            // `01` would lead to the page of `1`.
            let is_short = part.len() == 1 || !part.starts_with('0');
            let digits = !part.is_empty() && is_short && part.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| part.parse().ok()).flatten()
        });
        let version = Self(parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(version)
    }

    fn is_new(self) -> bool {
        Self::parse(env!("CARGO_PKG_VERSION")).is_some_and(|this| self > this)
    }

    pub fn page(self) -> String {
        format!("{RELEASES}{self}")
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// Returns what is at an address, up to a number of bytes. Blocks.
pub type Fetch = Arc<dyn Fn(&str, u64) -> anyhow::Result<Vec<u8>> + Send + Sync>;

/// Where new versions come from and where they go.
pub struct Source {
    pub fetch: Fetch,
    /// The public key that belongs to the signatures.
    pub key: String,
    /// The program to replace.
    pub program: Option<PathBuf>,
}

impl Source {
    pub fn github() -> Self {
        Self {
            fetch: Arc::new(download),
            key: install::RELEASE_KEY.into(),
            program: install::program(),
        }
    }
}

// Releases are public, so they need no protection against future quantum computers. The
// alternative would add a C library to the build.
#[expect(deprecated)]
fn download(address: &str, limit: u64) -> anyhow::Result<Vec<u8>> {
    // GitHub keeps the files on another server. Everything else comes from here or not at all.
    let (redirects, timeout) = if address.starts_with(DOWNLOADS) {
        (3, DOWNLOAD_TIMEOUT)
    } else {
        (0, TIMEOUT)
    };
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    let agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(redirects)
        .timeout_connect(Some(TIMEOUT))
        .timeout_global(Some(timeout))
        .user_agent("termirust")
        .tls_config(tls)
        .build()
        .new_agent();
    let mut answer = agent
        .get(address)
        .header(
            "Accept",
            "application/vnd.github+json, application/octet-stream",
        )
        .call()?;
    anyhow::ensure!(
        answer.status() == 200,
        "GitHub answered {}",
        answer.status()
    );
    let body = answer.body_mut().with_config().limit(limit);
    Ok(body.read_to_vec()?)
}

fn newest(answer: &[u8]) -> anyhow::Result<Version> {
    #[derive(Deserialize)]
    struct Release {
        tag_name: String,
    }
    let release: Release = serde_json::from_slice(answer)?;
    let version = release.tag_name.strip_prefix('v');
    version
        .and_then(Version::parse)
        .context("the newest release has an unknown version")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Unknown,
    Checking,
    Current,
    Available(Version),
    Failed,
    Installing(Version),
    /// Runs from the next start.
    Installed(Version),
    InstallFailed(Version),
}

pub struct Updates {
    pub status: Status,
    /// The status the user got a notice about.
    told: Status,
    source: Source,
    /// Of the program when it was started.
    stamp: install::Stamp,
    work: Option<Task<()>>,
    _daily: Task<()>,
}

struct Current(Entity<Updates>);

impl Global for Current {}

pub fn init(source: Source, cx: &mut App) {
    if let Some(program) = source.program.clone() {
        cx.background_spawn(async move { install::clean(&program) })
            .detach();
    }
    let stamp = source.program.as_deref().and_then(install::stamp);
    let updates = cx.new(|cx| Updates {
        status: Status::Unknown,
        told: Status::Unknown,
        source,
        stamp,
        work: None,
        _daily: cx.spawn(async move |this, cx| {
            loop {
                let checked = this.update(cx, |this: &mut Updates, cx| {
                    this.check_if_wanted(cx);
                });
                if checked.is_err() {
                    return;
                }
                cx.background_executor().timer(RETRY).await;
                let failed = this.read_with(cx, |this, _| this.status == Status::Failed);
                if !failed.unwrap_or(false) {
                    cx.background_executor().timer(INTERVAL - RETRY).await;
                }
            }
        }),
    });
    cx.set_global(Current(updates));
}

pub fn updates(cx: &App) -> Entity<Updates> {
    cx.global::<Current>().0.clone()
}

impl Updates {
    pub fn check_if_wanted(&mut self, cx: &mut Context<Self>) {
        let settings = settings(cx);
        if !settings.disable_update_check && !settings.setup_pending {
            self.check(cx);
        }
    }

    pub fn check(&mut self, cx: &mut Context<Self>) {
        if matches!(
            self.status,
            Status::Checking | Status::Installing(_) | Status::Installed(_)
        ) {
            return;
        }
        let before = self.status;
        self.status = Status::Checking;
        cx.notify();
        let fetch = self.source.fetch.clone();
        let answer = on_thread(move || newest(&fetch(LATEST, MAX_ANSWER)?));
        self.work = Some(cx.spawn(async move |this, cx| {
            let result = answer.await;
            let _ = this.update(cx, |this, cx| {
                this.status = match result {
                    Ok(version) if version.is_new() => Status::Available(version),
                    Ok(_) => Status::Current,
                    Err(err) => {
                        eprintln!("could not look for a new version: {err:#}");
                        match before {
                            Status::Available(_) | Status::InstallFailed(_) => before,
                            _ => Status::Failed,
                        }
                    }
                };
                cx.notify();
            });
        }));
    }

    /// What the user can do now.
    pub fn next(&self) -> Option<Msg> {
        match self.status {
            Status::Available(version)
                if self.source.program.is_some() && install::package(version).is_some() =>
            {
                Some(Msg::UpdateInstall)
            }
            Status::Available(_) | Status::InstallFailed(_) => Some(Msg::UpdateOpen),
            Status::Installed(_) => Some(Msg::UpdateRestart),
            _ => None,
        }
    }

    /// Does what [`Self::next`] offers.
    pub fn go_on(&mut self, cx: &mut Context<Self>) {
        match (self.next(), self.status) {
            (Some(Msg::UpdateInstall), Status::Available(version)) => self.install(version, cx),
            (Some(Msg::UpdateRestart), _) => self.restart(cx),
            (_, Status::Available(version) | Status::InstallFailed(version)) => {
                cx.open_url(&version.page());
            }
            _ => {}
        }
    }

    fn install(&mut self, version: Version, cx: &mut Context<Self>) {
        let (Some(program), Some(name)) = (self.source.program.clone(), install::package(version))
        else {
            return;
        };
        self.status = Status::Installing(version);
        cx.notify();
        let (fetch, key) = (self.source.fetch.clone(), self.source.key.clone());
        let stamp = self.stamp;
        let done = on_thread(move || {
            let address = format!("{DOWNLOADS}{version}/{name}");
            let signature = fetch(&format!("{address}.minisig"), MAX_ANSWER)?;
            let package = fetch(&address, MAX_PACKAGE)?;
            let new = install::open(&package, std::str::from_utf8(&signature)?, &name, &key)?;
            install::replace(&program, stamp, &new)
        });
        self.work = Some(cx.spawn(async move |this, cx| {
            let result = done.await;
            let _ = this.update(cx, |this, cx| {
                this.status = match result {
                    Ok(()) => Status::Installed(version),
                    Err(err) => {
                        eprintln!("could not install version {version}: {err:#}");
                        Status::InstallFailed(version)
                    }
                };
                cx.notify();
            });
        }));
    }

    fn restart(&mut self, cx: &mut Context<Self>) {
        let Some(program) = &self.source.program else {
            return;
        };
        let started = Command::new(program)
            .args(
                std::env::args_os()
                    .skip(1)
                    .filter(|arg| arg != crate::instance::RESTART),
            )
            .arg(crate::instance::RESTART)
            .spawn();
        match started {
            Ok(_) => cx.quit(),
            // The new version is there, and the user can start it.
            Err(err) => eprintln!("could not start the new version: {err}"),
        }
    }
}

/// Waiting for the network must not hold up other background work.
fn on_thread<T: Send + 'static>(
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> impl Future<Output = anyhow::Result<T>> {
    let (sender, result) = async_channel::bounded(1);
    std::thread::spawn(move || {
        let _ = sender.send_blocking(work());
    });
    async move { result.recv().await? }
}

/// Tells about each new version once, and how its installation went. The settings show it too.
pub fn announce(window: &mut Window, cx: &mut App) {
    let status = updates(cx).read(cx).status;
    let (version, text) = match status {
        Status::Available(version) => (version, Msg::UpdateAvailable),
        Status::Installed(version) => (version, Msg::UpdateReady),
        Status::InstallFailed(version) => (version, Msg::UpdateInstallFailed),
        _ => return,
    };
    // Looking again for a new version, without success, comes back to the same status.
    let told = updates(cx).update(cx, |this, _| std::mem::replace(&mut this.told, status));
    if status == told {
        return;
    }
    let text = i18n(cx).text_with(text, "version", version.to_string());
    match status {
        Status::Installed(_) => return push(Notification::success(text), window, cx),
        Status::InstallFailed(_) => return push(Notification::error(text), window, cx),
        _ => {}
    }
    let name = version.to_string();
    let known = settings(cx).announced_version.as_deref();
    let is_known = known.and_then(Version::parse) >= Some(version);
    // The user can have turned it off while GitHub was being asked.
    if is_known || settings(cx).disable_update_check {
        return;
    }
    update(cx, |s| s.announced_version = Some(name));
    push(Notification::info(text), window, cx);
}

/// Shows a notice with a button for what can be done next.
fn push(note: Notification, window: &mut Window, cx: &mut App) {
    let Some(next) = updates(cx).read(cx).next() else {
        return;
    };
    // The notice before this one can still be on its way out.
    let id = match next {
        Msg::UpdateInstall => "notice-install",
        Msg::UpdateRestart => "notice-restart",
        _ => "notice-open",
    };
    let note = note.action(move |_, _, cx| {
        Button::new(id)
            .primary()
            .label(t(next, cx))
            .on_click(cx.listener(move |note, _, window, cx| {
                note.dismiss(window, cx);
                updates(cx).update(cx, |updates, cx| {
                    // Something else could have happened since.
                    if updates.next() == Some(next) {
                        updates.go_on(cx);
                    }
                });
            }))
    });
    window.push_notification(note, cx);
}

#[cfg(test)]
mod tests {
    use super::{Version, newest};

    #[test]
    fn only_finished_versions_are_understood() {
        assert_eq!(Version::parse("1.20.3"), Some(Version(1, 20, 3)));
        for text in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.3-rc1",
            "1.+2.3",
            "1.2.x",
            "1..3",
            "01.2.3",
        ] {
            assert_eq!(Version::parse(text), None, "{text}");
        }
        assert!(Version(0, 10, 0) > Version(0, 9, 9));
        assert!(Version::parse(env!("CARGO_PKG_VERSION")).is_some());
    }

    #[test]
    fn the_page_does_not_come_from_the_answer() {
        let answer = br#"{"tag_name": "v9.1.0", "html_url": "https://example.org/"}"#;
        let version = newest(answer).expect("version");
        let page = "https://github.com/ferixinder/termirust/releases/tag/v9.1.0";
        assert_eq!(version.page(), page);
        assert!(newest(br#"{"tag_name": "v1.0.0/../../evil"}"#).is_err());
        assert!(newest(b"<html>").is_err());
    }
}
