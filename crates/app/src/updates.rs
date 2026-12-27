//! Looks for a newer release on GitHub. Nothing is downloaded or installed: the user opens
//! the release page. The request carries nothing about the user or this device.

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
const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// After a check that failed, for example because the network was not up yet.
const RETRY: Duration = Duration::from_secs(60 * 60);
const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ANSWER: u64 = 1024 * 1024;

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

/// Asks for the newest release and returns GitHub's answer. Blocks.
pub type Fetch = Arc<dyn Fn() -> anyhow::Result<String> + Send + Sync>;

// The answer is public, so it needs no protection against future quantum computers. The
// alternative would add a C library to the build.
#[expect(deprecated)]
pub fn github() -> anyhow::Result<String> {
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    let agent = ureq::Agent::config_builder()
        .https_only(true)
        // The answer comes from here or not at all.
        .max_redirects(0)
        .timeout_global(Some(TIMEOUT))
        .user_agent("termirust")
        .tls_config(tls)
        .build()
        .new_agent();
    let mut answer = agent
        .get(LATEST)
        .header("Accept", "application/vnd.github+json")
        .call()?;
    anyhow::ensure!(
        answer.status() == 200,
        "GitHub answered {}",
        answer.status()
    );
    let body = answer.body_mut().with_config().limit(MAX_ANSWER);
    Ok(body.read_to_string()?)
}

fn newest(answer: &str) -> anyhow::Result<Version> {
    #[derive(Deserialize)]
    struct Release {
        tag_name: String,
    }
    let release: Release = serde_json::from_str(answer)?;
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
}

pub struct Updates {
    pub status: Status,
    fetch: Fetch,
    check: Option<Task<()>>,
    _daily: Task<()>,
}

struct Current(Entity<Updates>);

impl Global for Current {}

pub fn init(fetch: Fetch, cx: &mut App) {
    let updates = cx.new(|cx| Updates {
        status: Status::Unknown,
        fetch,
        check: None,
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
        if self.status == Status::Checking {
            return;
        }
        let before = self.status;
        self.status = Status::Checking;
        cx.notify();
        let (sender, answer) = async_channel::bounded(1);
        let fetch = self.fetch.clone();
        // Waiting for the network must not hold up other background work.
        std::thread::spawn(move || {
            let _ = sender.send_blocking(fetch().and_then(|answer| newest(&answer)));
        });
        self.check = Some(cx.spawn(async move |this, cx| {
            let result = match answer.recv().await {
                Ok(result) => result,
                Err(err) => Err(err.into()),
            };
            let _ = this.update(cx, |this, cx| {
                this.status = match result {
                    Ok(version) if version.is_new() => Status::Available(version),
                    Ok(_) => Status::Current,
                    Err(err) => {
                        eprintln!("could not look for a new version: {err:#}");
                        match before {
                            Status::Available(_) => before,
                            _ => Status::Failed,
                        }
                    }
                };
                cx.notify();
            });
        }));
    }
}

/// Tells about each new version once. After that only the settings show it.
pub fn announce(window: &mut Window, cx: &mut App) {
    let Status::Available(version) = updates(cx).read(cx).status else {
        return;
    };
    let name = version.to_string();
    let known = settings(cx).announced_version.as_deref();
    let is_known = known.and_then(Version::parse) >= Some(version);
    // The user can have turned it off while GitHub was being asked.
    if is_known || settings(cx).disable_update_check {
        return;
    }
    let text = i18n(cx).text_with(Msg::UpdateAvailable, "version", name.clone());
    update(cx, |s| s.announced_version = Some(name));
    let note = Notification::info(text).action(move |_, _, cx| {
        Button::new("open-release")
            .primary()
            .label(t(Msg::UpdateOpen, cx))
            .on_click(cx.listener(move |note, _, window, cx| {
                cx.open_url(&version.page());
                note.dismiss(window, cx);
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
        let answer = r#"{"tag_name": "v9.1.0", "html_url": "https://example.org/"}"#;
        let version = newest(answer).expect("version");
        let page = "https://github.com/ferixinder/termirust/releases/tag/v9.1.0";
        assert_eq!(version.page(), page);
        assert!(newest(r#"{"tag_name": "v1.0.0/../../evil"}"#).is_err());
        assert!(newest("<html>").is_err());
    }
}
