//! Start Mosh only on the address authenticated by direct SSH.

use std::time::Duration;

use termirust_i18n::Msg;
use termirust_mosh::{self as mosh, Link, Phase, ServerOptions, Status};
use termirust_ssh::Connection;
use termirust_terminal::{Backend, TermSize};

use crate::connect::error_text;

pub async fn open(connection: Connection, link: Link) -> Result<(Backend, mosh::Exit), Msg> {
    let address = connection.direct_peer().ok_or(Msg::MoshRoute)?;
    for locale in ["en_US.UTF-8", "C.UTF-8"] {
        let command = mosh::server_command(&ServerOptions {
            locale: locale.into(),
            ..ServerOptions::default()
        });
        // ExecOutput wipes both streams on drop, including on cancellation.
        let output = connection
            .exec(command, 16 * 1024)
            .await
            .map_err(|e| error_text(&e))?;
        let parsed = mosh::parse(&output.stdout);
        drop(output);
        if let Ok((port, key)) = parsed {
            return mosh::connect(address.ip(), port, key, TermSize::default(), link)
                .map_err(|_| Msg::MoshSocket);
        }
    }
    Err(Msg::MoshServer)
}

pub fn silent(status: Status, elapsed: Duration) -> bool {
    !matches!(status.phase, Phase::Closed(_))
        && status.last_contact.unwrap_or(elapsed) >= Duration::from_secs(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silence_includes_the_first_reply_and_ends_on_contact() {
        let elapsed = Duration::from_secs(10);
        let mut status = Status {
            phase: Phase::Connecting,
            last_contact: None,
            rtt: None,
        };
        assert!(!silent(status, Duration::ZERO));
        assert!(silent(status, elapsed));
        status.phase = Phase::Connected;
        status.last_contact = Some(elapsed);
        assert!(silent(status, elapsed));
        status.last_contact = Some(Duration::from_secs(3));
        assert!(!silent(status, elapsed));
    }
}
