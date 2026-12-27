//! Serial and Telnet backends for termirust.
//!
//! Run opens on a background thread. Set the cancellation flag to stop waiting
//! even if a system resolver or device driver is stuck inside an open call.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

pub mod serial;
pub mod telnet;

/// Receive once, then call the session's exit notifier with `None`.
pub type Exit = async_channel::Receiver<()>;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("operation cancelled")]
    Cancelled,
    #[error("connection timed out")]
    Timeout,
    #[error("cannot connect to Telnet server")]
    Connect,
    #[error("serial port unavailable or settings unsupported")]
    Serial,
    #[error("cannot start worker")]
    Worker,
}

const POLL: Duration = Duration::from_millis(50);

fn open<T: Send + 'static>(
    cancel: &AtomicBool,
    timeout: Duration,
    work: impl FnOnce(Arc<AtomicBool>, Instant) -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    if cancel.load(Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    let start = Instant::now();
    let stopped = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(1);
    let stop = stopped.clone();
    thread::Builder::new()
        .name("console-open".into())
        .spawn(move || {
            let _ = tx.send(work(stop, start));
        })
        .map_err(|_| Error::Worker)?;
    let result = loop {
        if cancel.load(Ordering::Relaxed) {
            break Err(Error::Cancelled);
        }
        let Some(left) = timeout.checked_sub(start.elapsed()) else {
            break Err(Error::Timeout);
        };
        match rx.recv_timeout(left.min(POLL)) {
            Ok(_) if cancel.load(Ordering::Relaxed) => break Err(Error::Cancelled),
            Ok(result) => break result,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break Err(Error::Worker),
        }
    };
    stopped.store(true, Ordering::Relaxed);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_does_not_wait_for_driver() {
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let (tx, rx) = mpsc::channel();
        let result = open(&cancel, Duration::from_secs(5), move |_, _| {
            flag.store(true, Ordering::Relaxed);
            let _ = rx.recv_timeout(Duration::from_secs(2));
            Ok(())
        });
        assert_eq!(result, Err(Error::Cancelled));
        tx.send(()).expect("worker still waiting");
    }

    #[test]
    fn resolution_cannot_exceed_deadline() {
        let (tx, rx) = mpsc::channel::<()>();
        let result = open(&AtomicBool::new(false), POLL, move |_, _| {
            let _ = rx.recv_timeout(Duration::from_secs(2));
            Ok(())
        });
        assert_eq!(result, Err(Error::Timeout));
        drop(tx);
    }
}
