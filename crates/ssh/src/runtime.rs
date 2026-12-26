use std::future::Future;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::runtime::{Builder, Runtime};
use tokio::task::AbortHandle;

use crate::Error;

/// The runtime that all SSH work runs on, for crates that build on this one.
pub fn runtime() -> Result<&'static Runtime, Error> {
    static RUNTIME: OnceLock<Result<Runtime, Error>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(8)
                .thread_name("termirust-ssh")
                .enable_all()
                .build()
                .map_err(|_| Error::Runtime)
        })
        .as_ref()
        .map_err(Clone::clone)
}

pub(crate) struct AbortOnDrop(pub AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) async fn run<T: Send + 'static>(
    task: impl Future<Output = Result<T, Error>> + Send + 'static,
) -> Result<T, Error> {
    let task = runtime()?.spawn(task);
    let _abort = AbortOnDrop(task.abort_handle());
    task.await.map_err(|_| Error::Runtime)?
}

pub(crate) async fn deadline<T>(
    duration: Duration,
    task: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    tokio::time::timeout(duration, task)
        .await
        .map_err(|_| Error::Timeout)?
}
