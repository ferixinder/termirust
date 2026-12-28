use std::io::{self, Read, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use russh::client;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use termirust_terminal::{Backend, TermSize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};

use crate::connect::wait_closed;
use crate::proxy::Stream;
use crate::runtime::{deadline, run, runtime};
use crate::{Connection, Error};

/// Resolves to the server's exit status, if one was sent.
pub struct ExitStatus(oneshot::Receiver<Option<u32>>);

impl Future for ExitStatus {
    type Output = Option<u32>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0)
            .poll(cx)
            .map(|result| result.unwrap_or_default())
    }
}

pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_status: Option<u32>,
}

// Commands such as mosh-server return credentials. Also wipe partial results.
impl Drop for ExecOutput {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.stdout.zeroize();
        self.stderr.zeroize();
    }
}

/// An accepted SFTP subsystem channel. Dropping it closes the channel.
pub struct SftpStream {
    io: Option<Stream>,
    _connection: Connection,
}

impl SftpStream {
    fn io(&mut self) -> io::Result<Pin<&mut Stream>> {
        self.io
            .as_mut()
            .map(Pin::new)
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

impl Drop for SftpStream {
    fn drop(&mut self) {
        // russh's ChannelStream spawns the SSH close when it drops.
        if let Ok(runtime) = runtime() {
            let _guard = runtime.enter();
            drop(self.io.take());
        }
    }
}

impl AsyncRead for SftpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.io()?.poll_read(cx, buffer)
    }
}

impl AsyncWrite for SftpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.io()?.poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io()?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io()?.poll_shutdown(cx)
    }
}

impl Connection {
    /// Requests a PTY and shell. Read and write the backend on blocking threads.
    /// Dropping its resize callback closes the channel and unblocks I/O.
    pub async fn open_shell(&self, size: TermSize) -> Result<(Backend, ExitStatus), Error> {
        let connection = self.clone();
        run(async move {
            let timeout = connection.0.timeout;
            let (channel, agent) = deadline(timeout, prepare_shell(&connection, size)).await?;
            let (exit, status) = oneshot::channel();
            let (read, reader) = mpsc::channel(3);
            let (writer, write) = async_channel::bounded(1);
            let (resize, sizes) = watch::channel(size);
            let closed = connection.0.link.closed.clone();
            tokio::spawn(shell_task(
                channel,
                agent,
                read,
                Requests(write),
                sizes,
                exit,
                closed,
            ));
            let backend = Backend {
                reader: Box::new(ShellReader {
                    reader,
                    remaining: Vec::new(),
                    offset: 0,
                }),
                writer: Box::new(ShellWriter(writer)),
                resize: Box::new(move |size| {
                    let _ = &connection;
                    resize.send_replace(size);
                }),
            };
            Ok((backend, ExitStatus(status)))
        })
        .await
    }

    /// Runs a command and captures combined stdout and stderr up to the byte
    /// limit. Exceeding the limit closes the channel and returns OutputLimit.
    pub async fn exec(
        &self,
        command: impl Into<String>,
        limit: usize,
    ) -> Result<ExecOutput, Error> {
        self.capture(command.into(), Vec::new(), limit, false, |_, _, _| {})
            .await
            .map(|(out, _)| out)
    }
    /// Drain both streams through exit, keeping at most limit bytes in total.
    /// Report retained bytes, whether they are stderr, and truncation for interrupted runs.
    pub async fn exec_capped(
        &self,
        command: String,
        limit: usize,
        progress: impl FnMut(&[u8], bool, bool) + Send + 'static,
    ) -> Result<(ExecOutput, bool), Error> {
        self.capture(command, Vec::new(), limit, true, progress)
            .await
    }
    /// Adds a public key to `~/.ssh/authorized_keys`. Returns `false` if it was there already.
    pub async fn install_key(&self, line: &str) -> Result<bool, Error> {
        let input = crate::key_tools::validated(line).ok_or(Error::KeyUnreadable)?;
        let (out, _) = self
            .capture(
                crate::key_tools::command(),
                input,
                1024,
                false,
                |_, _, _| {},
            )
            .await?;
        // Startup files of some accounts print something before the script does.
        let last = out.stdout.trim_ascii_end().rsplit(|&b| b == b'\n').next();
        match (out.exit_status, last) {
            (Some(0), Some(b"added")) => Ok(true),
            (Some(0), Some(b"present")) => Ok(false),
            _ => Err(Error::Disconnected),
        }
    }
    async fn capture(
        &self,
        command: String,
        input: Vec<u8>,
        limit: usize,
        truncate: bool,
        mut progress: impl FnMut(&[u8], bool, bool) + Send + 'static,
    ) -> Result<(ExecOutput, bool), Error> {
        let connection = self.clone();
        let mut cut = false;
        run(async move {
            let mut open = deadline(connection.0.timeout, async {
                let mut open =
                    OpenChannel::new(connection.0.link.handle.channel_open_session().await?);
                let channel = open.channel()?;
                channel.exec(true, command).await?;
                confirm(channel).await?;
                if !input.is_empty() {
                    channel.data(&input[..]).await?;
                }
                // A short-lived command may already have closed the channel.
                let _ = channel.eof().await;
                Ok(open)
            })
            .await?;
            let channel = open.channel()?;
            let mut output = ExecOutput {
                stdout: Vec::with_capacity(limit.min(16 * 1024)),
                stderr: Vec::with_capacity(limit.min(16 * 1024)),
                exit_status: None,
            };
            while let Some(message) = channel.wait().await {
                let (bytes, is_stderr) = match message {
                    ChannelMsg::Data { data } => (data, false),
                    ChannelMsg::ExtendedData { data, .. } => (data, true),
                    ChannelMsg::ExitStatus { exit_status } => {
                        output.exit_status = Some(exit_status);
                        continue;
                    }
                    ChannelMsg::Close => return Ok((output, cut)),
                    _ => continue,
                };
                let remaining = limit.saturating_sub(output.stdout.len() + output.stderr.len());
                if bytes.len() > remaining {
                    if !truncate {
                        return Err(Error::OutputLimit);
                    }
                    cut = true;
                }
                let bytes = &bytes[..bytes.len().min(remaining)];
                progress(bytes, is_stderr, cut);
                if is_stderr {
                    output.stderr.extend_from_slice(bytes);
                } else {
                    output.stdout.extend_from_slice(bytes);
                }
            }
            if connection.0.link.handle.is_closed() || connection.0.link.closed.borrow().is_some() {
                return Err(Error::Disconnected);
            }
            Ok((output, cut))
        })
        .await
    }

    /// Opens the "sftp" subsystem and returns the channel's byte stream.
    pub async fn open_sftp_stream(&self) -> Result<SftpStream, Error> {
        let connection = self.clone();
        run(async move {
            let mut open = deadline(connection.0.timeout, async {
                let mut open =
                    OpenChannel::new(connection.0.link.handle.channel_open_session().await?);
                let channel = open.channel()?;
                channel.request_subsystem(true, "sftp").await?;
                confirm(channel).await?;
                Ok(open)
            })
            .await?;
            let channel = open.take()?;
            Ok(SftpStream {
                io: Some(Box::new(channel.into_stream())),
                _connection: connection,
            })
        })
        .await
    }
}

struct AgentAccess(Arc<watch::Sender<usize>>);

impl AgentAccess {
    fn new(shells: Arc<watch::Sender<usize>>) -> Self {
        shells.send_modify(|count| *count += 1);
        Self(shells)
    }
}

impl Drop for AgentAccess {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

type ClientChannel = Channel<client::Msg>;

// russh's raw Channel does not send CLOSE on drop. In particular, closing
// a cancelled request must not leave a live channel consuming a server slot.
struct OpenChannel(Option<ClientChannel>);

impl OpenChannel {
    fn new(channel: ClientChannel) -> Self {
        Self(Some(channel))
    }

    fn channel(&mut self) -> Result<&mut ClientChannel, Error> {
        self.0.as_mut().ok_or(Error::Disconnected)
    }

    fn take(&mut self) -> Result<ClientChannel, Error> {
        self.0.take().ok_or(Error::Disconnected)
    }
}

impl Drop for OpenChannel {
    fn drop(&mut self) {
        if let Some(channel) = self.0.take() {
            // ChannelStream schedules CLOSE on this runtime.
            drop(channel.into_stream());
        }
    }
}

async fn prepare_shell(
    connection: &Connection,
    size: TermSize,
) -> Result<(ClientChannel, Option<AgentAccess>), Error> {
    let mut open = OpenChannel::new(connection.0.link.handle.channel_open_session().await?);
    let channel = open.channel()?;
    let (cols, rows, width, height) = dimensions(size);
    channel
        .request_pty(true, "xterm-256color", cols, rows, width, height, &[])
        .await?;
    confirm(channel).await?;
    for (name, value) in &connection.0.environment {
        channel.set_env(false, name, value).await?;
    }
    let agent = if connection.0.agent_forwarding {
        let access = AgentAccess::new(connection.0.link.agent_shells.clone());
        channel.agent_forward(true).await?;
        wait_reply(channel).await?.then_some(access)
    } else {
        None
    };
    channel.request_shell(true).await?;
    confirm(channel).await?;
    Ok((open.take()?, agent))
}

async fn confirm(channel: &mut ClientChannel) -> Result<(), Error> {
    if wait_reply(channel).await? {
        Ok(())
    } else {
        Err(Error::Protocol)
    }
}

async fn wait_reply(channel: &mut ClientChannel) -> Result<bool, Error> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(true),
            Some(ChannelMsg::Failure) => return Ok(false),
            None | Some(ChannelMsg::Close) => return Err(Error::Disconnected),
            _ => {}
        }
    }
}

fn dimensions(size: TermSize) -> (u32, u32, u32, u32) {
    let columns = u32::from(size.columns.max(2));
    let rows = u32::from(size.lines.max(1));
    (
        columns,
        rows,
        columns * u32::from(size.cell_width),
        rows * u32::from(size.cell_height),
    )
}

struct WriteRequest {
    data: Vec<u8>,
    done: async_channel::Sender<()>,
}

struct Requests(async_channel::Receiver<WriteRequest>);

// The writer keeps the queue alive. A request left in it would never be answered, and the
// writer would wait forever.
impl Drop for Requests {
    fn drop(&mut self) {
        self.0.close();
        while self.0.try_recv().is_ok() {}
    }
}

async fn shell_task(
    channel: ClientChannel,
    agent: Option<AgentAccess>,
    output: mpsc::Sender<Vec<u8>>,
    input: Requests,
    sizes: watch::Receiver<TermSize>,
    exit: oneshot::Sender<Option<u32>>,
    closed: watch::Receiver<Option<Error>>,
) {
    let (mut read, write) = channel.split();
    let mut status = None;
    let mut dropped = sizes.clone();
    tokio::select! {
        _ = shell_read(&mut read, output, &mut status, closed) => {},
        _ = dropped.wait_for(|_| false) => {},
        // Failed writes must not cancel queued output or the exit status.
        _ = async {
            tokio::join!(shell_write(&write, input), resize(&write, sizes));
            std::future::pending::<()>().await;
        } => {},
    }
    drop(agent);
    let _ = exit.send(status);
    let _ = write.close().await;
}

async fn shell_read(
    read: &mut ChannelReadHalf,
    output: mpsc::Sender<Vec<u8>>,
    status: &mut Option<u32>,
    closed: watch::Receiver<Option<Error>>,
) {
    // Reserve one slot for the finite tail left in russh at disconnect.
    // This lets us reach ExitStatus even if the terminal stops reading.
    let Ok(last) = output.reserve().await else {
        return;
    };
    let disconnected = wait_closed(closed);
    tokio::pin!(disconnected);
    let mut tail = Vec::new();
    while let Some(msg) = read.wait().await {
        match msg {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                if tail.is_empty() {
                    tokio::select! {
                        biased;
                        slot = output.reserve() => match slot {
                            Ok(slot) => slot.send(data.to_vec()),
                            Err(_) => break,
                        },
                        _ = &mut disconnected => tail.extend_from_slice(&data),
                    }
                } else {
                    tail.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExitStatus { exit_status } => *status = Some(exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    if !tail.is_empty() {
        last.send(tail);
    }
}

async fn shell_write(write: &ChannelWriteHalf<client::Msg>, requests: Requests) {
    while let Ok(request) = requests.0.recv().await {
        if write.data_bytes(request.data).await.is_err() {
            return;
        }
        let _ = request.done.try_send(());
    }
    let _ = write.eof().await;
}

async fn resize(write: &ChannelWriteHalf<client::Msg>, mut sizes: watch::Receiver<TermSize>) {
    while sizes.changed().await.is_ok() {
        let size = *sizes.borrow_and_update();
        let (cols, rows, width, height) = dimensions(size);
        if write
            .window_change(cols, rows, width, height)
            .await
            .is_err()
        {
            break;
        }
    }
}

struct ShellReader {
    reader: mpsc::Receiver<Vec<u8>>,
    remaining: Vec<u8>,
    offset: usize,
}

impl Read for ShellReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.offset == self.remaining.len() {
            let Some(bytes) = self.reader.blocking_recv() else {
                return Ok(0);
            };
            self.remaining = bytes;
            self.offset = 0;
        }
        let count = out.len().min(self.remaining.len() - self.offset);
        out[..count].copy_from_slice(&self.remaining[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

struct ShellWriter(async_channel::Sender<WriteRequest>);

impl Write for ShellWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.0.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let count = data.len().min(16 * 1024);
        if count != 0 {
            let (done, ack) = async_channel::bounded(1);
            self.0
                .send_blocking(WriteRequest {
                    data: data[..count].to_vec(),
                    done,
                })
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            ack.recv_blocking().map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.0.is_closed() {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_during_the_end_of_a_session_does_not_wait_forever() {
        let (sender, receiver) = async_channel::bounded(1);
        let requests = Requests(receiver);
        let queue = requests.0.clone();
        let (result, done) = std::sync::mpsc::channel();
        std::thread::spawn(move || result.send(ShellWriter(sender).write(b"late")));
        let started = std::time::Instant::now();
        while queue.is_empty() {
            assert!(started.elapsed() < std::time::Duration::from_secs(10));
            std::thread::yield_now();
        }
        drop(requests);
        let answer = done.recv_timeout(std::time::Duration::from_secs(10));
        let error = answer.expect("an answer").expect_err("a closed session");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
}
