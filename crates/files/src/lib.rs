//! Files on this computer and on SFTP servers behind one type, and transfers
//! between any two of them. All work runs on the SSH runtime, so the public
//! futures can be polled from any executor.
//!
//! Paths are native for local places and separated by slashes for remote ones.
//! Names that are not UTF-8 are listed with replacement characters. Operations
//! on them fail with [`Error::Missing`].

mod local;
mod names;
mod sftp;
#[cfg(test)]
mod tests;
mod transfer;

use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use futures_util::stream::{self, StreamExt};

use local::blocking;
use names::{check_name, check_path};
pub use transfer::{Conflict, Decision, Failure, Policy, Progress, Report, Transfer};

/// The largest file that `read_small` and `write_small` accept.
pub const EDIT_LIMIT: usize = 16 * 1024 * 1024;

/// Bounds for one listing or tree, so that a server cannot fill the memory.
const MAX_ENTRIES: usize = 500_000;
const MAX_NAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 128;

/// Small requests in flight at once, such as listing directories.
const PARALLEL: usize = 16;

pub type Result<T> = std::result::Result<T, Error>;

/// Contains no server text, host names or paths.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("file worker unavailable")]
    Runtime,
    #[error("SFTP session ended")]
    Disconnected,
    #[error("invalid SFTP response")]
    Protocol,
    #[error("SFTP status {0}")]
    Status(u32),
    #[error("local I/O error ({0})")]
    Io(ErrorKind),
    #[error("not found")]
    Missing,
    #[error("permission denied")]
    Denied,
    #[error("already exists")]
    Exists,
    #[error("end of file")]
    Eof,
    #[error("invalid file name")]
    InvalidName,
    #[error("size or depth limit exceeded")]
    Limit,
    #[error("not a regular file or directory")]
    WrongKind,
    #[error("the source file changed")]
    Changed,
    #[error("the time or permissions could not be kept")]
    Attributes,
    #[error("not supported")]
    Unsupported,
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            ErrorKind::NotFound => Self::Missing,
            ErrorKind::PermissionDenied => Self::Denied,
            ErrorKind::AlreadyExists => Self::Exists,
            ErrorKind::UnexpectedEof => Self::Eof,
            kind => Self::Io(kind),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub kind: Kind,
    pub size: Option<u64>,
    pub modified: Option<SystemTime>,
    /// Unix permission bits, if known.
    pub permissions: Option<u32>,
    /// What a symlink points to. None for other kinds and for broken links.
    pub target: Option<Kind>,
}

impl Metadata {
    fn unknown() -> Self {
        Self {
            kind: Kind::Other,
            size: None,
            modified: None,
            permissions: None,
            target: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub metadata: Metadata,
}

#[derive(Default)]
struct Listing {
    entries: Vec<Entry>,
    count: usize,
    name_bytes: usize,
}

impl Listing {
    fn push(&mut self, name: String, metadata: Metadata) -> Result<()> {
        self.count += 1;
        self.name_bytes += name.len();
        if self.count > MAX_ENTRIES || self.name_bytes > MAX_NAME_BYTES {
            return Err(Error::Limit);
        }
        if !matches!(name.as_str(), "." | "..") {
            check_name(&name)?;
            self.entries.push(Entry { name, metadata });
        }
        Ok(())
    }
}

/// Runs `task` on the SSH runtime and stops it when the caller goes away.
async fn run<T: Send + 'static>(
    task: impl Future<Output = Result<T>> + Send + 'static,
) -> Result<T> {
    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let task = termirust_ssh::runtime()
        .map_err(|_| Error::Runtime)?
        .spawn(task);
    let _abort = AbortOnDrop(task.abort_handle());
    task.await.map_err(|_| Error::Runtime)?
}

fn native(path: &Path) -> Result<String> {
    path.to_str().map(str::to_owned).ok_or(Error::InvalidName)
}

/// A place with files. Clones share the same SFTP session.
#[derive(Clone)]
pub struct Place(Backend);

#[derive(Clone)]
enum Backend {
    Local,
    Remote(sftp::Client),
}

impl Place {
    pub fn local() -> Self {
        Self(Backend::Local)
    }

    /// Starts SFTP. The session ends when the last clone is dropped.
    pub async fn remote(stream: termirust_ssh::SftpStream) -> Result<Self> {
        run(async move { Ok(Self(Backend::Remote(sftp::Client::connect(stream).await?))) }).await
    }

    pub fn is_local(&self) -> bool {
        matches!(self.0, Backend::Local)
    }

    /// The path of `name` in `directory`. Refuses names that could lead elsewhere.
    pub fn join(&self, directory: &str, name: &str) -> Result<String> {
        check_name(name)?;
        let path = match &self.0 {
            Backend::Local => {
                #[cfg(windows)]
                names::check_windows_name(name)?;
                native(&Path::new(directory).join(name))?
            }
            Backend::Remote(_) if directory.ends_with('/') => format!("{directory}{name}"),
            Backend::Remote(_) => format!("{directory}/{name}"),
        };
        check_path(&path)?;
        Ok(path)
    }

    /// The directory that contains `path`, or `None` at the top.
    pub fn parent(&self, path: &str) -> Option<String> {
        match &self.0 {
            Backend::Local => Path::new(path).parent()?.to_str().map(str::to_owned),
            Backend::Remote(_) if path.trim_end_matches('/').is_empty() => None,
            Backend::Remote(_) => self.split(path).ok().map(|(parent, _)| parent.to_owned()),
        }
    }

    /// Splits a path into its directory and its name.
    fn split<'a>(&self, path: &'a str) -> Result<(&'a str, &'a str)> {
        if self.is_local() {
            let path = Path::new(path);
            let directory = path.parent().and_then(Path::to_str);
            let name = path.file_name().and_then(|name| name.to_str());
            return directory.zip(name).ok_or(Error::InvalidName);
        }
        let path = path.trim_end_matches('/');
        let (directory, name) = match path.rfind('/') {
            Some(0) => ("/", &path[1..]),
            Some(slash) => (&path[..slash], &path[slash + 1..]),
            None => (".", path),
        };
        check_name(name)?;
        Ok((directory, name))
    }

    /// A new hidden name next to `path`.
    fn temporary(&self, path: &str) -> Result<String> {
        let (directory, _) = self.split(path)?;
        let name = format!(".termirust-{:016x}.tmp", rand::random::<u64>());
        self.join(directory, &name)
    }

    pub async fn home(&self) -> Result<String> {
        match &self.0 {
            Backend::Local => native(&std::env::home_dir().ok_or(Error::Missing)?),
            Backend::Remote(_) => self.real_path(".").await,
        }
    }

    /// The absolute path with all symlinks resolved.
    pub async fn real_path(&self, path: &str) -> Result<String> {
        let (place, path) = (self.clone(), path.to_owned());
        run(async move { place.resolve(&path).await }).await
    }

    async fn resolve(&self, path: &str) -> Result<String> {
        check_path(path)?;
        match &self.0 {
            Backend::Local => {
                let path = path.to_owned();
                blocking(move || {
                    let path = native(&std::fs::canonicalize(path)?)?;
                    // Show C:\dir instead of \\?\C:\dir.
                    Ok(match path.strip_prefix(r"\\?\") {
                        Some(short) if cfg!(windows) && short.as_bytes().get(1) == Some(&b':') => {
                            short.to_owned()
                        }
                        _ => path,
                    })
                })
                .await
            }
            Backend::Remote(client) => client.real_path(path).await,
        }
    }

    /// Lists a directory in no particular order.
    pub async fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let (place, path) = (self.clone(), path.to_owned());
        run(async move {
            let mut entries = place.entries(&path).await?;
            let links: Vec<_> = entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.metadata.kind == Kind::Symlink)
                .filter_map(|(index, entry)| Some((index, place.join(&path, &entry.name).ok()?)))
                .collect();
            let place = &place;
            let mut targets = stream::iter(links)
                .map(|(index, link)| async move { (index, place.info(&link, true).await) })
                .buffer_unordered(PARALLEL);
            while let Some((index, target)) = targets.next().await {
                entries[index].metadata.target = target.ok().map(|target| target.kind);
            }
            Ok(entries)
        })
        .await
    }

    async fn entries(&self, path: &str) -> Result<Vec<Entry>> {
        check_path(path)?;
        match &self.0 {
            Backend::Local => {
                let path = path.to_owned();
                blocking(move || local::list(&path)).await
            }
            Backend::Remote(client) => client.list(path).await,
        }
    }

    /// Describes the path itself: a symlink is reported as a symlink.
    pub async fn stat(&self, path: &str) -> Result<Metadata> {
        let (place, path) = (self.clone(), path.to_owned());
        run(async move {
            let mut info = place.info(&path, false).await?;
            if info.kind == Kind::Symlink {
                info.target = place.info(&path, true).await.ok().map(|info| info.kind);
            }
            Ok(info)
        })
        .await
    }

    async fn info(&self, path: &str, follow: bool) -> Result<Metadata> {
        check_path(path)?;
        match &self.0 {
            Backend::Local => {
                let path = path.to_owned();
                blocking(move || local::stat(&path, follow)).await
            }
            Backend::Remote(client) => client.stat(path, follow).await,
        }
    }

    async fn lookup(&self, path: &str) -> Result<Option<Metadata>> {
        match self.info(path, false).await {
            Err(Error::Missing) => Ok(None),
            result => result.map(Some),
        }
    }

    /// SFTP v3 has no status for "already exists", so look when creating fails.
    async fn explain(&self, error: Error, path: &str) -> Error {
        match error {
            Error::Status(_) if matches!(self.lookup(path).await, Ok(Some(_))) => Error::Exists,
            error => error,
        }
    }

    pub async fn create_directory(&self, path: &str) -> Result<()> {
        let (place, path) = (self.clone(), path.to_owned());
        run(async move {
            match place.mkdir(&path, None).await {
                Err(error) => Err(place.explain(error, &path).await),
                Ok(()) => Ok(()),
            }
        })
        .await
    }

    async fn mkdir(&self, path: &str, mode: Option<u32>) -> Result<()> {
        check_path(path)?;
        match &self.0 {
            Backend::Local => {
                let path = path.to_owned();
                blocking(move || local::mkdir(&path, mode)).await
            }
            Backend::Remote(client) => client.mkdir(path, mode).await,
        }
    }

    /// Creates an empty file.
    pub async fn create_file(&self, path: &str) -> Result<()> {
        let (place, path) = (self.clone(), path.to_owned());
        run(async move {
            match place.open(&path, Access::New { private: false }).await {
                Err(error) => Err(place.explain(error, &path).await),
                Ok(file) => file.close().await,
            }
        })
        .await
    }

    /// Renames or moves. Fails with [`Error::Exists`] when `to` is taken.
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        let (place, from, to) = (self.clone(), from.to_owned(), to.to_owned());
        run(async move { place.move_to(&from, &to, false).await }).await
    }

    async fn move_to(&self, from: &str, to: &str, replace: bool) -> Result<()> {
        check_path(from)?;
        check_path(to)?;
        let taken = self.lookup(to).await?.is_some();
        let (from, to) = (from.to_owned(), to.to_owned());
        match &self.0 {
            Backend::Local => {
                blocking(move || {
                    if !taken {
                        local::rename_new(&from, &to)
                    } else if replace || local::same_file_other_case(&from, &to) {
                        local::replace(&from, &to)
                    } else {
                        Err(Error::Exists)
                    }
                })
                .await
            }
            Backend::Remote(_) if taken && !replace => Err(Error::Exists),
            Backend::Remote(client) if !taken || client.posix_rename => {
                client.rename(&from, &to, taken).await
            }
            // Plain SFTP v3 cannot replace a file. Move the old one aside, in a
            // task of its own so that a cancellation cannot leave it there.
            Backend::Remote(client) => {
                let client = client.clone();
                let aside = self.temporary(&to)?;
                tokio::spawn(async move {
                    client.rename(&to, &aside, false).await?;
                    if let Err(error) = client.rename(&from, &to, false).await {
                        client.rename(&aside, &to, false).await?;
                        return Err(error);
                    }
                    client.remove(&aside, false).await
                })
                .await
                .map_err(|_| Error::Runtime)?
            }
        }
    }

    /// Deletes a file or a whole tree. Symlinks are deleted, never followed.
    /// Stops at the first failure. A local delete cannot be cancelled.
    pub async fn delete(&self, path: &str) -> Result<()> {
        check_path(path)?;
        let (place, path) = (self.clone(), path.to_owned());
        run(async move {
            let client = match &place.0 {
                Backend::Local => return blocking(move || local::delete(&path)).await,
                Backend::Remote(client) => client,
            };
            let root = transfer::Item::root(&place, path).await?;
            let mut files = Vec::new();
            let mut directories = Vec::new();
            for item in transfer::walk(&place, vec![root]).await? {
                match item.info?.kind {
                    Kind::Directory => directories.push(item.path),
                    _ => files.push(item.path),
                }
            }
            let mut removals = stream::iter(files)
                .map(|path| async move { client.remove(&path, false).await })
                .buffer_unordered(PARALLEL);
            while let Some(result) = removals.next().await {
                result?;
            }
            for path in directories.iter().rev() {
                client.remove(path, true).await?;
            }
            Ok(())
        })
        .await
    }

    async fn remove_file(&self, path: &str) -> Result<()> {
        match &self.0 {
            Backend::Local => {
                let path = path.to_owned();
                blocking(move || local::remove_file(&path)).await
            }
            Backend::Remote(client) => client.remove(path, false).await,
        }
    }

    /// Sets Unix permission bits. Unsupported for local files on Windows.
    pub async fn set_permissions(&self, path: &str, mode: u32) -> Result<()> {
        let (place, path) = (self.clone(), path.to_owned());
        run(async move {
            // This would change the target of the link.
            if place.info(&path, false).await?.kind == Kind::Symlink {
                return Err(Error::WrongKind);
            }
            let mode = mode & 0o7777;
            match &place.0 {
                Backend::Local => blocking(move || local::set_permissions(&path, mode)).await,
                Backend::Remote(client) => client.set_attributes(&path, Some(mode), None).await,
            }
        })
        .await
    }

    /// Takes over what the target can store. Never setuid and setgid.
    async fn keep_attributes(&self, path: &str, from: &Metadata) -> Result<()> {
        let mode = from.permissions.map(|mode| mode & 0o777);
        let modified = from.modified;
        match &self.0 {
            Backend::Local => {
                let path = path.to_owned();
                blocking(move || {
                    // The time first: the new mode may forbid opening the file.
                    if let Some(modified) = modified {
                        local::set_modified(&path, modified)?;
                    }
                    match mode {
                        Some(mode) if cfg!(unix) => local::set_permissions(&path, mode),
                        _ => Ok(()),
                    }
                })
                .await
            }
            Backend::Remote(client) => client.set_attributes(path, mode, modified).await,
        }
    }

    /// Reads a whole file, for example to edit it. Follows a symlink.
    pub async fn read_small(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
        let (place, path) = (self.clone(), path.to_owned());
        run(async move {
            let info = place.info(&path, true).await?;
            if info.kind != Kind::File {
                return Err(Error::WrongKind);
            }
            let size = info.size.ok_or(Error::Protocol)?;
            if size > limit.min(EDIT_LIMIT) as u64 {
                return Err(Error::Limit);
            }
            let file = place.open(&path, Access::Read).await?;
            let (input, chunk) = (&file, place.chunk());
            let mut data = Vec::new();
            {
                let mut chunks = stream::iter((0..size).step_by(chunk))
                    .map(|offset| async move {
                        let length = (size - offset).min(chunk as u64);
                        input.read(offset, length as usize).await
                    })
                    .buffered(PARALLEL);
                while let Some(chunk) = chunks.next().await {
                    data.extend(chunk.map_err(shrunk)?);
                }
            }
            if !file.ends_at(size).await? {
                return Err(Error::Changed);
            }
            file.close().await?;
            Ok(data)
        })
        .await
    }

    /// Creates or replaces a file in one step and keeps its permissions.
    /// A symlink stays and the file it points to is replaced.
    pub async fn write_small(&self, path: &str, data: Vec<u8>, limit: usize) -> Result<()> {
        if data.len() > limit.min(EDIT_LIMIT) {
            return Err(Error::Limit);
        }
        let (place, mut path) = (self.clone(), path.to_owned());
        run(async move {
            let mut old = place.lookup(&path).await?;
            if old.as_ref().is_some_and(|old| old.kind == Kind::Symlink) {
                path = place.resolve(&path).await?;
                old = place.lookup(&path).await?;
            }
            if old.as_ref().is_some_and(|old| old.kind != Kind::File) {
                return Err(Error::WrongKind);
            }
            let temporary = place.temporary(&path)?;
            let result = place.replace_with(&path, &temporary, &data, old).await;
            if result.is_err() {
                let _ = place.remove_file(&temporary).await;
            }
            result
        })
        .await
    }

    async fn replace_with(
        &self,
        path: &str,
        temporary: &str,
        data: &[u8],
        old: Option<Metadata>,
    ) -> Result<()> {
        let private = old.as_ref().is_some_and(|old| old.permissions.is_some());
        let file = self.open(temporary, Access::New { private }).await?;
        let (output, chunk) = (&file, self.chunk());
        {
            let mut writes = stream::iter((0..data.len()).step_by(chunk))
                .map(|offset| async move {
                    let end = data.len().min(offset + chunk);
                    output
                        .write(offset as u64, data[offset..end].to_vec())
                        .await
                })
                .buffered(PARALLEL);
            while let Some(written) = writes.next().await {
                written?;
            }
        }
        file.close().await?;
        if let Some(old) = &old {
            let permissions = Metadata {
                modified: None,
                ..old.clone()
            };
            self.keep_attributes(temporary, &permissions).await?;
        }
        self.move_to(temporary, path, old.is_some()).await
    }

    /// The most bytes that one read or write may carry.
    fn chunk(&self) -> usize {
        match &self.0 {
            Backend::Local => sftp::MAX_CHUNK,
            Backend::Remote(client) => client.chunk,
        }
    }

    async fn open(&self, path: &str, access: Access) -> Result<File> {
        check_path(path)?;
        match &self.0 {
            Backend::Local => {
                let path = path.to_owned();
                let file = blocking(move || local::open(&path, access)).await?;
                Ok(File::Local(Arc::new(file)))
            }
            Backend::Remote(client) => Ok(File::Remote(client.open(path, access).await?)),
        }
    }
}

#[derive(Clone, Copy)]
enum Access {
    Read,
    /// Must not exist yet. Private files are readable by their owner only.
    New {
        private: bool,
    },
    Resume,
}

/// An open file. Reads and writes carry their offset, so many can overlap.
enum File {
    Local(Arc<std::fs::File>),
    Remote(sftp::Handle),
}

impl File {
    /// Reads exactly `length` bytes.
    async fn read(&self, offset: u64, length: usize) -> Result<Vec<u8>> {
        match self {
            Self::Local(file) => {
                let file = file.clone();
                blocking(move || local::read(&file, offset, length)).await
            }
            Self::Remote(handle) => handle.read(offset, length).await,
        }
    }

    async fn write(&self, offset: u64, data: Vec<u8>) -> Result<()> {
        match self {
            Self::Local(file) => {
                let file = file.clone();
                blocking(move || local::write(&file, offset, &data)).await
            }
            Self::Remote(handle) => handle.write(offset, &data).await,
        }
    }

    async fn ends_at(&self, size: u64) -> Result<bool> {
        match self.read(size, 1).await {
            Ok(_) => Ok(false),
            Err(Error::Eof) => Ok(true),
            Err(error) => Err(error),
        }
    }

    async fn close(self) -> Result<()> {
        match self {
            Self::Local(_) => Ok(()),
            Self::Remote(handle) => handle.close().await,
        }
    }
}

/// An early end means that the file shrank after its size was read.
fn shrunk(error: Error) -> Error {
    match error {
        Error::Eof => Error::Changed,
        error => error,
    }
}
