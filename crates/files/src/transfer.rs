use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::stream::{self, FuturesOrdered, StreamExt};
use tokio::sync::watch;

use crate::{
    Access, Error, File, Kind, MAX_DEPTH, MAX_ENTRIES, MAX_NAME_BYTES, Metadata, PARALLEL, Place,
    Result, names, run, shrunk,
};

/// Files copied at the same time. Hides the round trips that each file costs.
const FILES: usize = 8;
/// Data in flight for one file: at most this many bytes and requests.
pub(crate) const WINDOW: usize = 4 * 1024 * 1024;
const REQUESTS: usize = 64;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(50);

/// One file or directory of a tree.
pub(crate) struct Item {
    pub path: String,
    pub info: Result<Metadata>,
    name: String,
    /// Index of the directory it is in. None for the top level.
    parent: Option<usize>,
}

impl Item {
    pub(crate) async fn root(place: &Place, path: String) -> Result<Self> {
        Ok(Self {
            name: place.split(&path)?.1.to_owned(),
            info: Ok(place.info(&path, false).await?),
            path,
            parent: None,
        })
    }

    fn is(&self, kind: Kind) -> bool {
        self.info.as_ref().is_ok_and(|info| info.kind == kind)
    }
}

/// Adds everything below `items`. Parents come before their children. Does not
/// follow symlinks. A directory that cannot be listed gets an error as its info.
pub(crate) async fn walk(place: &Place, mut items: Vec<Item>) -> Result<Vec<Item>> {
    let mut name_bytes = 0;
    let mut listed = 0;
    for _ in 0..MAX_DEPTH {
        let directories: Vec<_> = (listed..items.len())
            .filter(|&index| items[index].is(Kind::Directory))
            .map(|index| (index, items[index].path.clone()))
            .collect();
        if directories.is_empty() {
            return Ok(items);
        }
        listed = items.len();
        let mut listings = stream::iter(directories)
            .map(|(index, path)| async move {
                let entries = place.entries(&path).await;
                (index, path, entries)
            })
            .buffered(PARALLEL);
        while let Some((parent, directory, entries)) = listings.next().await {
            let entries = match entries {
                Ok(entries) => entries,
                Err(Error::Disconnected) => return Err(Error::Disconnected),
                Err(error) => {
                    items[parent].info = Err(error);
                    continue;
                }
            };
            for entry in entries {
                let (path, info) = match place.join(&directory, &entry.name) {
                    // SFTP servers may leave out the type.
                    Ok(path) if entry.metadata.permissions.is_none() && !place.is_local() => {
                        let info = place.info(&path, false).await;
                        (path, info)
                    }
                    Ok(path) => (path, Ok(entry.metadata)),
                    Err(error) => (format!("{directory}/{}", entry.name), Err(error)),
                };
                name_bytes += path.len();
                if items.len() >= MAX_ENTRIES || name_bytes > MAX_NAME_BYTES {
                    return Err(Error::Limit);
                }
                items.push(Item {
                    path,
                    info,
                    name: entry.name,
                    parent: Some(parent),
                });
            }
        }
    }
    Err(Error::Limit)
}

/// The destination is taken, or a part of the file is already there.
#[derive(Clone, Debug)]
pub struct Conflict {
    pub source: String,
    pub source_metadata: Metadata,
    pub destination: String,
    /// None when only a part from an earlier attempt is there.
    pub existing: Option<Metadata>,
    /// Bytes that `Policy::Resume` need not copy again. The whole source size
    /// when the existing file has the same size and time.
    pub resumable_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Overwrite,
    Skip,
    /// Keeps both files. The new one is named like "report (2).txt".
    Rename,
    /// Continues a partial file and skips a complete one. Applied to all, it
    /// asks again when a file has nothing to resume.
    Resume,
}

#[derive(Clone, Copy, Debug)]
pub struct Decision {
    pub policy: Policy,
    pub apply_to_all: bool,
}

/// Skipped and failed files count as done.
#[derive(Clone, Debug, Default)]
pub struct Progress {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub files_done: usize,
    pub files_total: usize,
    /// Source path of the file that started last.
    pub current: String,
}

#[derive(Debug)]
pub struct Failure {
    pub path: String,
    pub error: Error,
}

#[derive(Debug, Default)]
pub struct Report {
    pub copied: usize,
    pub skipped: usize,
    /// Copied files with [`Error::Attributes`] are here too.
    pub failures: Vec<Failure>,
}

impl Report {
    fn fail(&mut self, path: &str, error: Error) {
        self.failures.push(Failure {
            path: path.to_owned(),
            error,
        });
    }
}

/// Copies files and trees into a directory. Existing directories are merged.
///
/// Drop the `copy` future to cancel. Unfinished files stay next to their
/// destination, so that the same copy can resume them later, even after a
/// reconnect or a restart of the app. To remove them, call
/// `discard_partial_files`.
pub struct Transfer {
    job: Arc<Job>,
    progress: watch::Receiver<Progress>,
}

impl Transfer {
    pub fn new(
        source: Place,
        paths: Vec<String>,
        target: Place,
        target_directory: impl Into<String>,
    ) -> Self {
        let (sender, progress) = watch::channel(Progress::default());
        let job = Job {
            source,
            paths,
            target,
            directory: target_directory.into(),
            partial_files: Mutex::default(),
            meter: Meter {
                sender,
                state: Mutex::new((Progress::default(), Instant::now())),
            },
        };
        Self {
            job: Arc::new(job),
            progress,
        }
    }

    /// Changes at most every 50 ms.
    pub fn progress(&self) -> watch::Receiver<Progress> {
        self.progress.clone()
    }

    /// Asks `decide` about conflicts, one at a time. Single failures are in the
    /// report. An error means that the copy could not start or that the
    /// connection was lost.
    pub async fn copy<F, D>(&mut self, decide: F) -> Result<Report>
    where
        F: FnMut(Conflict) -> D + Send + 'static,
        D: Future<Output = Decision> + Send + 'static,
    {
        let job = self.job.clone();
        run(async move { job.copy(decide).await }).await
    }

    /// Deletes what a cancelled or interrupted copy left behind.
    pub async fn discard_partial_files(self) -> Result<()> {
        run(async move {
            let partial_files = std::mem::take(&mut *lock(&self.job.partial_files));
            for path in partial_files {
                match self.job.target.remove_file(&path).await {
                    Ok(()) | Err(Error::Missing) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        })
        .await
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Meter {
    sender: watch::Sender<Progress>,
    /// The latest numbers and when they were last sent.
    state: Mutex<(Progress, Instant)>,
}

impl Meter {
    fn update(&self, change: impl FnOnce(&mut Progress)) {
        let mut state = lock(&self.state);
        change(&mut state.0);
        if state.1.elapsed() >= PROGRESS_INTERVAL {
            state.1 = Instant::now();
            self.sender.send_replace(state.0.clone());
        }
    }

    fn flush(&self) {
        self.sender.send_replace(lock(&self.state).0.clone());
    }
}

struct Questions<F> {
    decide: F,
    /// The answer that applies to all further conflicts.
    all: Option<Policy>,
}

enum Outcome {
    Copied,
    CopiedWithoutAttributes,
    Skipped,
}

/// Where a file goes.
struct Destination {
    path: String,
    replace: bool,
    /// Holds the data until the file is complete.
    partial: String,
    partial_exists: bool,
    /// Continue the partial file from here.
    resume_at: Option<u64>,
}

/// The target path of each directory in the plan, or why it has none.
type Directories = Vec<Option<Result<String>>>;

struct Job {
    source: Place,
    paths: Vec<String>,
    target: Place,
    directory: String,
    /// What `discard_partial_files` has to delete.
    partial_files: Mutex<HashSet<String>>,
    meter: Meter,
}

impl Job {
    async fn copy<F, D>(&self, decide: F) -> Result<Report>
    where
        F: FnMut(Conflict) -> D + Send,
        D: Future<Output = Decision> + Send,
    {
        if self.target.info(&self.directory, true).await?.kind != Kind::Directory {
            return Err(Error::WrongKind);
        }
        let items = self.plan().await?;
        let mut report = Report::default();

        let mut directories: Directories = Vec::with_capacity(items.len());
        let mut created = Vec::new();
        for item in &items {
            let directory = match &item.info {
                Ok(info) if info.kind == Kind::Directory => {
                    let result = self.make_directory(item, info, &directories).await;
                    Some(match result {
                        Ok((path, is_new)) => {
                            if is_new {
                                created.push((path.clone(), info));
                            }
                            Ok(path)
                        }
                        Err(Error::Disconnected) => return Err(Error::Disconnected),
                        Err(error) => {
                            report.fail(&item.path, error.clone());
                            Err(error)
                        }
                    })
                }
                _ => None,
            };
            directories.push(directory);
        }

        let questions = tokio::sync::Mutex::new(Questions { decide, all: None });
        let (items, questions, directories) = (&items, &questions, &directories);
        let files: Vec<_> = (0..items.len())
            .filter(|&index| !items[index].is(Kind::Directory))
            .collect();
        let mut copies = stream::iter(files)
            .map(|index| async move {
                let item = &items[index];
                (item, self.file(item, directories, questions).await)
            })
            .buffer_unordered(FILES);
        while let Some((item, result)) = copies.next().await {
            match result {
                Ok(Outcome::Copied) => report.copied += 1,
                Ok(Outcome::CopiedWithoutAttributes) => {
                    report.copied += 1;
                    report.fail(&item.path, Error::Attributes);
                }
                Ok(Outcome::Skipped) => report.skipped += 1,
                Err(Error::Disconnected) => return Err(Error::Disconnected),
                Err(error) => report.fail(&item.path, error),
            }
        }

        // Last, because new files change the time of their directory and a
        // read-only directory accepts none.
        for (path, info) in created.iter().rev() {
            match self.target.keep_attributes(path, info).await {
                Ok(()) => {}
                Err(Error::Disconnected) => return Err(Error::Disconnected),
                Err(_) => report.fail(path, Error::Attributes),
            }
        }
        self.meter.flush();
        Ok(report)
    }

    /// Finds all files first, so that the totals are known from the start.
    async fn plan(&self) -> Result<Vec<Item>> {
        let mut roots = Vec::new();
        for path in &self.paths {
            let mut item = Item::root(&self.source, path.clone()).await?;
            // The user picked this link, so copy what it points to.
            if item.is(Kind::Symlink) {
                item.info = self.source.info(path, true).await;
            }
            roots.push(item);
        }
        let items = walk(&self.source, roots).await?;
        let mut progress = Progress::default();
        for info in items.iter().filter_map(|item| item.info.as_ref().ok()) {
            if info.kind == Kind::File {
                let size = info.size.unwrap_or_default();
                progress.files_total += 1;
                progress.bytes_total = progress.bytes_total.saturating_add(size);
            }
        }
        *lock(&self.meter.state) = (progress, Instant::now());
        self.meter.flush();
        Ok(items)
    }

    fn destination(&self, item: &Item, directories: &Directories) -> Result<String> {
        let directory = match item.parent.map(|parent| &directories[parent]) {
            None => &self.directory,
            Some(Some(directory)) => directory.as_ref().map_err(Clone::clone)?,
            Some(None) => return Err(Error::WrongKind),
        };
        self.target.join(directory, &item.name)
    }

    /// Returns the path and whether the directory is new.
    async fn make_directory(
        &self,
        item: &Item,
        info: &Metadata,
        directories: &Directories,
    ) -> Result<(String, bool)> {
        let path = self.destination(item, directories)?;
        // Files must fit in, even if the source directory is read-only.
        let mode = info.permissions.map(|mode| mode & 0o777 | 0o700);
        match self.target.mkdir(&path, mode).await {
            Ok(()) => Ok((path, true)),
            Err(error) => match self.target.lookup(&path).await? {
                Some(existing) if existing.kind == Kind::Directory => Ok((path, false)),
                // A symlink could lead out of the target directory.
                Some(_) => Err(Error::WrongKind),
                None => Err(error),
            },
        }
    }

    async fn file<F, D>(
        &self,
        item: &Item,
        directories: &Directories,
        questions: &tokio::sync::Mutex<Questions<F>>,
    ) -> Result<Outcome>
    where
        F: FnMut(Conflict) -> D + Send,
        D: Future<Output = Decision> + Send,
    {
        let info = item.info.as_ref().map_err(Clone::clone)?;
        if info.kind != Kind::File {
            return Err(Error::WrongKind);
        }
        self.meter
            .update(|progress| progress.current.clone_from(&item.path));
        let mut copied = 0;
        let result = async {
            let path = self.destination(item, directories)?;
            match self.negotiate(item, info, path, questions).await? {
                None => Ok(Outcome::Skipped),
                Some(destination) => self.copy_file(item, info, &destination, &mut copied).await,
            }
        }
        .await;
        let rest = info.size.unwrap_or_default().saturating_sub(copied);
        self.meter.update(|progress| {
            progress.files_done += 1;
            progress.bytes_done = progress.bytes_done.saturating_add(rest);
        });
        result
    }

    /// Decides what to do about existing files. None means skip.
    async fn negotiate<F, D>(
        &self,
        item: &Item,
        info: &Metadata,
        path: String,
        questions: &tokio::sync::Mutex<Questions<F>>,
    ) -> Result<Option<Destination>>
    where
        F: FnMut(Conflict) -> D + Send,
        D: Future<Output = Decision> + Send,
    {
        let partial = self.partial_path(item, info, &path)?;
        let (existing, partial_info) =
            tokio::join!(self.target.lookup(&path), self.target.lookup(&partial));
        let (existing, partial_info) = (existing?, partial_info?);
        if existing.as_ref().is_some_and(|old| old.kind != Kind::File) {
            return Err(Error::WrongKind);
        }
        let known_time = info.modified.is_some();
        let complete = known_time && existing.as_ref().is_some_and(|old| unchanged(old, info));
        // Writes overlap, so the last window of a partial file can have holes.
        let resume_at = partial_info
            .as_ref()
            .filter(|partial| known_time && partial.kind == Kind::File)
            .and_then(|partial| partial.size?.min(info.size?).checked_sub(WINDOW as u64))
            .filter(|&offset| offset > 0);
        let mut destination = Destination {
            path,
            replace: existing.is_some(),
            partial,
            partial_exists: partial_info.is_some(),
            resume_at: None,
        };
        if existing.is_none() && resume_at.is_none() {
            return Ok(Some(destination));
        }

        let mut questions = questions.lock().await;
        let policy = match questions.all {
            Some(policy) if policy != Policy::Resume || complete || resume_at.is_some() => policy,
            _ => {
                let conflict = Conflict {
                    source: item.path.clone(),
                    source_metadata: info.clone(),
                    destination: destination.path.clone(),
                    existing,
                    resumable_bytes: if complete { info.size } else { resume_at },
                };
                let decision = (questions.decide)(conflict).await;
                if decision.apply_to_all {
                    questions.all = Some(decision.policy);
                }
                decision.policy
            }
        };
        drop(questions);
        match policy {
            Policy::Skip => return Ok(None),
            Policy::Overwrite => {}
            Policy::Rename => {
                destination.path = self.free_path(&destination.path).await?;
                destination.replace = false;
            }
            Policy::Resume if complete => return Ok(None),
            Policy::Resume if resume_at.is_none() => return Err(Error::Changed),
            Policy::Resume => destination.resume_at = resume_at,
        }
        Ok(Some(destination))
    }

    /// The name depends on the source path, size and time, so a changed source
    /// never continues an old partial file.
    fn partial_path(&self, item: &Item, info: &Metadata, destination: &str) -> Result<String> {
        let mut hasher = DefaultHasher::new();
        (&item.path, destination, info.size, info.modified).hash(&mut hasher);
        let (directory, _) = self.target.split(destination)?;
        let name = format!(".termirust-{:016x}.part", hasher.finish());
        self.target.join(directory, &name)
    }

    async fn free_path(&self, path: &str) -> Result<String> {
        let (directory, name) = self.target.split(path)?;
        for number in 2..1000 {
            let path = self
                .target
                .join(directory, &names::numbered(name, number))?;
            if self.target.lookup(&path).await?.is_none() {
                return Ok(path);
            }
        }
        Err(Error::Exists)
    }

    async fn copy_file(
        &self,
        item: &Item,
        info: &Metadata,
        destination: &Destination,
        copied: &mut u64,
    ) -> Result<Outcome> {
        let input = self.source.open(&item.path, Access::Read).await?;
        let partial = &destination.partial;
        let output = if destination.resume_at.is_some() {
            self.target.open(partial, Access::Resume).await?
        } else {
            if destination.partial_exists {
                self.target.remove_file(partial).await?;
            }
            // Without known permissions the defaults of the target are right.
            let private = info.permissions.is_some();
            self.target.open(partial, Access::New { private }).await?
        };
        lock(&self.partial_files).insert(partial.clone());
        let result = self
            .fill(item, info, input, output, destination, copied)
            .await;
        // After a lost connection the copy can be resumed.
        if result != Err(Error::Disconnected) {
            if result.is_err() {
                let _ = self.target.remove_file(partial).await;
            }
            lock(&self.partial_files).remove(partial);
        }
        if !result? {
            return Ok(Outcome::CopiedWithoutAttributes);
        }
        Ok(Outcome::Copied)
    }

    /// Copies the data and moves the file into place. Returns whether it kept
    /// its time and permissions.
    async fn fill(
        &self,
        item: &Item,
        info: &Metadata,
        input: File,
        output: File,
        destination: &Destination,
        copied: &mut u64,
    ) -> Result<bool> {
        let size = info.size.ok_or(Error::Protocol)?;
        let start = destination.resume_at.unwrap_or_default();
        let mut advance = |bytes: u64| {
            *copied += bytes;
            self.meter.update(|progress| {
                progress.bytes_done = progress.bytes_done.saturating_add(bytes);
            });
        };
        advance(start);
        let chunk = self.source.chunk().min(self.target.chunk());
        pump(&input, &output, start..size, chunk, advance)
            .await
            .map_err(shrunk)?;

        let (now, ends) = tokio::join!(self.source.info(&item.path, true), input.ends_at(size));
        let now = now?;
        // Growing is fine: a copy of a live log has what was there at the start.
        let grown = now.size.is_some_and(|now| now > size);
        if !grown && !(unchanged(&now, info) && ends?) {
            return Err(Error::Changed);
        }
        output.close().await?;
        // Before the move, so the file never shows up with wrong permissions.
        let kept = self
            .target
            .keep_attributes(&destination.partial, info)
            .await;
        self.target
            .move_to(&destination.partial, &destination.path, destination.replace)
            .await?;
        Ok(kept.is_ok())
    }
}

/// SFTP v3 times have no fractions of a second.
fn unchanged(a: &Metadata, b: &Metadata) -> bool {
    let seconds = |time: Option<SystemTime>| {
        time.map(|time| {
            time.duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        })
    };
    a.size == b.size && seconds(a.modified) == seconds(b.modified)
}

/// Copies a range with overlapping reads and writes. Both queues keep their
/// order, so nothing is written more than one window after the first gap.
async fn pump(
    input: &File,
    output: &File,
    range: Range<u64>,
    chunk: usize,
    mut advance: impl FnMut(u64),
) -> Result<()> {
    let limit = (WINDOW / chunk).clamp(1, REQUESTS);
    let mut reads = FuturesOrdered::new();
    let mut writes = FuturesOrdered::new();
    let mut next = range.start;
    loop {
        while next < range.end && reads.len() + writes.len() < limit {
            let offset = next;
            let length = (range.end - offset).min(chunk as u64);
            reads.push_back(async move {
                let data = input.read(offset, length as usize).await?;
                Ok::<_, Error>((offset, data))
            });
            next += length;
        }
        tokio::select! {
            Some(read) = reads.next() => {
                let (offset, data) = read?;
                writes.push_back(async move {
                    let length = data.len() as u64;
                    output.write(offset, data).await?;
                    Ok::<_, Error>(length)
                });
            }
            Some(written) = writes.next() => advance(written?),
            else => return Ok(()),
        }
    }
}
