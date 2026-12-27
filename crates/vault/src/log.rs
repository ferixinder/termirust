//! Recorded sessions. Each one is a file of its own, sealed with its own key. That key is
//! part of the [`SessionLog`] record, so a log can only be read with an open vault, and
//! changing the master password does not touch the files.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::crypto::Key;
use crate::store::private_dir;
use crate::{Error, Host, LogId, Record, Result, Secret, SessionLog};

/// The size of a file. More would not fit into the terminal that shows it.
const MAX_LOG: u64 = 32 * 1024 * 1024;
const MAX_CHUNK: usize = 1024 * 1024;
/// What a chunk needs on top of its content: the length, the nonce and the tag.
const OVERHEAD: usize = 4 + 24 + 16;

pub struct LogWriter {
    file: File,
    key: Key,
    id: LogId,
    chunks: u64,
    /// The size of the file.
    written: u64,
    /// The end of the file is torn, so nothing can follow it.
    failed: bool,
}

pub struct LogContent {
    pub output: Zeroizing<Vec<u8>>,
    /// `false` when the end is missing, for example after a crash.
    pub complete: bool,
}

/// Binds a chunk to its place, so that chunks cannot be swapped, repeated or left out.
fn context(id: LogId, chunk: u64, last: bool) -> [u8; 25] {
    let mut context = [0; 25];
    context[..16].copy_from_slice(id.uuid().as_bytes());
    context[16..24].copy_from_slice(&chunk.to_le_bytes());
    context[24] = last.into();
    context
}

impl SessionLog {
    pub fn new(host: &Host) -> Result<Self> {
        let started = SystemTime::now().duration_since(UNIX_EPOCH);
        let key = Key::generate()?;
        Ok(Self {
            id: LogId::new(),
            host: host.id,
            name: host.name().to_owned(),
            started: started.map_or(0, |time| time.as_secs()),
            key: Secret::new(STANDARD.encode(key.as_bytes())),
        })
    }

    fn key(&self) -> Result<Key> {
        let bytes = STANDARD.decode(self.key.expose());
        let bytes = Zeroizing::new(bytes.map_err(|_| Error::Damaged)?);
        Key::from_slice(&bytes).ok_or(Error::Damaged)
    }

    fn path(&self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.log", self.uuid()))
    }

    /// Starts the file. `dir` is created when it does not exist.
    pub fn create(&self, dir: &Path) -> Result<LogWriter> {
        private_dir(dir)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        Ok(LogWriter {
            file: options.open(self.path(dir))?,
            key: self.key()?,
            id: self.id,
            chunks: 0,
            written: 0,
            failed: false,
        })
    }

    pub fn read(&self, dir: &Path) -> Result<LogContent> {
        let path = self.path(dir);
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(Error::Damaged);
        }
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        // The end marker may follow a full log.
        let limit = MAX_LOG + OVERHEAD as u64;
        if !metadata.is_file() || metadata.len() > limit {
            return Err(Error::Damaged);
        }
        let mut file = file.take(limit + 1);
        let key = self.key()?;
        let mut content = LogContent {
            output: Zeroizing::new(Vec::new()),
            complete: false,
        };
        for chunk in 0.. {
            let mut len = [0; 4];
            let mut sealed = Vec::new();
            if !filled(file.read_exact(&mut len))? {
                break;
            }
            let len = u32::from_le_bytes(len);
            if len as usize > MAX_CHUNK + OVERHEAD {
                return Err(Error::Damaged);
            }
            (&mut file).take(len.into()).read_to_end(&mut sealed)?;
            if sealed.len() < len as usize {
                break;
            }
            if let Some(output) = key.open(&sealed, &context(self.id, chunk, false)) {
                append(&mut content.output, &output);
            } else if let Some(end) = key.open(&sealed, &context(self.id, chunk, true)) {
                if !end.is_empty() || file.read(&mut [0])? != 0 {
                    return Err(Error::Damaged);
                }
                content.complete = true;
                break;
            } else {
                return Err(Error::Damaged);
            }
        }
        if file.limit() == 0 {
            return Err(Error::Damaged);
        }
        Ok(content)
    }

    pub fn delete(&self, dir: &Path) -> Result<()> {
        match fs::remove_file(self.path(dir)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
            _ => Ok(()),
        }
    }
}

fn filled(read: io::Result<()>) -> Result<bool> {
    match read {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// Grows the buffer without leaving copies of the old content in memory.
fn append(buffer: &mut Zeroizing<Vec<u8>>, bytes: &[u8]) {
    let needed = buffer.len() + bytes.len();
    if needed > buffer.capacity() {
        let mut bigger = Zeroizing::new(Vec::with_capacity(needed.next_power_of_two()));
        bigger.extend_from_slice(buffer);
        *buffer = bigger;
    }
    buffer.extend_from_slice(bytes);
}

impl LogWriter {
    /// Adds output. Returns `false` once the log is full. What still fits is kept.
    pub fn write(&mut self, output: &[u8]) -> Result<bool> {
        let mut rest = output;
        while !rest.is_empty() {
            let space = MAX_LOG.saturating_sub(self.written + OVERHEAD as u64);
            let len = rest.len().min(MAX_CHUNK).min(space as usize);
            if len == 0 {
                return Ok(false);
            }
            let (part, next) = rest.split_at(len);
            self.chunk(part, false)?;
            rest = next;
        }
        Ok(true)
    }

    /// Marks the log as complete.
    pub fn finish(mut self) -> Result<()> {
        self.chunk(&[], true)
    }

    fn chunk(&mut self, output: &[u8], last: bool) -> Result<()> {
        if self.failed {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
        }
        let context = context(self.id, self.chunks, last);
        let sealed = self.key.seal(output, &context)?;
        let len = u32::try_from(sealed.len()).map_err(|_| Error::Damaged)?;
        let chunk = [&len.to_le_bytes(), sealed.as_slice()].concat();
        self.failed = true;
        self.file.write_all(&chunk)?;
        self.failed = false;
        self.chunks += 1;
        self.written += chunk.len() as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HostId, Settings};

    fn log() -> SessionLog {
        SessionLog::new(&Host {
            id: HostId::new(),
            label: "web".into(),
            address: "web.example".into(),
            protocol: crate::Protocol::Ssh,
            group: None,
            tags: Vec::new(),
            notes: String::new(),
            settings: Settings::default(),
        })
        .expect("log")
    }

    #[test]
    fn logs_are_encrypted_and_come_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        let log = log();
        let mut writer = log.create(dir.path()).expect("file");
        assert!(writer.write(b"top ").expect("written"));
        assert!(writer.write(b"secret").expect("written"));
        let content = log.read(dir.path()).expect("unfinished log");
        assert_eq!(
            (&content.output[..], content.complete),
            (&b"top secret"[..], false)
        );
        writer.finish().expect("finished");
        assert!(log.read(dir.path()).expect("log").complete);
        let raw = fs::read(log.path(dir.path())).expect("raw");
        assert!(!raw.windows(6).any(|part| part == b"secret"));

        log.delete(dir.path()).expect("deleted");
        log.delete(dir.path()).expect("deleting twice is fine");
        assert!(log.read(dir.path()).is_err());
    }

    #[test]
    fn changed_logs_are_noticed() {
        let dir = tempfile::tempdir().expect("temp dir");
        let log = log();
        let mut writer = log.create(dir.path()).expect("file");
        for part in [b"one", b"two"] {
            writer.write(part).expect("written");
        }
        writer.finish().expect("finished");
        let path = log.path(dir.path());
        let raw = fs::read(&path).expect("raw");
        let chunk = 4 + 24 + 3 + 16;
        let read = |bytes: &[u8]| {
            fs::write(&path, bytes).expect("written");
            log.read(dir.path())
        };
        let swapped = [&raw[chunk..2 * chunk], &raw[..chunk], &raw[2 * chunk..]].concat();
        assert!(matches!(read(&swapped), Err(Error::Damaged)));
        assert!(matches!(read(&raw[chunk..]), Err(Error::Damaged)));
        // A torn write at the end costs only the last part.
        let torn = read(&raw[..2 * chunk - 1]).expect("readable");
        assert_eq!((&torn.output[..], torn.complete), (&b"one"[..], false));
        assert!(matches!(read(&[0xff; 64]), Err(Error::Damaged)));
    }

    #[test]
    fn logs_require_regular_files_and_a_final_empty_marker() {
        let dir = tempfile::tempdir().expect("temp dir");
        let log = log();
        let path = log.path(dir.path());
        let damaged = || assert!(matches!(log.read(dir.path()), Err(Error::Damaged)));
        log.create(dir.path()).expect("file").finish().expect("end");
        OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("file")
            .write_all(&[1])
            .expect("extra byte");
        damaged();
        log.delete(dir.path()).expect("delete");
        log.create(dir.path())
            .expect("file")
            .chunk(b"extra", true)
            .expect("end");
        damaged();
        log.delete(dir.path()).expect("delete");
        fs::create_dir(path).expect("directory");
        damaged();
    }

    #[test]
    fn full_logs_stay_readable() {
        let dir = tempfile::tempdir().expect("temp dir");
        let log = log();
        let mut writer = log.create(dir.path()).expect("file");
        let part = vec![b'x'; MAX_CHUNK];
        let mut full = false;
        for _ in 0..40 {
            full = !writer.write(&part).expect("written");
            if full {
                break;
            }
        }
        assert!(full);
        assert!(!writer.write(b"more").expect("still full"));
        writer.finish().expect("finished");
        let content = log.read(dir.path()).expect("log");
        assert!(content.complete);
        assert!(content.output.len() as u64 > MAX_LOG - 64 * OVERHEAD as u64);
    }
}
