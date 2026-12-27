use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;
use std::time::SystemTime;

use crate::{Access, Entry, Error, Kind, Listing, Metadata, Result};

pub(crate) async fn blocking<T: Send + 'static>(
    task: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|_| Error::Runtime)?
}

fn metadata(meta: &fs::Metadata) -> Metadata {
    #[cfg(unix)]
    let permissions = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o7777)
    };
    #[cfg(windows)]
    let permissions = None;
    // On Windows is_symlink also covers junctions, but not OneDrive files.
    let kind = if meta.is_symlink() {
        Kind::Symlink
    } else if meta.is_dir() {
        Kind::Directory
    } else if meta.is_file() {
        Kind::File
    } else {
        Kind::Other
    };
    Metadata {
        kind,
        size: Some(meta.len()),
        modified: meta.modified().ok(),
        permissions,
        target: None,
    }
}

pub(crate) fn stat(path: &str, follow: bool) -> Result<Metadata> {
    let meta = if follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    };
    Ok(metadata(&meta?))
}

pub(crate) fn list(path: &str) -> Result<Vec<Entry>> {
    let mut listing = Listing::default();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        // The size and time in a Windows directory listing can be outdated.
        let meta = match fs::symlink_metadata(entry.path()).or_else(|_| entry.metadata()) {
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => Metadata::unknown(),
            Ok(meta) => metadata(&meta),
        };
        listing.push(entry.file_name().to_string_lossy().into_owned(), meta)?;
    }
    Ok(listing.entries)
}

pub(crate) fn open(path: &str, access: Access) -> Result<File> {
    let mut options = OpenOptions::new();
    match access {
        Access::Read => options.read(true),
        Access::New { .. } => options.write(true).create_new(true),
        Access::Resume => options.write(true),
    };
    #[cfg(unix)]
    if let Access::New { private: true } = access {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

/// Reads exactly `length` bytes.
pub(crate) fn read(file: &File, offset: u64, length: usize) -> Result<Vec<u8>> {
    let mut data = vec![0; length];
    #[cfg(unix)]
    std::os::unix::fs::FileExt::read_exact_at(file, &mut data, offset)?;
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < length {
            match std::os::windows::fs::FileExt::seek_read(
                file,
                &mut data[done..],
                offset + done as u64,
            )? {
                0 => return Err(Error::Eof),
                count => done += count,
            }
        }
    }
    Ok(data)
}

pub(crate) fn write(file: &File, offset: u64, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    std::os::unix::fs::FileExt::write_all_at(file, data, offset)?;
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < data.len() {
            match std::os::windows::fs::FileExt::seek_write(
                file,
                &data[done..],
                offset + done as u64,
            )? {
                0 => return Err(Error::Io(ErrorKind::WriteZero)),
                count => done += count,
            }
        }
    }
    Ok(())
}

#[cfg_attr(windows, allow(unused_variables))]
pub(crate) fn mkdir(path: &str, mode: Option<u32>) -> Result<()> {
    #[cfg_attr(windows, allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    if let Some(mode) = mode {
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, mode);
    }
    Ok(builder.create(path)?)
}

pub(crate) fn remove_file(path: &str) -> Result<()> {
    Ok(fs::remove_file(path)?)
}

/// Deletes anything. Links are removed, never followed.
pub(crate) fn delete(path: &str) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        return Ok(fs::remove_dir_all(path)?);
    }
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
        let attributes = std::os::windows::fs::MetadataExt::file_attributes(&meta);
        if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Ok(fs::remove_dir(path)?);
        }
    }
    remove_file(path)
}

/// Fails if `to` exists, as far as the system can check that in one step. The
/// caller has already looked.
pub(crate) fn rename_new(from: &str, to: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        use rustix::io::Errno;
        match renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE) {
            // Not every file system knows this flag.
            Err(Errno::INVAL | Errno::NOSYS | Errno::NOTSUP) => {}
            result => return result.map_err(|errno| std::io::Error::from(errno).into()),
        }
    }
    replace(from, to)
}

pub(crate) fn replace(from: &str, to: &str) -> Result<()> {
    Ok(fs::rename(from, to)?)
}

/// Changing only the case of a name finds the file itself at the new name.
pub(crate) fn same_file_other_case(from: &str, to: &str) -> bool {
    let plain = |path: &str| fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_symlink());
    cfg!(any(windows, target_os = "macos"))
        && Path::new(from).parent() == Path::new(to).parent()
        && from.to_lowercase() == to.to_lowercase()
        && plain(from)
        && plain(to)
        && matches!((fs::canonicalize(from), fs::canonicalize(to)), (Ok(a), Ok(b)) if a == b)
}

#[cfg(unix)]
pub(crate) fn set_permissions(path: &str, mode: u32) -> Result<()> {
    let permissions = std::os::unix::fs::PermissionsExt::from_mode(mode);
    Ok(fs::set_permissions(path, permissions)?)
}

#[cfg(windows)]
pub(crate) fn set_permissions(_path: &str, _mode: u32) -> Result<()> {
    Err(Error::Unsupported)
}

pub(crate) fn set_modified(path: &str, modified: SystemTime) -> Result<()> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000; // Opens directories too.
        options
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    }
    let file = options.open(path)?;
    Ok(file.set_times(FileTimes::new().set_modified(modified))?)
}
