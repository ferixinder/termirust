use std::{
    fs::{self, File, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use gpui::{App, Window};
use tempfile::TempDir;

pub const RESTART: &str = "--termirust-update-restart";
const POLL: Duration = Duration::from_millis(100);

pub struct Instance(Option<Owner>);

struct Owner {
    inbox: TempDir,
    _lock: File,
}

pub fn start(dir: Option<&Path>) -> Option<Instance> {
    let restart = std::env::args_os().skip(1).any(|arg| arg == RESTART);
    dir.and_then(|dir| claim(dir, restart).ok())
        .unwrap_or(Some(Instance(None)))
}

// Keep the channel local even when the profile lives on a shared drive.
fn local() -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| {
                path.is_absolute() && !path.as_os_str().to_string_lossy().starts_with(r"\\")
            })
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
    #[cfg(unix)]
    {
        Ok(PathBuf::from("/tmp"))
    }
}

fn claim(dir: &Path, restart: bool) -> io::Result<Option<Instance>> {
    fs::create_dir_all(dir)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(".instance.lock"))?;
    let address = dir.join(".instance");
    let deadline = Instant::now() + Duration::from_secs(if restart { 4 } else { 1 });
    let mut pending: Option<PathBuf> = None;
    loop {
        match lock.try_lock() {
            Ok(()) => {
                let pid = std::process::id();
                let mut builder = tempfile::Builder::new();
                let prefix = format!("termirust-{pid}-");
                builder.prefix(&prefix).rand_bytes(24);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    builder.permissions(fs::Permissions::from_mode(0o700));
                }
                let inbox = builder.tempdir_in(local()?)?;
                let mut file = tempfile::NamedTempFile::new_in(dir)?;
                file.write_all(
                    inbox
                        .path()
                        .file_name()
                        .ok_or(io::ErrorKind::InvalidData)?
                        .as_encoded_bytes(),
                )?;
                file.persist(&address)?;
                return Ok(Some(Instance(Some(Owner { inbox, _lock: lock }))));
            }
            Err(TryLockError::Error(err)) => return Err(err),
            Err(TryLockError::WouldBlock) => {}
        }
        if let Some(ref request) = pending {
            if answered(request)? {
                return Ok(None);
            }
        } else if !restart {
            pending = notify(&address).ok();
        }
        if Instant::now() >= deadline {
            return Ok(Some(Instance(None)));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn answered(request: &Path) -> io::Result<bool> {
    Ok(!request.try_exists()? && request.parent().is_some_and(Path::is_dir))
}

fn notify(address: &Path) -> io::Result<PathBuf> {
    if !address.symlink_metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut name = String::new();
    File::open(address)?.take(65).read_to_string(&mut name)?;
    let (pid, suffix) = name
        .strip_prefix("termirust-")
        .and_then(|s| s.split_once('-'))
        .ok_or(io::ErrorKind::InvalidData)?;
    let pid = pid.parse::<u32>().map_err(|_| io::ErrorKind::InvalidData)?;
    if pid == u32::MAX
        || pid == 0
        || suffix.len() != 24
        || !suffix.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let inbox = local()?.join(name);
    if !inbox.is_dir() {
        return Err(io::ErrorKind::NotFound.into());
    }
    #[cfg(windows)]
    grant_foreground(pid);
    // Concurrent launches can share one request. Removing it acknowledges activation.
    let request = inbox.join("activate");
    match fs::create_dir(&request) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && request.is_dir() => (),
        Err(e) => return Err(e),
    }
    Ok(request)
}

fn take_request(request: &Path) -> bool {
    fs::remove_dir(request).is_ok()
}

impl Instance {
    pub fn listen(self, cx: &mut App) {
        let Some(owner) = self.0 else { return };
        let request = owner.inbox.path().join("activate");
        cx.spawn(async move |cx| {
            let _owner = owner;
            loop {
                cx.background_executor().timer(POLL).await;
                if request.is_dir() {
                    cx.update(|cx| {
                        if let Some(handle) = cx.windows().first() {
                            let _ = handle.update(cx, |_, window, cx| {
                                if take_request(&request) {
                                    activate(window, cx);
                                }
                            });
                        }
                    });
                }
            }
        })
        .detach();
    }
}

#[cfg(unix)]
fn activate(window: &mut Window, cx: &mut App) {
    cx.activate(true);
    window.activate_window();
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn grant_foreground(pid: u32) {
    // SAFETY: Windows validates the process ID.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(pid);
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn activate(window: &mut Window, _: &mut App) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IsIconic, SW_RESTORE, SetForegroundWindow, ShowWindow,
    };
    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let hwnd = handle.hwnd.get() as _;
    // SAFETY: the window is borrowed on its UI thread for both calls.
    unsafe {
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        SetForegroundWindow(hwnd);
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contender_waits_for_activation() {
        let dir = tempfile::tempdir().expect("temporary profile");
        let owner = claim(dir.path(), false)
            .expect("claim")
            .expect("write garbage");
        let request = owner
            .0
            .as_ref()
            .expect("lock owner")
            .inbox
            .path()
            .join("activate");
        std::thread::scope(|scope| {
            let other = scope.spawn(|| claim(dir.path(), false).expect("claim"));
            let until = Instant::now() + Duration::from_secs(2);
            while !request.is_dir() {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(!other.is_finished());
            assert!(take_request(&request));
            assert!(other.join().expect("contender").is_none());
        });
        drop(owner);
        assert!(
            claim(dir.path(), false)
                .expect("claim")
                .expect("instance")
                .0
                .is_some()
        );
    }

    #[test]
    fn closing_owner_yields_to_relaunch() {
        for restart in [false, true] {
            let dir = tempfile::tempdir().expect("temporary profile");
            let owner = claim(dir.path(), false)
                .expect("claim")
                .expect("write garbage");
            std::thread::scope(|scope| {
                let other = scope.spawn(|| claim(dir.path(), restart).expect("claim"));
                std::thread::sleep(POLL);
                if restart {
                    assert!(
                        !owner
                            .0
                            .as_ref()
                            .expect("instance")
                            .inbox
                            .path()
                            .join("activate")
                            .exists()
                    );
                }
                drop(owner);
                assert!(
                    other
                        .join()
                        .expect("contender")
                        .expect("instance")
                        .0
                        .is_some()
                );
            });
        }
    }

    #[test]
    fn silent_owner_does_not_block_startup() {
        let dir = tempfile::tempdir().expect("temporary profile");
        let _owner = claim(dir.path(), false)
            .expect("claim")
            .expect("write garbage");
        assert!(
            claim(dir.path(), false)
                .expect("claim")
                .expect("instance")
                .0
                .is_none()
        );
    }

    #[test]
    fn garbage_is_ignored() {
        let dir = tempfile::tempdir().expect("temporary profile");
        let owner = claim(dir.path(), false)
            .expect("claim")
            .expect("write garbage");
        let inbox = owner.0.expect("lock owner").inbox;
        fs::write(inbox.path().join("activate"), b"junk").expect("write garbage");
        assert!(!take_request(&inbox.path().join("activate")));
        let address = dir.path().join(".instance");
        fs::write(&address, b"termirust-1-../../outside").expect("write garbage");
        assert!(notify(&address).is_err());
    }
}
