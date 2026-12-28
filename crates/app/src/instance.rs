//! One window per profile, with an empty file as the focus request.

use std::{
    fs::{self, File, TryLockError},
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use gpui::{App, Window};

pub const RESTART: &str = "--termirust-update-restart";
const POLL: Duration = Duration::from_millis(200);

pub struct Instance(Option<Owner>);

struct Owner {
    request: PathBuf,
    _lock: File,
}

pub fn start(dir: Option<&Path>) -> Option<Instance> {
    let restart = std::env::args_os().skip(1).any(|arg| arg == RESTART);
    dir.and_then(|dir| claim(dir, restart).ok())
        .unwrap_or(Some(Instance(None)))
}

fn claim(dir: &Path, restart: bool) -> io::Result<Option<Instance>> {
    fs::create_dir_all(dir)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(".instance.lock"))?;
    let request = dir.join(".instance.focus");
    let deadline = Instant::now() + Duration::from_secs(if restart { 4 } else { 3 });
    let mut pending = false;
    loop {
        match lock.try_lock() {
            Ok(()) => {
                let _ = fs::remove_file(&request);
                #[cfg(windows)]
                {
                    let pid = dir.join(".instance");
                    let _ = fs::remove_file(&pid);
                    if let Ok(mut file) = File::create_new(pid) {
                        use std::io::Write;
                        let _ = write!(file, "{}", std::process::id());
                    }
                }
                return Ok(Some(Instance(Some(Owner {
                    request,
                    _lock: lock,
                }))));
            }
            Err(TryLockError::Error(err)) => return Err(err),
            Err(TryLockError::WouldBlock) => {}
        }
        if pending {
            if !request.try_exists()? {
                return Ok(None);
            }
        } else if !restart {
            #[cfg(windows)]
            if let Some(pid) = owner_pid(dir) {
                grant_foreground(pid);
            }
            match File::create_new(&request) {
                Ok(_) => pending = true,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    pending = valid_request(&request)
                }
                Err(e) => return Err(e),
            }
        }
        if Instant::now() >= deadline {
            if pending {
                let _ = fs::remove_file(&request);
            }
            return Ok(Some(Instance(None)));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(windows)]
fn owner_pid(dir: &Path) -> Option<u32> {
    use std::io::Read;
    let path = dir.join(".instance");
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    File::open(path)
        .ok()?
        .take(11)
        .read_to_string(&mut text)
        .ok()?;
    text.parse()
        .ok()
        .filter(|pid| !matches!(*pid, 0 | u32::MAX))
}

fn valid_request(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() == 0)
}

impl Instance {
    pub fn listen(self, cx: &mut App) {
        let Some(owner) = self.0 else { return };
        cx.spawn(async move |cx| {
            let Owner { request, _lock } = owner;
            loop {
                cx.background_executor().timer(POLL).await;
                let path = request.clone();
                if !cx
                    .background_executor()
                    .spawn(async move { valid_request(&path) })
                    .await
                {
                    continue;
                }
                cx.update(|cx| {
                    if let Some(handle) = cx.windows().first() {
                        let _ = handle.update(cx, |_, window, cx| {
                            if fs::remove_file(&request).is_ok() {
                                activate(window, cx);
                            }
                        });
                    }
                });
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
        let owner = claim(dir.path(), false).expect("claim").expect("instance");
        let request = dir.path().join(".instance.focus");
        fs::write(dir.path().join(".instance"), b"bad pid").expect("corrupt pid");
        std::thread::scope(|scope| {
            let other = scope.spawn(|| claim(dir.path(), false).expect("claim"));
            let until = Instant::now() + Duration::from_secs(2);
            while !valid_request(&request) {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(!other.is_finished());
            fs::remove_file(&request).expect("acknowledge");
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
            let owner = claim(dir.path(), false).expect("claim").expect("instance");
            std::thread::scope(|scope| {
                let other = scope.spawn(|| claim(dir.path(), restart).expect("claim"));
                std::thread::sleep(POLL);
                if restart {
                    assert!(!dir.path().join(".instance.focus").exists());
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
        let _owner = claim(dir.path(), false).expect("claim").expect("instance");
        assert!(
            claim(dir.path(), false)
                .expect("claim")
                .expect("instance")
                .0
                .is_none()
        );
        assert!(!dir.path().join(".instance.focus").exists());
    }

    #[test]
    fn garbage_is_ignored_and_stale_requests_are_removed() {
        let dir = tempfile::tempdir().expect("temporary profile");
        let request = dir.path().join(".instance.focus");
        fs::write(&request, b"junk").expect("write garbage");
        assert!(!valid_request(&request));
        let _owner = claim(dir.path(), false).expect("claim").expect("instance");
        assert!(!request.exists());
    }
}
