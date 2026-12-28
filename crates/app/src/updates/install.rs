//! Checks a downloaded version and puts it in the place of the running program.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::Context as _;
use flate2::read::GzDecoder;
use minisign_verify::{PublicKey, Signature};
use uuid::Uuid;

use super::Version;

/// The secret half signs releases, see `.github/workflows/release.yml`.
pub const RELEASE_KEY: &str = include_str!("../../assets/release.pub");
const MAX_PROGRAM: u64 = 512 * 1024 * 1024;
const OLD: &str = ".old";

/// The system this program was built for, if releases contain a program for it.
const TARGET: Option<&str> = if cfg!(all(windows, target_arch = "x86_64")) {
    Some("x86_64-pc-windows-msvc")
} else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    Some("aarch64-apple-darwin")
} else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
    Some("x86_64-apple-darwin")
} else if cfg!(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu"
)) {
    Some("x86_64-unknown-linux-gnu")
} else {
    None
};

/// The file of a release that has only the program for this system, compressed.
pub fn package(version: Version) -> Option<String> {
    TARGET.map(|target| format!("termirust-update-v{version}-{target}.gz"))
}

/// Where this program is. Has to be asked before it is replaced: Linux follows the old file.
pub fn program() -> Option<PathBuf> {
    let path = std::env::current_exe().ok()?;
    // Behind a link is the file to replace. Windows would get an unusual form of the path.
    if cfg!(windows) {
        Some(path)
    } else {
        path.canonicalize().ok()
    }
}

/// Returns the program inside `package` if it was signed as `name`. The name has the version
/// and the system, so nobody can pass off an older or a different release as the new one.
pub fn open(package: &[u8], signature: &str, name: &str, key: &str) -> anyhow::Result<Vec<u8>> {
    let key = PublicKey::decode(key).context("the key for updates")?;
    let signature = Signature::decode(signature).context("the signature of the update")?;
    key.verify(package, &signature, false)
        .context("the update is not signed by termirust")?;
    anyhow::ensure!(
        signature.trusted_comment() == name,
        "the signature belongs to another file"
    );
    let mut program = Vec::new();
    GzDecoder::new(package)
        .take(MAX_PROGRAM + 1)
        .read_to_end(&mut program)?;
    let size = program.len() as u64;
    anyhow::ensure!(size > 0 && size <= MAX_PROGRAM, "the update has no program");
    Ok(program)
}

/// Changes when the program is replaced.
pub type Stamp = Option<(u64, SystemTime)>;

pub fn stamp(program: &Path) -> Stamp {
    let file = std::fs::metadata(program).ok()?;
    Some((file.len(), file.modified().ok()?))
}

fn beside(program: &Path, end: &str) -> PathBuf {
    let mut path = program.as_os_str().to_owned();
    path.push(format!(".{}{end}", Uuid::now_v7().simple()));
    path.into()
}

/// Replaces the program at `path`. If anything fails, the old one is still there. Does nothing
/// when it is not the one with the stamp `before` any more: another window has updated it, maybe
/// to an even newer version.
pub fn replace(path: &Path, before: Stamp, program: &[u8]) -> anyhow::Result<()> {
    let new = beside(path, ".new");
    let replaced = write(&new, path, program)
        .context("could not store the update")
        .and_then(|()| {
            // Unreadable is not the same as changed.
            let now = stamp(path).context("could not look at the program")?;
            if before.is_some_and(|before| before != now) {
                return Ok(());
            }
            swap(&new, path).context("could not replace the program")
        });
    // Gone already if it is in place now.
    let _ = std::fs::remove_file(&new);
    replaced
}

fn write(new: &Path, old: &Path, program: &[u8]) -> std::io::Result<()> {
    let permissions = std::fs::metadata(old)?.permissions();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(new)?;
    file.write_all(program)?;
    if cfg!(unix) {
        // Otherwise it could not be started.
        file.set_permissions(permissions)?;
    }
    file.sync_all()?;
    drop(file);
    // Waits for virus scanners now, and not while there is no program at `old`.
    #[cfg(windows)]
    {
        let tried = beside(old, ".new");
        rename(new, &tried)?;
        rename(&tried, new).inspect_err(|_| {
            let _ = std::fs::remove_file(&tried);
        })?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn swap(new: &Path, path: &Path) -> std::io::Result<()> {
    std::fs::rename(new, path)
}

/// Windows does not overwrite a program that runs, but it can be renamed.
#[cfg(windows)]
fn swap(new: &Path, path: &Path) -> std::io::Result<()> {
    let old = beside(path, OLD);
    rename(path, &old)?;
    rename(new, path).inspect_err(|_| {
        if let Err(err) = rename(&old, path) {
            eprintln!("the program is now at {}: {err}", old.display());
        }
    })
}

/// Virus scanners hold on to a new program for a moment.
#[cfg(windows)]
fn rename(from: &Path, to: &Path) -> std::io::Result<()> {
    for _ in 0..30 {
        if std::fs::rename(from, to).is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    std::fs::rename(from, to)
}

/// Deletes the programs that updates have replaced. One that still runs stays until the next
/// start.
pub fn clean(program: &Path) {
    let (Some(folder), Some(name)) = (program.parent(), program.file_name()) else {
        return;
    };
    let Some(name) = name.to_str() else { return };
    let Ok(files) = std::fs::read_dir(folder) else {
        return;
    };
    for file in files.flatten() {
        let file_name = file.file_name();
        let id = file_name.to_str().and_then(|file| {
            file.strip_prefix(name)?
                .strip_prefix('.')?
                .strip_suffix(OLD)
        });
        // Not a copy that the user has made.
        if id.is_some_and(|id| id.len() == 32 && Uuid::try_parse(id).is_ok()) {
            let _ = std::fs::remove_file(file.path());
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use minisign::{KeyAlgorithm, KeyPair};

    use super::{PublicKey, RELEASE_KEY, clean, open, replace, stamp};

    pub struct Signer(KeyPair);

    impl Signer {
        pub fn new() -> Self {
            let pair = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519);
            Self(pair.expect("keys"))
        }

        pub fn key(&self) -> String {
            self.0.pk.to_box().expect("key").into_string()
        }

        pub fn sign(&self, package: &[u8], name: &str) -> String {
            minisign::sign(None, &self.0.sk, package, Some(name), None)
                .expect("signature")
                .into_string()
        }
    }

    pub fn pack(program: &[u8]) -> Vec<u8> {
        let mut package = GzEncoder::new(Vec::new(), Compression::fast());
        package.write_all(program).expect("packed");
        package.finish().expect("packed")
    }

    #[test]
    fn the_built_in_key_is_readable() {
        assert!(PublicKey::decode(RELEASE_KEY).is_ok());
    }

    #[test]
    fn only_the_signed_file_is_accepted() {
        let signer = Signer::new();
        let (key, package) = (signer.key(), pack(b"new"));
        let signature = signer.sign(&package, "v2");
        assert_eq!(
            open(&package, &signature, "v2", &key).expect("program"),
            b"new"
        );

        // An older release under the name of a new one.
        assert!(open(&package, &signature, "v3", &key).is_err());
        let renamed = signature.replace("trusted comment: v2", "trusted comment: v3");
        assert_ne!(renamed, signature);
        assert!(open(&package, &renamed, "v3", &key).is_err());

        assert!(open(&pack(b"bad"), &signature, "v2", &key).is_err());
        assert!(open(&package, "", "v2", &key).is_err());
        let other = Signer::new();
        assert!(open(&package, &signature, "v2", &other.key()).is_err());
        assert!(open(&package, &other.sign(&package, "v2"), "v2", &key).is_err());

        let empty = pack(b"");
        assert!(open(&empty, &signer.sign(&empty, "v2"), "v2", &key).is_err());
        let cut = &package[..package.len() - 4];
        assert!(open(cut, &signer.sign(cut, "v2"), "v2", &key).is_err());
    }

    #[test]
    fn the_program_is_replaced_and_cleaned_up() {
        let dir = tempfile::tempdir().expect("temp dir");
        let program = dir.path().join("termirust.exe");
        std::fs::write(&program, "old").expect("program");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let runnable = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&program, runnable).expect("permissions");
        }
        let copy = dir.path().join("termirust.exe.mine.old");
        std::fs::write(&copy, "copy").expect("copy");

        let before = stamp(&program);
        replace(&program, before, b"newer").expect("replaced");
        // Another window that still runs the old version comes too late.
        replace(&program, before, b"new").expect("nothing to do");
        assert_eq!(std::fs::read(&program).expect("program"), b"newer");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let permissions = std::fs::metadata(&program).expect("program").permissions();
            assert_eq!(permissions.mode() & 0o777, 0o755);
        }
        clean(&program);
        assert!(copy.exists());
        assert_eq!(std::fs::read_dir(dir.path()).expect("folder").count(), 2);

        // Nothing is left behind when it does not work.
        assert!(replace(&dir.path().join("missing"), None, b"new").is_err());
        assert_eq!(std::fs::read_dir(dir.path()).expect("folder").count(), 2);
    }
}
