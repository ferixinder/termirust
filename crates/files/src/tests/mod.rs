mod server;

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use server::{DIRECTORY, FILE, Fault, LINK, Server, TIME};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;

use super::*;
use crate::names::{check_windows_name, numbered};

const NO_DELAY: Duration = Duration::ZERO;

fn temporary_directory() -> (TempDir, String) {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = native(directory.path()).expect("path");
    (directory, path)
}

/// Data in which every block differs, so that misplaced blocks are found.
fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|n| (n ^ n >> 8 ^ n >> 16) as u8).collect()
}

async fn unexpected(conflict: Conflict) -> Decision {
    panic!("unexpected question about {}", conflict.destination)
}

fn always(policy: Policy) -> impl FnMut(Conflict) -> std::future::Ready<Decision> + Send {
    move |_| {
        std::future::ready(Decision {
            policy,
            apply_to_all: true,
        })
    }
}

fn transfer(source: &Place, path: &str, target: &Place, directory: &str) -> Transfer {
    Transfer::new(source.clone(), vec![path.into()], target.clone(), directory)
}

async fn copy_all(source: &Place, path: &str, target: &Place, directory: &str) -> Report {
    let mut transfer = transfer(source, path, target, directory);
    let report = transfer.copy(unexpected).await.expect("copy");
    assert!(report.failures.is_empty(), "{report:?}");
    let progress = transfer.progress().borrow().clone();
    assert_eq!(progress.bytes_done, progress.bytes_total);
    assert_eq!(progress.files_done, progress.files_total);
    report
}

/// Files that were only read are closed without waiting for the reply.
async fn all_handles_closed(server: &Server) {
    let start = Instant::now();
    while !server.state().open_handles.is_empty() {
        assert!(start.elapsed() < Duration::from_secs(5), "handle leaked");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn assert_no_leftovers(directory: &str) {
    for entry in fs::read_dir(directory).expect("read directory") {
        let name = entry.expect("entry").file_name();
        assert!(
            !name.to_string_lossy().starts_with(".termirust-"),
            "{name:?}"
        );
    }
}

#[cfg(unix)]
fn link_directory(target: &str, link: &str) {
    std::os::unix::fs::symlink(target, link).expect("symlink");
}

/// Junctions need no special rights, unlike symlinks.
#[cfg(windows)]
fn link_directory(target: &str, link: &str) {
    let status = std::process::Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J", link, target])
        .stdout(std::process::Stdio::null())
        .status()
        .expect("mklink");
    assert!(status.success());
}

#[tokio::test]
async fn copies_trees_between_all_places() {
    let (_guard, root) = temporary_directory();
    let local = Place::local();
    let (one, two) = (Server::new(), Server::new());
    two.state().chunk_limit = Some(100_000);
    let first = one.connect(NO_DELAY).await;
    let second = two.connect(NO_DELAY).await;

    let data = pattern(700_001);
    let tree = local.join(&root, "tree").expect("join");
    fs::create_dir_all(Path::new(&tree).join("deep/er")).expect("directories");
    fs::create_dir(Path::new(&tree).join("nothing")).expect("directory");
    fs::write(Path::new(&tree).join("deep/er/big"), &data).expect("write");
    fs::write(Path::new(&tree).join("empty"), b"").expect("write");
    let time = UNIX_EPOCH + Duration::from_secs(TIME.into());
    local::set_modified(&local.join(&tree, "empty").expect("join"), time).expect("time");

    let report = copy_all(&local, &tree, &first, "/").await;
    assert_eq!(report.copied, 2);
    let big = one.node("/tree/deep/er/big").expect("big");
    assert_eq!(big.data, data);
    let empty = one.node("/tree/empty").expect("empty");
    assert_eq!((empty.data.len(), empty.time), (0, TIME));
    assert!(one.node("/tree/nothing").is_some());

    // The server reports permissions, so they arrive on the other one. The
    // setuid bit does not.
    if let Some(node) = one.state().nodes.get_mut("/tree/empty") {
        node.mode = FILE | 0o4751;
    }
    if let Some(node) = one.state().nodes.get_mut("/tree/nothing") {
        node.mode = DIRECTORY | 0o500;
        node.time = TIME;
    }
    copy_all(&first, "/tree", &second, "/").await;
    assert_eq!(two.node("/tree/deep/er/big").expect("big").data, data);
    assert_eq!(two.node("/tree/empty").expect("empty").mode, FILE | 0o751);
    let nothing = two.node("/tree/nothing").expect("directory");
    assert_eq!((nothing.mode, nothing.time), (DIRECTORY | 0o500, TIME));

    let back = local.join(&root, "back").expect("join");
    fs::create_dir(&back).expect("directory");
    copy_all(&second, "/tree", &local, &back).await;
    let back = Path::new(&back).join("tree");
    assert_eq!(fs::read(back.join("deep/er/big")).expect("read"), data);
    let empty = fs::metadata(back.join("empty")).expect("empty");
    assert_eq!(empty.modified().expect("time"), time);
    assert!(back.join("nothing").is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(empty.permissions().mode() & 0o7777, 0o751);
    }
    all_handles_closed(&one).await;
    all_handles_closed(&two).await;
}

#[tokio::test]
async fn latency_does_not_stop_the_flow() {
    let delay = Duration::from_millis(60);
    let (_guard, root) = temporary_directory();
    let server = Server::new();
    let remote = server.connect(delay).await;
    let local = Place::local();

    // 128 chunks. One at a time they take 128 round trips, or 7.7 seconds.
    let data = pattern(4 * 1024 * 1024);
    let file = local.join(&root, "big").expect("join");
    fs::write(&file, &data).expect("write");
    let start = Instant::now();
    copy_all(&local, &file, &remote, "/").await;
    assert!(start.elapsed() < delay * 32, "{:?}", start.elapsed());
    assert_eq!(server.node("/big").expect("uploaded").data, data);

    let target = local.join(&root, "target").expect("join");
    fs::create_dir(&target).expect("directory");
    let start = Instant::now();
    copy_all(&remote, "/big", &local, &target).await;
    assert!(start.elapsed() < delay * 32, "{:?}", start.elapsed());
    let copy = local.join(&target, "big").expect("join");
    assert_eq!(fs::read(copy).expect("read"), data);

    // 80 small files: less than two round trips each.
    server.add_directory("/many");
    for n in 0..80 {
        server.add_file(&format!("/many/{n}"), b"small");
    }
    let start = Instant::now();
    copy_all(&remote, "/many", &local, &target).await;
    assert!(start.elapsed() < delay * 160, "{:?}", start.elapsed());
}

#[tokio::test]
async fn cancelled_copy_resumes_later() {
    let (_guard, root) = temporary_directory();
    let server = Server::new();
    let remote = server.connect(Duration::from_millis(30)).await;
    let local = Place::local();
    let data = pattern(16 * 1024 * 1024);
    server.add_file("/file", &data);
    let destination = local.join(&root, "file").expect("join");
    fs::write(&destination, b"original").expect("write");

    let mut cancelled = transfer(&remote, "/file", &local, &root);
    let mut progress = cancelled.progress();
    tokio::select! {
        result = cancelled.copy(always(Policy::Overwrite)) => panic!("not cancelled: {result:?}"),
        seen = progress.wait_for(|progress| progress.bytes_done > 6 * 1024 * 1024) => {
            seen.expect("progress");
        }
    }
    drop(cancelled);
    assert_eq!(fs::read(&destination).expect("read"), b"original");

    // A new transfer finds the partial file, as after a restart of the app.
    server.state().read_offsets.clear();
    let mut resumed = transfer(&remote, "/file", &local, &root);
    let report = resumed
        .copy(|conflict| async move {
            assert!(conflict.existing.is_some());
            assert!(conflict.resumable_bytes.expect("partial file") > 1024 * 1024);
            Decision {
                policy: Policy::Resume,
                apply_to_all: false,
            }
        })
        .await
        .expect("resume");
    assert_eq!((report.copied, report.failures.len()), (1, 0));
    assert_eq!(fs::read(&destination).expect("read"), data);
    let first_offset = server.state().read_offsets.iter().min().copied();
    assert!(first_offset > Some(1024 * 1024), "{first_offset:?}");
    assert_eq!(resumed.progress().borrow().bytes_done, data.len() as u64);
    assert_no_leftovers(&root);
    all_handles_closed(&server).await;
}

#[tokio::test]
async fn partial_files_can_be_discarded_and_changed_sources_start_again() {
    let (_guard, root) = temporary_directory();
    let server = Server::new();
    let remote = server.connect(Duration::from_millis(30)).await;
    let local = Place::local();
    server.add_file("/file", &pattern(16 * 1024 * 1024));
    let cancel = async |mut transfer: Transfer| {
        let mut progress = transfer.progress();
        tokio::select! {
            result = transfer.copy(unexpected) => panic!("not cancelled: {result:?}"),
            _ = progress.wait_for(|progress| progress.bytes_done > 6 * 1024 * 1024) => {}
        }
        transfer
    };

    let cancelled = cancel(transfer(&remote, "/file", &local, &root)).await;
    assert_eq!(fs::read_dir(&root).expect("list").count(), 1);
    cancelled.discard_partial_files().await.expect("discard");
    assert_eq!(fs::read_dir(&root).expect("list").count(), 0);

    cancel(transfer(&remote, "/file", &local, &root)).await;
    let data = vec![7; 16 * 1024 * 1024];
    server.add_file("/file", &data);
    if let Some(node) = server.state().nodes.get_mut("/file") {
        node.time += 1;
    }
    copy_all(&remote, "/file", &local, &root).await;
    let destination = local.join(&root, "file").expect("join");
    assert!(fs::read(destination).expect("read") == data);
}

#[tokio::test]
async fn lost_connection_is_an_error_and_the_rest_can_be_resumed() {
    let (_guard, root) = temporary_directory();
    let server = Server::new();
    let local = Place::local();
    let tree = local.join(&root, "tree").expect("join");
    fs::create_dir(&tree).expect("directory");
    for n in 0..20 {
        fs::write(Path::new(&tree).join(format!("small{n}")), [n]).expect("write");
    }
    let remote = server.connect(NO_DELAY).await;
    copy_all(&local, &tree, &remote, "/").await;
    let data = pattern(12 * 1024 * 1024);
    fs::write(Path::new(&tree).join("big"), &data).expect("write");

    server.state().fault = Fault::DropAtWrite(300);
    let remote = server.connect(Duration::from_millis(5)).await;
    let result = transfer(&local, &tree, &remote, "/")
        .copy(always(Policy::Resume))
        .await;
    assert_eq!(result.expect_err("hung up"), Error::Disconnected);
    assert_eq!(remote.stat("/").await, Err(Error::Disconnected));
    assert!(server.node("/tree/big").is_none());

    server.state().fault = Fault::None;
    let remote = server.connect(NO_DELAY).await;
    let before = server.state().writes;
    let report = transfer(&local, &tree, &remote, "/")
        .copy(always(Policy::Resume))
        .await
        .expect("resume");
    assert_eq!((report.copied, report.skipped), (1, 20));
    assert!(report.failures.is_empty(), "{report:?}");
    assert_eq!(server.node("/tree/big").expect("big").data, data);
    assert!(server.state().writes - before < 12 * 32);
    let names: Vec<_> = server.state().nodes.keys().cloned().collect();
    assert!(names.iter().all(|name| !name.contains(".termirust-")));
}

#[tokio::test]
async fn conflicts_follow_the_answers() {
    for plain_v3 in [false, true] {
        let (_guard, root) = temporary_directory();
        let server = Server::new();
        server.state().plain_v3 = plain_v3;
        let remote = server.connect(NO_DELAY).await;
        let local = Place::local();
        let tree = local.join(&root, "tree").expect("join");
        fs::create_dir(&tree).expect("directory");
        server.add("/tree", DIRECTORY | 0o711, b"");
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs::write(Path::new(&tree).join(name), b"new").expect("write");
            server.add_file(&format!("/tree/{name}"), b"older");
        }
        let data = |path: &str| server.node(path).map(|node| node.data);
        let count = |answer: Decision| {
            let questions = Arc::new(AtomicUsize::new(0));
            let counter = questions.clone();
            let decide = move |conflict: Conflict| {
                assert_eq!(conflict.existing.expect("existing").size, Some(5));
                assert_eq!(conflict.source_metadata.size, Some(3));
                assert_eq!(conflict.resumable_bytes, None);
                counter.fetch_add(1, Ordering::Relaxed);
                std::future::ready(answer)
            };
            (questions, decide)
        };
        let answer = |policy, apply_to_all| Decision {
            policy,
            apply_to_all,
        };

        let mut copy = transfer(&local, &tree, &remote, "/");
        let (questions, decide) = count(answer(Policy::Skip, false));
        let report = copy.copy(decide).await.expect("skip");
        assert_eq!((report.copied, report.skipped), (0, 3));
        assert_eq!(questions.load(Ordering::Relaxed), 3);

        // Nothing to resume: ask each time and leave the files alone.
        let (questions, decide) = count(answer(Policy::Resume, true));
        let report = copy.copy(decide).await.expect("resume");
        assert_eq!(questions.load(Ordering::Relaxed), 3);
        assert_eq!(report.failures.len(), 3);
        assert_eq!(report.failures[0].error, Error::Changed);

        let (questions, decide) = count(answer(Policy::Rename, true));
        let report = copy.copy(decide).await.expect("rename");
        assert_eq!(report.copied, 3);
        assert_eq!(questions.load(Ordering::Relaxed), 1);
        assert_eq!(data("/tree/a (2).txt").as_deref(), Some(&b"new"[..]));
        assert_eq!(data("/tree/a.txt").as_deref(), Some(&b"older"[..]));

        let (questions, decide) = count(answer(Policy::Overwrite, true));
        let report = copy.copy(decide).await.expect("overwrite");
        assert_eq!(report.copied, 3);
        assert_eq!(questions.load(Ordering::Relaxed), 1);
        assert_eq!(data("/tree/a.txt").as_deref(), Some(&b"new"[..]));

        // Everything is there now, so resuming has nothing to do.
        let report = copy.copy(always(Policy::Resume)).await.expect("resume");
        assert_eq!((report.copied, report.skipped), (0, 3));
        assert_eq!(server.state().nodes.len(), 8);
        // A directory that existed keeps its permissions.
        assert_eq!(server.node("/tree").expect("tree").mode, DIRECTORY | 0o711);
    }
}

#[tokio::test]
async fn single_failures_do_not_stop_the_rest() {
    let (_guard, root) = temporary_directory();
    let server = Server::new();
    let remote = server.connect(NO_DELAY).await;
    server.add_directory("/tree");
    server.add_directory("/tree/taken");
    server.add_file("/tree/taken/inside", b"1");
    server.add_file("/tree/good", b"2");
    server.add("/tree/pipe", 0o010644, b"");
    fs::create_dir(Path::new(&root).join("tree")).expect("directory");
    fs::write(Path::new(&root).join("tree/taken"), b"a file").expect("write");
    let report = transfer(&remote, "/tree", &Place::local(), &root)
        .copy(unexpected)
        .await
        .expect("copy");
    assert_eq!(report.copied, 1);
    let mut failed: Vec<_> = report.failures.iter().map(|f| f.path.as_str()).collect();
    failed.sort_unstable();
    assert_eq!(failed, ["/tree/pipe", "/tree/taken", "/tree/taken/inside"]);
    let taken = fs::read(Path::new(&root).join("tree/taken"));
    assert_eq!(taken.expect("read"), b"a file");
}

#[test]
fn windows_names() {
    for name in [
        "",
        ".",
        "..",
        "../x",
        "a/b",
        r"..\bad",
        r"C:\evil",
        "C:evil",
        "a\0b",
        "a\nb",
        "CON",
        "con.txt",
        "NUL",
        "nul .txt",
        "COM1",
        "com¹.log",
        "LPT9",
        "CONIN$",
        "a:stream",
        "a::$DATA",
        "x.",
        "x ",
        "...",
        "a*",
        "a?",
    ] {
        assert!(check_windows_name(name).is_err(), "{name:?}");
    }
    for name in ["a..b", ".bashrc", "COM", "COM12", "console", "ü ğ", "a b.c"] {
        assert!(check_windows_name(name).is_ok(), "{name:?}");
    }
    assert_eq!(numbered("a.tar.gz", 2), "a.tar (2).gz");
    assert_eq!(numbered(".bashrc", 3), ".bashrc (3)");
}

#[tokio::test]
async fn hostile_names_stay_inside_the_target() {
    let (_guard, root) = temporary_directory();
    let target = Path::new(&root).join("target");
    fs::create_dir(&target).expect("directory");
    let target = native(&target).expect("path");
    let server = Server::new();
    let remote = server.connect(NO_DELAY).await;
    server.add_directory("/tree");
    let bad_names: &[&str] = if cfg!(windows) {
        &[
            "../out", "/out", "a/b", "a\0", r"..\out", r"C:\out", "C:out", "NUL", "x:y", "x.",
        ]
    } else {
        &["../out", "/out", "a/b", "a\0"]
    };
    for name in bad_names {
        server.state().bad_name = Some(name.as_bytes().to_vec());
        let report = transfer(&remote, "/tree", &Place::local(), &target)
            .copy(always(Policy::Overwrite))
            .await
            .expect("copy");
        assert_eq!(report.failures.len(), 1, "{name}: {report:?}");
        assert_eq!(report.failures[0].error, Error::InvalidName, "{name}");
    }
    assert_eq!(fs::read_dir(&root).expect("list").count(), 1);
    let inside = Path::new(&target).join("tree");
    assert!(!inside.exists() || fs::read_dir(inside).expect("list").count() == 0);

    // One name in an old encoding must not hide the others.
    server.state().bad_name = Some(b"caf\xe9".to_vec());
    let entries = remote.list("/tree").await.expect("list");
    assert_eq!(entries[0].name, "caf\u{fffd}");
    assert_eq!(remote.stat("/tree/caf\u{fffd}").await, Err(Error::Missing));
}

#[tokio::test]
async fn links_are_never_followed_in_trees() {
    let (_guard, root) = temporary_directory();
    let local = Place::local();
    let outside = local.join(&root, "outside").expect("join");
    let target = local.join(&root, "target").expect("join");
    let tree = local.join(&target, "tree").expect("join");
    let link = local.join(&tree, "link").expect("join");
    fs::create_dir(&outside).expect("directory");
    fs::create_dir_all(&tree).expect("directory");
    fs::write(Path::new(&outside).join("keep"), b"mine").expect("write");
    link_directory(&outside, &link);

    let server = Server::new();
    let remote = server.connect(NO_DELAY).await;
    server.add_directory("/tree");
    server.add_directory("/tree/link");
    server.add_file("/tree/link/keep", b"evil");
    server.add_file("/tree/link/new", b"evil");

    // The server sends a directory where the target has a link.
    let report = transfer(&remote, "/tree", &local, &target)
        .copy(always(Policy::Overwrite))
        .await
        .expect("copy");
    assert_eq!((report.copied, report.failures.len()), (0, 3));
    let keep = Path::new(&outside).join("keep");
    assert_eq!(fs::read(&keep).expect("read"), b"mine");
    assert_eq!(fs::read_dir(&outside).expect("list").count(), 1);

    let entries = local.list(&tree).await.expect("list");
    assert_eq!(entries[0].metadata.kind, Kind::Symlink);
    assert_eq!(entries[0].metadata.target, Some(Kind::Directory));

    // A link inside the source is reported, not copied.
    server.add_directory("/up");
    let report = transfer(&local, &tree, &remote, "/up")
        .copy(unexpected)
        .await
        .expect("copy");
    assert_eq!((report.copied, report.failures.len()), (0, 1));
    assert!(server.node("/up/tree/link").is_none());

    local.delete(&link).await.expect("delete link");
    link_directory(&outside, &link);
    local.delete(&target).await.expect("delete tree");
    assert!(!Path::new(&target).exists());
    assert_eq!(fs::read(&keep).expect("read"), b"mine");

    server.add_directory("/outside");
    server.add_file("/outside/keep", b"mine");
    server.add("/tree/link/out", LINK | 0o777, b"/outside");
    let info = remote.stat("/tree/link/out").await.expect("stat");
    assert_eq!(
        (info.kind, info.target),
        (Kind::Symlink, Some(Kind::Directory))
    );
    remote.delete("/tree").await.expect("delete");
    assert!(server.node("/tree").is_none());
    assert!(server.node("/outside/keep").is_some());
    // A picked link is an explicit choice, so its target is copied.
    server.add("/current", LINK | 0o777, b"/outside/keep");
    copy_all(&remote, "/current", &local, &root).await;
    let current = fs::read(Path::new(&root).join("current"));
    assert_eq!(current.expect("read"), b"mine");
}

async fn check_basic_operations(place: &Place, root: &str) {
    let path = |name| place.join(root, name).expect("join");
    let (file, other, directory) = (path("file"), path("other"), path("directory"));
    place.create_directory(&directory).await.expect("create");
    place.create_file(&file).await.expect("create");
    assert_eq!(place.create_directory(&file).await, Err(Error::Exists));
    assert_eq!(place.create_file(&file).await, Err(Error::Exists));
    assert_eq!(place.stat(&other).await, Err(Error::Missing));

    let text = pattern(100_000);
    let write = place.write_small(&file, text.clone(), EDIT_LIMIT).await;
    write.expect("write");
    place
        .write_small(&other, vec![1], 1)
        .await
        .expect("new file");
    let info = place.stat(&file).await.expect("stat");
    assert_eq!((info.kind, info.size), (Kind::File, Some(100_000)));
    assert_eq!(place.read_small(&file, EDIT_LIMIT).await, Ok(text));
    assert_eq!(place.read_small(&file, 99_999).await, Err(Error::Limit));
    let write = place.write_small(&file, vec![0; 11], 10).await;
    assert_eq!(write, Err(Error::Limit));
    let read = place.read_small(&directory, 10).await;
    assert_eq!(read, Err(Error::WrongKind));

    assert_eq!(place.rename(&file, &other).await, Err(Error::Exists));
    assert_eq!(place.read_small(&other, 1).await, Ok(vec![1]));
    let moved = place.join(&directory, "moved").expect("join");
    place.rename(&file, &moved).await.expect("rename");
    let mut entries = place.list(root).await.expect("list");
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<_> = entries.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, ["directory", "other"]);
    assert_eq!(entries[0].metadata.kind, Kind::Directory);
    place.delete(&directory).await.expect("delete");
    place.delete(&other).await.expect("delete");
    assert_eq!(place.list(root).await, Ok(Vec::new()));
    assert_eq!(place.delete(&other).await, Err(Error::Missing));
}

/// The app does not run tokio on its threads.
#[test]
fn local_operations_work_on_any_executor() {
    futures_lite::future::block_on(async {
        let (_guard, root) = temporary_directory();
        let local = Place::local();
        check_basic_operations(&local, &root).await;
        assert!(Path::new(&local.home().await.expect("home")).is_absolute());

        let lower = local.join(&root, "name").expect("join");
        let upper = local.join(&root, "NAME").expect("join");
        local.create_file(&lower).await.expect("create");
        local.rename(&lower, &upper).await.expect("change case");
        let entries = local.list(&root).await.expect("list");
        assert_eq!(entries[0].name, "NAME");
        let mode = local.set_permissions(&upper, 0o600).await;
        assert_eq!(mode.is_ok(), cfg!(unix));

        let target = local.join(&root, "target").expect("join");
        local.create_directory(&target).await.expect("create");
        copy_all(&local, &upper, &local, &target).await;
    });
}

#[tokio::test]
async fn remote_operations() {
    for plain_v3 in [false, true] {
        let server = Server::new();
        server.state().plain_v3 = plain_v3;
        let remote = server.connect(NO_DELAY).await;
        assert_eq!(remote.home().await.as_deref(), Ok("/"));
        check_basic_operations(&remote, "/").await;

        server.add("/config", FILE | 0o600, b"old");
        server.add("/link", LINK | 0o777, b"/config");
        assert_eq!(remote.read_small("/link", 10).await, Ok(b"old".to_vec()));
        let write = remote.write_small("/link", b"new".to_vec(), 10).await;
        write.expect("write through link");
        assert_eq!(server.node("/link").expect("link").data, b"/config");
        let config = server.node("/config").expect("config");
        assert_eq!((config.mode, &config.data[..]), (FILE | 0o600, &b"new"[..]));
        let mode = remote.set_permissions("/config", 0o644).await;
        mode.expect("permissions");
        assert_eq!(server.node("/config").expect("config").mode, FILE | 0o644);
        let mode = remote.set_permissions("/link", 0o644).await;
        assert_eq!(mode, Err(Error::WrongKind));
        all_handles_closed(&server).await;
    }
}

#[tokio::test]
async fn lying_servers_cause_errors() {
    let (_guard, root) = temporary_directory();
    let local = Place::local();
    let copy = async |fault: Fault| {
        let server = Server::new();
        server.add_file("/file", &pattern(100_000));
        let remote = server.connect(NO_DELAY).await;
        server.state().fault = fault;
        transfer(&remote, "/file", &local, &root)
            .copy(unexpected)
            .await
    };
    for (fault, expected) in [
        (Fault::Size(1), Error::Changed),
        (Fault::Size(-1), Error::Changed),
        (Fault::Size(i64::MAX), Error::Changed),
        (Fault::LongData, Error::Protocol),
    ] {
        let report = copy(fault).await.expect("report");
        assert_eq!(report.failures[0].error, expected, "{fault:?}");
    }
    for fault in [Fault::WrongId, Fault::HugePacket] {
        let error = copy(fault).await.expect_err("session ends");
        assert_eq!(error, Error::Disconnected, "{fault:?}");
    }
    let error = copy(Fault::CutPacket).await.expect_err("invalid reply");
    assert_eq!(error, Error::Protocol);
    assert_eq!(fs::read_dir(&root).expect("list").count(), 0);

    // Short reads are allowed.
    let report = copy(Fault::ShortData(1000)).await.expect("report");
    assert_eq!(report.copied, 1);
    let file = Path::new(&root).join("file");
    assert!(fs::read(file).expect("read") == pattern(100_000));

    let server = Server::new();
    let remote = server.connect(NO_DELAY).await;
    server.state().fault = Fault::EndlessDirectory;
    assert_eq!(remote.list("/").await, Err(Error::Limit));

    let error = remote.create_file("/no/parent").await.expect_err("missing");
    assert!(!format!("{error} {error:?}").contains("secret"));

    for greeting in [&[0, 0, 0, 0][..], &[255; 4], &[0, 0, 0, 5, 2, 0, 0, 0, 9]] {
        let (stream, mut peer) = tokio::io::duplex(64);
        peer.write_all(greeting).await.expect("greeting");
        let client = sftp::Client::connect(stream).await;
        assert!(matches!(client, Err(Error::Protocol)));
    }
}
