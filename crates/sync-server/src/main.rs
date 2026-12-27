//! The sync server as a program: one process, one data directory.
mod health;

use std::{
    fs::File,
    io::Write as _,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, bail, ensure};
use termirust_sync_protocol::{Endpoint, Id};
use termirust_sync_server::Relay;
use tokio::net::TcpListener;

use termirust_sync_server::{
    settings::{Settings, Tls},
    tls::{self, Certificate, UseKey},
};

const HELP: &str = "\
The sync server of termirust.

Usage: termirust-sync [--config FILE] [COMMAND]

  serve              Answer the devices until stopped (default)
  enroll             Print a setup code for one new account. It works for 15 minutes
  accounts           List the accounts
  disable ACCOUNT    Lock an account out and keep its data
  enable ACCOUNT     Let it in again
  delete ACCOUNT [--yes]
                     Delete an account and its data for good
  endpoint           Print the code that tells devices the address and key of this server
  endpoint --apply   Take a new origin or tls mode from the configuration first
  endpoint --new-key Replace the key, for example after it was stolen
  backup FILE        Write an online SQLite backup to a new file
  backup DIRECTORY --replace
                     Create or replace a directory with the database and server key
  health             Check for an HTTP response on the listener

Every setting can also come from the environment, such as TERMIRUST_SYNC_ORIGIN.";

fn main() -> std::process::ExitCode {
    match command() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn command() -> Result<()> {
    tls::provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("cannot install the TLS provider"))?;
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut args: Vec<_> = args.iter().map(String::as_str).collect();
    let mut file = None;
    if let ["--config", path, ..] = args[..] {
        file = Some(PathBuf::from(path));
        args.drain(..2);
    }
    match args[..] {
        ["help" | "--help" | "-h"] => {
            println!("{HELP}");
            return Ok(());
        }
        ["version" | "--version" | "-V"] => {
            println!("termirust-sync {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => (),
    }
    let settings = Settings::load(file)?;
    match args[..] {
        [] | ["serve"] => serve(&settings),
        ["enroll"] => {
            let mut relay = open(&settings)?.relay;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let code = relay.create_enrollment(i64::try_from(now)?)?;
            print_code(code.encode()?.as_str())?;
            eprintln!("Share this setup code privately. It expires in 15 minutes.");
            Ok(())
        }
        ["endpoint"] => print_code(open(&settings)?.relay.config()?.encode()?.as_str()),
        ["endpoint", "--apply"] => change_endpoint(&settings, false),
        ["endpoint", "--new-key"] => change_endpoint(&settings, true),
        ["accounts"] => {
            for account in reopen(&settings)?.accounts()? {
                let mib = (f64::from(account.history)
                    + f64::from(account.snapshot)
                    + f64::from(account.journal))
                    / 1_048_576.0;
                let state = if account.disabled {
                    "disabled"
                } else {
                    "enabled"
                };
                println!("{} {state} {mib:.3} MiB", name(account.id));
            }
            Ok(())
        }
        ["disable", account] => Ok(reopen(&settings)?.disable(id(account)?)?),
        ["enable", account] => Ok(reopen(&settings)?.enable(id(account)?)?),
        ["delete", account] | ["delete", account, "--yes"] => {
            let account_id = id(account)?;
            if args.len() == 2 {
                eprintln!("Type the account ID again to delete it permanently, or use --yes.");
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                ensure!(
                    input.trim_end_matches(['\r', '\n']) == account,
                    "deletion cancelled"
                );
            }
            Ok(reopen(&settings)?.delete(account_id)?)
        }
        ["backup", file] => {
            let _lock = lock(&settings)?;
            ensure!(!Path::new(file).try_exists()?, "backup file already exists");
            reopen(&settings)?
                .backup(file)
                .context("cannot create a new backup file")?;
            eprintln!("Back up the TLS key and configuration separately.");
            Ok(())
        }
        ["backup", directory, "--replace"] => {
            backup_directory(&settings, Path::new(directory))?;
            eprintln!("Keep the configuration and any external TLS files with the backup.");
            Ok(())
        }
        ["health"] => health::check(&settings),
        _ => bail!("unknown command or arguments, see termirust-sync --help"),
    }
}

fn print_code(code: &str) -> Result<()> {
    Ok(writeln!(std::io::stdout(), "{code}")?)
}

fn name(account: Id) -> String {
    account.bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn id(text: &str) -> Result<Id> {
    let number = u128::from_str_radix(text, 16).ok();
    let number = number.filter(|_| text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit()));
    let number = number.context("not an account, see \"termirust-sync accounts\"")?;
    Ok(Id::new(number.to_be_bytes())?)
}

/// For keys and hashes that other users of the computer must not read.
fn private_directory() -> std::fs::DirBuilder {
    #[cfg_attr(not(unix), expect(unused_mut))]
    let mut directory = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut directory, 0o700);
    directory
}

fn database(settings: &Settings) -> PathBuf {
    settings.data.join("relay.db")
}

fn reopen(settings: &Settings) -> Result<Relay> {
    let path = database(settings);
    Relay::reopen(&path).context("cannot open the relay database")
}

/// Only one command at a time creates, changes or copies the key and the database.
fn lock(settings: &Settings) -> Result<File> {
    let path = settings.data.join("lock");
    let at = || "cannot lock the data directory";
    let file = File::create(&path).with_context(at)?;
    file.lock().with_context(at)?;
    Ok(file)
}

struct Opened {
    relay: Relay,
    /// As configured. The devices may know another one.
    endpoint: Endpoint,
    certificate: Option<Certificate>,
    /// Until everything that belongs together is stored.
    _lock: File,
}

/// Creates what is missing.
fn create(settings: &Settings, new_key: bool) -> Result<Opened> {
    let data = &settings.data;
    private_directory()
        .recursive(true)
        .create(data)
        .context("cannot create the data directory")?;
    let lock = lock(settings)?;
    let path = database(settings);
    // A first start that was interrupted leaves an empty database behind.
    let is_new = !path.try_exists()? || Relay::is_empty(&path)?;
    let use_key = if new_key {
        ensure!(
            matches!(settings.tls, Tls::SelfSigned),
            "only a server with tls = \"self-signed\" has a key of its own"
        );
        UseKey::Replace
    } else if !is_new && reopen(settings)?.config()?.endpoint.fingerprint != [0; 32] {
        UseKey::Existing
    } else {
        UseKey::CreateMissing
    };
    let (endpoint, certificate) = tls::prepare(settings, use_key)?;
    let relay = Relay::open(&path, endpoint.clone()).context("cannot open the relay database")?;
    Ok(Opened {
        relay,
        endpoint,
        certificate,
        _lock: lock,
    })
}

fn open(settings: &Settings) -> Result<Opened> {
    let opened = create(settings, false)?;
    // Devices would refuse the server without a hint at the reason.
    ensure!(
        opened.relay.config()?.endpoint == opened.endpoint,
        "the devices know another address or key of this server. \
         Run \"termirust-sync endpoint --apply\" to change it"
    );
    Ok(opened)
}

fn change_endpoint(settings: &Settings, new_key: bool) -> Result<()> {
    let mut opened = create(settings, new_key)?;
    let mut config = opened.relay.config()?;
    if config.endpoint == opened.endpoint {
        eprintln!("The endpoint is unchanged.");
    } else {
        config = opened.relay.change_endpoint(opened.endpoint)?;
        eprintln!("Restart the server, then enter this code on every device.");
    }
    print_code(config.encode()?.as_str())
}

fn serve(settings: &Settings) -> Result<()> {
    let certificate = open(settings)?.certificate;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("cannot listen on {}", settings.listen))?;
        let mode = match settings.tls {
            Tls::Proxy { .. } => "proxy",
            Tls::SelfSigned => "self-signed",
            Tls::Files { .. } => "files",
        };
        println!("Listening on {} ({mode})", listener.local_addr()?);
        tokio::select! {
            result = tls::run(settings, listener, certificate) => result,
            result = stopped() => result,
        }
    });
    // Whatever is being written is either complete or undone.
    runtime.shutdown_timeout(Duration::from_secs(10));
    println!("Stopped");
    result
}

async fn stopped() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut ended = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = ended.recv() => (),
            result = tokio::signal::ctrl_c() => result?,
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

/// The copy can be used as the data directory of another server. It gets its name when it
/// is complete.
fn backup_directory(settings: &Settings, to: &Path) -> Result<()> {
    let name = to
        .file_name()
        .context("the backup directory needs a name")?;
    let to = to.with_file_name(name);
    let _lock = lock(settings)?;
    let relay = reopen(settings)?;
    let parent = to.parent().context("missing backup parent")?;
    let existing = to.try_exists()?;
    if existing {
        ensure!(
            !to.is_symlink()
                && to.join("relay.db").is_file()
                && !settings
                    .data
                    .canonicalize()?
                    .starts_with(to.canonicalize()?),
            "the destination must be an older backup"
        );
        for entry in std::fs::read_dir(&to)? {
            let entry = entry?;
            ensure!(
                entry.file_type()?.is_file()
                    && matches!(entry.file_name().to_str(), Some("relay.db" | tls::KEY)),
                "backup directory contains other files"
            );
        }
    }
    let draft = tempfile::Builder::new()
        .prefix(".sync-backup-")
        .tempdir_in(parent)?;
    #[cfg(unix)]
    std::fs::set_permissions(
        draft.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    relay.backup(draft.path().join("relay.db"))?;
    let key = settings.data.join(tls::KEY);
    if key.try_exists()? {
        std::fs::copy(key, draft.path().join(tls::KEY))?;
    }
    if !existing {
        return Ok(std::fs::rename(draft.path(), to)?);
    }
    let mut old = name.to_owned();
    old.push(".old");
    let old = to.with_file_name(old);
    ensure!(
        !old.try_exists()?,
        "move the previous .old backup before replacing this one"
    );
    std::fs::rename(&to, &old)?;
    if let Err(error) = std::fs::rename(draft.path(), &to) {
        std::fs::rename(&old, &to).context("restore the previous backup from .old")?;
        return Err(error.into());
    }
    std::fs::remove_dir_all(old)?;
    Ok(())
}
