//! The sync server as a program: one process, one data directory.
mod settings;
mod tls;

use std::{
    fs::File,
    io::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, bail, ensure};
use termirust_sync_protocol::{Endpoint, Id, signin::Setup};
use termirust_sync_server::{Relay, http};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::{
    settings::{Settings, Tls},
    tls::{Certificate, Door, UseKey},
};

const HELP: &str = "\
The sync server of termirust.

Usage: termirust-sync [--config FILE] COMMAND

  serve              Answer the devices until it is stopped
  enroll             Print a setup code for one new account. It works for 15 minutes
  accounts           List the accounts
  disable ACCOUNT    Lock an account out and keep its data
  enable ACCOUNT     Let it in again
  admin ACCOUNT      Let an account manage the others on the page of the server
  admin ACCOUNT --off
                     Take that back
  delete ACCOUNT --yes
                     Delete an account and its data for good
  endpoint           Print the code that tells devices the address and key of this server
  endpoint --apply   Take a new origin or tls mode from the configuration first
  endpoint --new-key Replace the key, for example after it was stolen
  backup DIRECTORY   Write a copy into a new directory. Works while the server runs
  backup DIRECTORY --replace
                     The same, in place of an older copy
  health             Succeed if the server accepts connections

Every setting can also come from the environment, such as TERMIRUST_SYNC_ORIGIN.";

fn main() -> Result<()> {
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
        [] => bail!("no command\n\n{HELP}"),
        _ => (),
    }
    let settings = Settings::load(file)?;
    match args[..] {
        ["serve"] => serve(&settings),
        ["enroll"] => {
            let mut relay = open(&settings)?.relay;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let code = relay.create_enrollment(i64::try_from(now)?)?;
            print_code(code.encode()?.as_str())
        }
        ["endpoint"] => print_code(open(&settings)?.relay.config()?.encode()?.as_str()),
        ["endpoint", "--apply"] => change_endpoint(&settings, false),
        ["endpoint", "--new-key"] => change_endpoint(&settings, true),
        ["accounts"] => {
            for account in reopen(&settings)?.accounts()? {
                let bytes = u64::from(account.history)
                    + u64::from(account.snapshot)
                    + u64::from(account.journal);
                let state = if account.disabled {
                    "disabled"
                } else {
                    "enabled"
                };
                let size = bytes.div_ceil(1024);
                let user = account.name.as_deref().unwrap_or("-");
                let admin = if account.is_admin { " admin" } else { "" };
                println!("{} {state} {size} KiB {user}{admin}", name(account.id));
            }
            Ok(())
        }
        ["disable", account] => Ok(reopen(&settings)?.disable(id(account)?)?),
        ["enable", account] => Ok(reopen(&settings)?.enable(id(account)?)?),
        ["admin", account] => Ok(reopen(&settings)?.set_admin(id(account)?, true)?),
        ["admin", account, "--off"] => Ok(reopen(&settings)?.set_admin(id(account)?, false)?),
        ["delete", account, "--yes"] => Ok(reopen(&settings)?.delete(id(account)?)?),
        ["delete", _] => bail!("add --yes to delete the account and its data for good"),
        ["backup", directory] => backup(&settings, Path::new(directory), false),
        ["backup", directory, "--replace"] => backup(&settings, Path::new(directory), true),
        ["health"] => health(settings.listen),
        _ => bail!("unknown command\n\n{HELP}"),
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
    let number = number.filter(|_| text.len() == 32);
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

/// Kept apart from the database. Whoever has both can try passwords as fast as they like.
const SIGN_IN_KEY: &str = "sign-in.key";

/// Creates the key when it is missing. The caller holds the lock of the directory.
fn sign_in(settings: &Settings, relay: &Relay) -> Result<Setup> {
    let path = settings.data.join(SIGN_IN_KEY);
    let at = || path.display().to_string();
    if path.try_exists().with_context(at)? {
        let bytes = Zeroizing::new(std::fs::read(&path).with_context(at)?);
        return Setup::decode(&bytes).with_context(|| format!("{} is damaged", at()));
    }
    if relay.has_signins()? {
        eprintln!(
            "{} is missing, so nobody can sign in with their password. Restore it from a \
             backup, or set the passwords again on a connected computer.",
            at()
        );
    }
    let setup = Setup::generate()?;
    tls::write_secret(&path, &setup.encode())?;
    Ok(setup)
}

fn reopen(settings: &Settings) -> Result<Relay> {
    let path = database(settings);
    Relay::reopen(&path).with_context(|| format!("cannot open {}", path.display()))
}

/// Only one command at a time creates, changes or copies the key and the database.
fn lock(settings: &Settings) -> Result<File> {
    let path = settings.data.join("lock");
    let at = || format!("cannot lock {}", path.display());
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
        .with_context(|| format!("cannot create {}", data.display()))?;
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&data.metadata()?.permissions()) & 0o077 != 0 {
        eprintln!("Other users can read {}. Better: chmod 700", data.display());
    }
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
    let relay = Relay::open(&path, endpoint.clone())
        .with_context(|| format!("cannot open {}", path.display()))?;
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
        eprintln!("Nothing changed: this is still {}", settings.origin);
    } else {
        config = opened.relay.change_endpoint(opened.endpoint)?;
        eprintln!("Restart the server, then enter this code on every device.");
    }
    print_code(config.encode()?.as_str())
}

fn serve(settings: &Settings) -> Result<()> {
    let opened = open(settings)?;
    let setup = sign_in(settings, &opened.relay)?;
    let certificate = opened.certificate.clone();
    drop(opened);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("cannot listen on {}", settings.listen))?;
        println!("Listening on {} for {}", settings.listen, settings.origin);
        tokio::select! {
            result = run(settings, listener, certificate, setup) => result,
            result = stopped() => result,
        }
    });
    // Whatever is being written is either complete or undone.
    runtime.shutdown_timeout(Duration::from_secs(10));
    println!("Stopped");
    result
}

async fn run(
    settings: &Settings,
    listener: TcpListener,
    certificate: Option<Certificate>,
    setup: Setup,
) -> Result<()> {
    if let Some(certificate) = &certificate {
        tokio::spawn(certificate.clone().keep_fresh());
    }
    let mut options = http::Options {
        signin: Some(Arc::new(setup)),
        ..http::Options::default()
    };
    if let Tls::Proxy { peers, header } = &settings.tls {
        options.proxy = Some((peers.clone(), header.clone()));
    }
    let peers = options.proxy.iter().flat_map(|(peers, _)| peers.clone());
    let door = Door::new(listener, certificate, peers.collect())?;
    Ok(http::serve(door, database(settings), settings.accounts, options).await?)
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
fn backup(settings: &Settings, to: &Path, replace: bool) -> Result<()> {
    // Not the text as it is: with a slash at the end, the draft would be inside the old copy.
    let name = to.file_name().context("the directory needs a name")?;
    // Names that nobody else uses: a folder that is only called like them stays.
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let beside = |end: &str| {
        let mut name = name.to_owned();
        name.push(format!(".{end}-{now}"));
        to.with_file_name(name)
    };
    let (draft, old) = (beside("new"), beside("old"));
    let to = &to.with_file_name(name);
    let _lock = lock(settings)?;
    let relay = reopen(settings)?;
    let at = || format!("cannot write to {}", to.display());
    let is_old = to.try_exists().with_context(at)?;
    if is_old {
        ensure!(replace, "{} exists, add --replace", to.display());
        let data = settings.data.canonicalize()?;
        ensure!(
            to.join("relay.db").try_exists()? && !data.starts_with(to.canonicalize()?),
            "{} is not an older backup",
            to.display()
        );
    }
    private_directory().create(&draft).with_context(at)?;
    if let Err(err) = copy(settings, &relay, &draft) {
        let _ = std::fs::remove_dir_all(&draft);
        return Err(err.context(at()));
    }
    if !is_old {
        return std::fs::rename(&draft, to).with_context(at);
    }
    // There is a complete copy at any time.
    std::fs::rename(to, &old).with_context(at)?;
    if let Err(err) = std::fs::rename(&draft, to) {
        std::fs::rename(&old, to)
            .with_context(|| format!("the older copy is now {}", old.display()))?;
        return Err(err).with_context(at);
    }
    std::fs::remove_dir_all(&old).with_context(at)
}

/// Everything that another server needs. Without the key that the devices know, the copy
/// would be useless, and could replace one that still has it.
fn copy(settings: &Settings, relay: &Relay, to: &Path) -> Result<()> {
    let has_signins = relay.backup(to.join("relay.db"))?;
    let key = settings.data.join(tls::KEY);
    let copied = to.join(tls::KEY);
    if key.try_exists()? {
        std::fs::copy(&key, &copied)?;
    }
    let sign_in = settings.data.join(SIGN_IN_KEY);
    if sign_in.try_exists()? {
        let copied = to.join(SIGN_IN_KEY);
        std::fs::copy(&sign_in, &copied)?;
        let bytes = Zeroizing::new(std::fs::read(&copied)?);
        Setup::decode(&bytes).with_context(|| format!("{} is damaged", sign_in.display()))?;
        eprintln!("Better keep {SIGN_IN_KEY} apart from relay.db, see the guide.");
    } else {
        ensure!(
            !has_signins,
            "{} is missing, and the passwords are of no use without it",
            sign_in.display()
        );
    }
    // The copy is checked and not the original, which could change in between.
    let known = relay.config()?.endpoint.fingerprint;
    ensure!(
        known == [0; 32] || copied.try_exists()? && tls::fingerprint(&copied)? == known,
        "{} is not the key that the devices know",
        key.display()
    );
    Ok(())
}

fn health(listen: SocketAddr) -> Result<()> {
    let ip = match listen.ip() {
        ip if !ip.is_unspecified() => ip,
        IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
    };
    let address = SocketAddr::new(ip, listen.port());
    TcpStream::connect_timeout(&address, Duration::from_secs(3)).context("nobody answers")?;
    Ok(())
}
