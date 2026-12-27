//! The sync server as a program: one process, one data directory.
mod settings;
mod tls;

use std::{
    io::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, bail, ensure};
use termirust_sync_protocol::Id;
use termirust_sync_server::{Relay, http};
use tokio::net::TcpListener;

use crate::{
    settings::{Settings, Tls},
    tls::{Certificate, Door},
};

const HELP: &str = "\
The sync server of termirust.

Usage: termirust-sync [--config FILE] COMMAND

  serve              Answer the devices until it is stopped
  enroll             Print a setup code for one new account. It works for 15 minutes
  accounts           List the accounts
  disable ACCOUNT    Lock an account out and keep its data
  enable ACCOUNT     Let it in again
  delete ACCOUNT --yes
                     Delete an account and its data for good
  endpoint           Print the code that tells devices the address and key of this server
  endpoint --apply   Take a new origin or tls mode from the configuration first
  backup DIRECTORY   Write a copy into a new directory. Works while the server runs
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
            let (mut relay, _) = open(&settings)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let code = relay.create_enrollment(i64::try_from(now)?)?;
            print_code(code.encode()?.as_str())
        }
        ["endpoint"] => {
            let (relay, _) = open(&settings)?;
            print_code(relay.config()?.encode()?.as_str())
        }
        ["endpoint", "--apply"] => {
            let (code, changed) = apply(&settings)?;
            if changed {
                eprintln!("Restart the server, then enter this code on every device.");
            }
            print_code(&code)
        }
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
                println!("{} {state} {} KiB", name(account.id), bytes.div_ceil(1024));
            }
            Ok(())
        }
        ["disable", account] => Ok(reopen(&settings)?.disable(id(account)?)?),
        ["enable", account] => Ok(reopen(&settings)?.enable(id(account)?)?),
        ["delete", account, "--yes"] => Ok(reopen(&settings)?.delete(id(account)?)?),
        ["delete", _] => bail!("add --yes to delete the account and its data for good"),
        ["backup", directory] => backup(&settings, Path::new(directory)),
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

fn reopen(settings: &Settings) -> Result<Relay> {
    let path = database(settings);
    Relay::reopen(&path).with_context(|| format!("cannot open {}", path.display()))
}

/// Creates what is missing. The address may differ from the configured one.
fn create(settings: &Settings) -> Result<(Relay, Option<Certificate>, bool)> {
    let data = &settings.data;
    private_directory()
        .recursive(true)
        .create(data)
        .with_context(|| format!("cannot create {}", data.display()))?;
    let (endpoint, certificate) = tls::prepare(settings)?;
    let path = database(settings);
    let relay = Relay::open(&path, endpoint.clone())
        .with_context(|| format!("cannot open {}", path.display()))?;
    let is_current = relay.config()?.endpoint == endpoint;
    Ok((relay, certificate, is_current))
}

fn open(settings: &Settings) -> Result<(Relay, Option<Certificate>)> {
    let (relay, certificate, is_current) = create(settings)?;
    // Devices would refuse the server without a hint at the reason.
    ensure!(
        is_current,
        "the devices know another address or key of this server. \
         Run \"termirust-sync endpoint --apply\" to change it"
    );
    Ok((relay, certificate))
}

fn apply(settings: &Settings) -> Result<(String, bool)> {
    let (mut relay, _, is_current) = create(settings)?;
    if !is_current {
        relay.change_endpoint(tls::prepare(settings)?.0)?;
    }
    let code = relay.config()?.encode()?.as_str().to_owned();
    Ok((code, !is_current))
}

fn serve(settings: &Settings) -> Result<()> {
    let (relay, certificate) = open(settings)?;
    drop(relay);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("cannot listen on {}", settings.listen))?;
        println!("Listening on {} for {}", settings.listen, settings.origin);
        tokio::select! {
            result = run(settings, listener, certificate) => result,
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
) -> Result<()> {
    if let Some(certificate) = &certificate {
        tokio::spawn(certificate.clone().keep_fresh());
    }
    let mut options = http::Options::default();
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

/// The copy can be used as the data directory of another server.
fn backup(settings: &Settings, to: &Path) -> Result<()> {
    let relay = reopen(settings)?;
    let at = || format!("cannot write to {}", to.display());
    // Fails when it exists, so an older backup is never damaged.
    private_directory().create(to).with_context(at)?;
    relay.backup(to.join("relay.db")).with_context(at)?;
    let key = settings.data.join(tls::KEY);
    if key.try_exists()? {
        std::fs::copy(key, to.join(tls::KEY)).with_context(at)?;
    }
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
