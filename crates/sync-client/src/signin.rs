//! Sign-in with a password on a new computer, and what makes a good password.
use termirust_sync_protocol::relay::{MAX_CONTROL, Upload};
use termirust_sync_protocol::signin::messages::{decode_login_answer, encode_login};
use termirust_sync_protocol::signin::{Attempt, Locker, MAX_ANSWER, Password, UserName};
use termirust_sync_protocol::{
    Action, Bundle, Endpoint, Error as Content, Keys, MAX_DEVICES, Pin, Secret,
};
use termirust_vault::Vault;
use zeroize::Zeroizing;

use crate::account::{Account, Guest, StoredKeys};
use crate::join::{NewDeviceKeys, enter, open};
use crate::merge::outer;
use crate::remote::{Ask, Remote, Transport, hex, old_server, request};
use crate::{Error, Result};

/// The English list of BIP 39, 2048 words of up to eight letters.
const WORDS: &str = include_str!("signin/words.txt");
const GUESSES: u64 = 1_000_000_000_000;

/// Seven words, which are 77 random bits.
pub fn generate_password() -> Result<Zeroizing<String>> {
    let words: Vec<&str> = WORDS.lines().collect();
    let random = Secret::generate()?;
    // Never grows, because that would leave parts behind in memory.
    let mut password = Zeroizing::new(String::with_capacity(7 * 9));
    for pair in random.0.as_chunks::<2>().0.iter().take(7) {
        let number = usize::from(u16::from_be_bytes(*pair));
        if !password.is_empty() {
            password.push(' ');
        }
        password.push_str(words[number % words.len()]);
    }
    Ok(password)
}

/// Whoever has the data of the server can guess as often as they like, so only a password
/// that is hard to guess is worth anything. `origin` is the address of the server.
pub fn check_password(name: &str, origin: &str, password: &str) -> Result<()> {
    let name = UserName::new(name).map_err(|_| Error::BadName)?;
    strong(&name, origin, password).map(|_| ())
}

pub(crate) fn strong(name: &UserName, origin: &str, password: &str) -> Result<Password> {
    let password = Password::new(password).map_err(|_| Error::WeakPassword)?;
    let parts = origin.split(|c: char| !c.is_ascii_alphanumeric());
    let mut known: Vec<&str> = parts.filter(|part| !part.is_empty()).collect();
    known.extend([name.as_str(), origin, "termirust"]);
    match zxcvbn::zxcvbn(password.as_str(), &known).guesses() >= GUESSES {
        true => Ok(password),
        false => Err(Error::WeakPassword),
    }
}

/// People leave out what is always the same.
fn origin(address: &str) -> Result<String> {
    let address = address.trim().to_ascii_lowercase();
    let host = address.strip_prefix("https://").unwrap_or(&address);
    let host = host.strip_suffix('/').unwrap_or(host);
    let host = host.strip_suffix(":443").unwrap_or(host);
    let origin = format!("https://{host}");
    // Checks the form.
    let endpoint = Endpoint::new(&origin, [0; 32]).map_err(|_| Error::BadAddress)?;
    Ok(endpoint.origin().to_owned())
}

/// Shows the password to the server without telling it, and opens the locker.
pub(crate) fn prove(
    vault: &Vault,
    transport: &mut dyn Transport,
    name: &UserName,
    password: &Password,
) -> Result<(Endpoint, Locker)> {
    let mut post = |path: &str, body: &[u8], limit| {
        let ask = Ask {
            post: true,
            path,
            token: None,
            body,
            limit,
        };
        request(vault, &mut *transport, ask)
    };
    let (attempt, begin) = Attempt::start(name, password)?;
    let answer = post("/v1/signin", &encode_login(name, &begin)?, MAX_CONTROL);
    let answer = answer.map_err(old_server)?;
    let (login, response) = decode_login_answer(&answer)?;
    let (proven, proof) = attempt.finish(response).map_err(|err| match err {
        Content::Forbidden => Error::WrongPassword,
        err => err.into(),
    })?;
    let answer = post(&format!("/v1/signin/{}", hex(&login)), &proof, MAX_ANSWER)?;
    Ok(proven.open(&answer)?)
}

/// A new computer that has opened the locker with the password, but is not yet a device.
pub struct SignIn {
    endpoint: Endpoint,
    locker: Locker,
    is_elsewhere: bool,
}

impl SignIn {
    /// `address` is what the user knows, such as `sync.example.org:8443`.
    pub fn open(
        vault: &Vault,
        transport: &mut dyn Transport,
        address: &str,
        name: &str,
        password: &str,
    ) -> Result<Self> {
        let origin = origin(address)?;
        let name = UserName::new(name).map_err(|_| Error::BadName)?;
        // No password that could be right is refused here.
        let password = Password::new(password).map_err(|_| Error::WrongPassword)?;
        transport.meet(&origin)?;
        let (endpoint, locker) = prove(vault, transport, &name, &password)?;
        Ok(Self {
            is_elsewhere: endpoint.origin() != origin,
            endpoint,
            locker,
        })
    }

    /// Where the server says it is.
    pub fn origin(&self) -> &str {
        self.endpoint.origin()
    }

    /// Whether that is not what the user typed. Then the user has to agree first.
    pub fn is_elsewhere(&self) -> bool {
        self.is_elsewhere
    }

    fn device(&self) -> Result<Keys> {
        let Locker {
            device,
            signing,
            wrapping,
            ..
        } = &self.locker;
        Ok(Keys::device(*device, signing, wrapping)?)
    }

    /// The keys from an earlier try, unless they were in the account and had to go.
    fn keys(&self, vault: &Vault, is_retired: impl Fn(&Guest) -> bool) -> Result<NewDeviceKeys> {
        let genesis = self.locker.genesis;
        vault.try_write(|w| {
            let guest = Guest::load(w)?.filter(|guest| guest.genesis == genesis);
            if let Some(guest) = guest.filter(|guest| !is_retired(guest)) {
                return guest.keys.read();
            }
            let device = NewDeviceKeys::generate()?;
            let keys = StoredKeys::new(&device);
            Guest { genesis, keys }.save(w)?;
            Ok(device)
        })
    }

    /// Makes this computer a device of the account and takes everything over. Can be repeated
    /// after any failure, also with the password entered again.
    pub fn finish(&self, vault: &Vault, transport: &mut dyn Transport) -> Result<()> {
        let result = self.add(vault, transport);
        result.map_err(|err| match err {
            // The server knew the password, so its device was there a moment ago.
            Error::Removed => Error::WrongPassword,
            err => err,
        })
    }

    fn add(&self, vault: &Vault, transport: &mut dyn Transport) -> Result<()> {
        let genesis = self.locker.genesis;
        let signin = self.device()?;
        let mut remote = Remote {
            vault,
            transport,
            context: self.locker.context,
            endpoint: self.endpoint.clone(),
            token: None,
            until: None,
        };
        remote.connect()?;
        let known = vault.try_write(Account::load)?;
        let known = known.filter(|account| account.context() == self.locker.context);
        let mut seen: Vec<Pin> = vec![self.locker.pin];
        seen.extend(known.map(|account| account.newest));
        for _ in 0..5 {
            let (mut chain, taken) = open(&mut remote, &signin, genesis, &seen)?;
            if let Some(err) = taken.stopped {
                return Err(err);
            }
            seen.push(chain.pin());
            let roster = chain.roster().ok_or(Error::Rollback)?;
            let retired = |guest: &Guest| {
                let mut retired = roster.retired_ids.iter();
                retired.any(|id| outer(*id) == guest.keys.id())
            };
            let device = self.keys(vault, retired)?;
            let bundle = device.keys()?.bundle();
            let mut devices = roster.devices.clone();
            if devices.contains(&bundle) {
                // An earlier request did arrive. Only the answer was lost.
                remote.token = None;
                return enter(&mut remote, device, genesis, chain.pin());
            }
            if taken.broken.is_some() {
                return Err(Error::Paused);
            }
            if devices.len() >= MAX_DEVICES {
                return Err(Error::NoRoom);
            }
            devices.push(bundle);
            devices.sort_by_key(Bundle::id);
            let (recovery, content) = (roster.recovery, taken.state.encode()?);
            let proposal =
                chain.propose_manifest(Action::Add, &signin, recovery, &devices, &content)?;
            let upload = Upload {
                header: &proposal.header,
                blob: &proposal.blob,
            };
            let pin = match remote.submit(&signin, true, upload) {
                Err(Error::Refused(409)) => continue,
                Err(Error::Refused(507)) => return Err(Error::Full),
                result => result?,
            };
            chain.verify_manifest(upload.header)?;
            if pin != chain.pin() {
                return Err(Error::Rollback);
            }
            remote.token = None;
            // Reads all of it again, as the device that it is from now on.
            return enter(&mut remote, device, genesis, pin);
        }
        Err(Error::Busy { wait: 5 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_completed_but_not_changed() {
        for (typed, full) in [
            ("sync.example.org", "https://sync.example.org"),
            (
                " https://Sync.Example.org:8443/ ",
                "https://sync.example.org:8443",
            ),
            ("192.0.2.1:3423", "https://192.0.2.1:3423"),
            ("sync.example.org:443", "https://sync.example.org"),
        ] {
            assert_eq!(origin(typed).expect("an address"), full);
        }
        for typed in [
            "",
            "http://sync.example.org",
            "a/b",
            "a b",
            "user@host",
            "ftp://a",
        ] {
            assert!(matches!(origin(typed), Err(Error::BadAddress)), "{typed}");
        }
    }

    #[test]
    fn only_passwords_that_are_hard_to_guess_are_good() {
        let check = |password: &str| check_password("ferit", "https://sync.example.org", password);
        for _ in 0..20 {
            let password = generate_password().expect("random");
            assert_eq!(password.split(' ').count(), 7);
            check(&password).expect("strong");
        }
        assert_eq!(WORDS.lines().count(), 2048);
        for weak in [
            "short",
            "password1234",
            "aaaaaaaaaaaaaaaaaaaa",
            "feritferitferit",
        ] {
            assert!(matches!(check(weak), Err(Error::WeakPassword)), "{weak}");
        }
        assert!(matches!(
            check("sync.example.org"),
            Err(Error::WeakPassword)
        ));
        let named = check_password("a b", "https://sync.example.org", "x");
        assert!(matches!(named, Err(Error::BadName)));
    }
}
