//! The ways into an account: a new one, another device, or the recovery code.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use termirust_sync_protocol::pairing::{History, NewDevice};
use termirust_sync_protocol::records::{Kind, State};
use termirust_sync_protocol::relay::{self, Object, Upload};
use termirust_sync_protocol::{
    Action, Chain, Code, Context, Endpoint, EndpointChange, EpochKey, Error as Content, Hash, Id,
    Invitation, Keys, Pin, RecoveryCode, Secret, SetupCode, hash,
};
use termirust_vault::Vault;
use zeroize::Zeroizing;

use crate::account::{Account, Outbox, Rescue, Wishes, load_links, save_links};
use crate::merge::{Preference, outer};
use crate::remote::{Remote, Transport};
use crate::scope::{Scope, delete_sync};
use crate::walk::{Fault, Known, Taken, Walk};
use crate::{Error, Links, Result};

/// The part of the user while two computers are connected.
pub trait Compare {
    /// The code to enter on the other computer. Only the inviting side gets it.
    fn show_invitation(&mut self, code: &str);
    /// Whether the user sees the same digits on the other computer. After `left` the answer
    /// does not count any more.
    fn matches(&mut self, digits: &str, left: Duration) -> bool;
    /// Waits about five seconds. `false` when the user gave up.
    fn wait(&mut self) -> bool;
}

/// People may break the lines of a code or type spaces between its parts.
pub(crate) fn compact(code: &str) -> Zeroizing<String> {
    // Never grows, because that would leave parts behind in memory.
    let mut compact = Zeroizing::new(String::with_capacity(code.len()));
    for c in code.chars().filter(|c| !c.is_whitespace()) {
        compact.push(c);
    }
    compact
}

/// The server keeps a mailbox for as long as this.
const LONGEST: Duration = Duration::from_secs(300);

/// Connecting two computers, from the first step to the last.
pub(crate) struct Attempt(Instant);

impl Attempt {
    pub fn start(vault: &Vault) -> Result<Self> {
        note_attempt(vault)?;
        Ok(Self(Instant::now()))
    }

    pub fn end(&self) -> Instant {
        self.0 + LONGEST
    }

    pub fn left(&self) -> Duration {
        LONGEST.saturating_sub(self.0.elapsed())
    }

    /// `wanted` is what the user says.
    pub fn go_on(&self, wanted: bool) -> Result<()> {
        if self.left().is_zero() {
            return Err(Error::Expired);
        }
        wanted.then_some(()).ok_or(Error::Cancelled)
    }
}

/// Three starts in ten minutes, also across restarts.
fn note_attempt(vault: &Vault) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |time| time.as_secs());
    vault.try_write(|w| {
        let mut starts: Vec<u64> = w.sync_part("pairing")?.unwrap_or_default();
        // A clock that went back must not lock anybody out for longer.
        starts.retain(|start| now.abs_diff(*start) < 600);
        if starts.len() >= 3 {
            return Err(Error::TooOften);
        }
        starts.push(now);
        Ok(w.put_sync_part("pairing", &starts)?)
    })
}

/// The secrets of a device that no account knows yet.
pub(crate) struct NewDeviceKeys {
    pub id: Id,
    pub signing: Secret,
    pub wrapping: Secret,
}

impl NewDeviceKeys {
    pub fn generate() -> Result<Self> {
        Ok(Self {
            id: Id::generate()?,
            signing: Secret::generate()?,
            wrapping: Secret::generate()?,
        })
    }

    /// For a sign-in device, which nobody mistakes for a computer.
    pub fn signin() -> Result<Self> {
        let (signing, wrapping) = (Secret::generate()?, Secret::generate()?);
        let id = Keys::signin(&signing, &wrapping)?.bundle().id();
        Ok(Self {
            id: id.ok_or(Content::Framing)?,
            signing,
            wrapping,
        })
    }

    pub fn keys(&self) -> Result<Keys> {
        Ok(Keys::device(self.id, &self.signing, &self.wrapping)?)
    }

    fn account(
        self,
        endpoint: Endpoint,
        genesis: Hash,
        chain: Chain,
        key: EpochKey,
        state: State,
    ) -> Account {
        Account {
            endpoint,
            genesis,
            device: self.id,
            signing: self.signing,
            wrapping: self.wrapping,
            newest: chain.pin(),
            chain,
            key,
            state,
            journal: 0,
            accepts: [0; 32],
            token: None,
        }
    }
}

/// Starts using an account. What the vault knew about the same account before stays useful.
fn adopt(vault: &Vault, account: &Account) -> Result<()> {
    vault.try_write(|w| {
        let before = Account::load(w)?.filter(|old| old.context() == account.context());
        let known = before.as_ref().map(|_| load_links(w)).transpose()?;
        // What the user asked for before still goes first.
        let wishes = match before {
            Some(_) => Wishes::load(w)?,
            None => Wishes::default(),
        };
        delete_sync(w)?;
        let left = Scope::load(w)?;
        let is_back = left.account == Some(outer(account.context().account));
        let mut links = match known {
            Some(links) => links,
            None if is_back => Links::holding(left.secrets),
            None => Links::default(),
        };
        let (old, preference) = match before {
            // Nobody knows whether secrets were off in the meantime.
            Some(old) => (old.state, Preference::Flipped),
            // The user decides to join the account as it is, with or without secrets.
            None => (State::empty(account.state.secrets()), Preference::Same),
        };
        links.pull(w, &old, &account.state, preference)?;
        save_links(w, &links)?;
        wishes.save(w)?;
        Wishes::settle(w, account)?;
        account.save(w)
    })
}

/// A new account that nobody knows about yet.
pub struct Draft {
    account: Account,
    genesis: Outbox,
    code: Code,
}

impl Draft {
    /// `setup` comes from the admin of the server.
    pub fn new(setup: &str, secrets: bool) -> Result<Self> {
        let setup = SetupCode::decode(&compact(setup)).map_err(|_| Error::WrongCode)?;
        let context = Context {
            instance: setup.instance,
            account: Id::generate()?,
            vault: Id::generate()?,
        };
        let seed = Secret::generate()?;
        let recovery = Keys::recovery(context, &seed)?.bundle();
        let device = NewDeviceKeys::generate()?;
        let keys = device.keys()?;
        let state = State::empty(secrets);
        let content = state.encode()?;
        let mut chain = Chain::new(context);
        let devices = [keys.bundle()];
        let proposal =
            chain.propose_manifest(Action::Create, &keys, recovery, &devices, &content)?;
        let manifest = chain.verify_manifest(&proposal.header)?;
        let key = manifest.open(&keys, &proposal.blob)?.0;
        let genesis = manifest.pin().manifest;
        let code = RecoveryCode {
            context,
            endpoint: setup.endpoint.clone(),
            genesis,
            seed,
        };
        let mut account = device.account(setup.endpoint, genesis, chain, key, state);
        account.token = Some(setup.token);
        Ok(Self {
            account,
            genesis: Outbox::new(true, proposal, content),
            code: code.encode()?,
        })
    }

    /// Where the vault will go, for the user to check.
    pub fn origin(&self) -> &str {
        self.account.endpoint.origin()
    }

    /// To be written down. It cannot be shown again.
    pub fn recovery_code(&self) -> &str {
        self.code.as_str()
    }

    /// Turns syncing on once the user has shown to have the recovery code. The next run of
    /// the engine creates the account.
    pub fn confirm(&self, typed: &str, vault: &Vault) -> Result<()> {
        if *compact(typed) != self.code.as_str() {
            return Err(Error::WrongCode);
        }
        vault.try_write(|w| {
            delete_sync(w)?;
            self.account.save(w)?;
            self.genesis.save(w)
        })
    }
}

/// Reads an account from its beginning.
pub(crate) fn open(
    remote: &mut Remote<'_>,
    keys: &Keys,
    genesis: Hash,
    seen: &[Pin],
) -> Result<(Chain, Taken)> {
    let target = remote.patient_head(keys)?;
    let start = Chain::new(remote.context);
    let walk = Walk::new(remote, keys, &start, target, seen, Some(genesis))?;
    let end = walk.end.clone();
    let known = Known {
        pin: start.pin(),
        state: &State::empty(false),
        key: None,
        journal: 0,
        accepts: [0; 32],
    };
    Ok((end, walk.take(remote, keys, known)?))
}

/// Starts using an account that already lists `device`.
pub(crate) fn enter(
    remote: &mut Remote<'_>,
    device: NewDeviceKeys,
    genesis: Hash,
    newest: Pin,
) -> Result<()> {
    let (end, taken) = open(remote, &device.keys()?, genesis, &[newest])?;
    let (Some(chain), Some(key)) = (taken.chain, taken.key) else {
        return Err(Content::Unusable.into());
    };
    let endpoint = remote.endpoint.clone();
    let mut account = device.account(endpoint, genesis, chain, key, taken.state);
    account.journal = taken.journal;
    // The server must also not hide what could not be used.
    account.newest = end.pin();
    adopt(remote.vault, &account)
}

/// Joins the account of another device, which shows `code`.
pub fn join(
    vault: &Vault,
    transport: &mut dyn Transport,
    code: &str,
    ui: &mut dyn Compare,
) -> Result<()> {
    let invitation = Invitation::decode(&compact(code)).map_err(|_| Error::WrongCode)?;
    let attempt = Attempt::start(vault)?;
    let slot = invitation.slot;
    let device = NewDeviceKeys::generate()?;
    let keys = device.keys()?;
    let mut remote = Remote {
        vault,
        transport,
        context: invitation.context,
        endpoint: invitation.endpoint.clone(),
        token: None,
        until: Some(attempt.end()),
    };
    remote.connect()?;
    let commitment = remote.commitment(slot)?;
    let (joined, reply) = NewDevice::fix(invitation, commitment).join(&keys)?;
    remote.post_reply(slot, &reply)?;
    let opening = loop {
        match remote.opening(slot)? {
            Some(opening) => break opening,
            None => attempt.go_on(ui.wait())?,
        }
    };
    let (digits, confirmation) = joined.verify(&opening)?.digits();
    attempt.go_on(ui.matches(&digits, attempt.left()))?;
    let history = confirmation.confirm(true).map_err(|_| Error::Cancelled)?;
    loop {
        match remote.login(&keys) {
            Ok(()) => break,
            // The other device may just have let this one in, so trouble must not end it.
            Err(Error::Refused(401) | Error::Busy { .. } | Error::Offline(_)) => {
                attempt.go_on(ui.wait())?;
            }
            Err(err) => return Err(err),
        }
    }
    // From here on this device is in, and a long history may take its time.
    remote.until = None;

    let (genesis, added) = find_add(&mut remote, &keys, history)?;
    // Others may have gone on since then.
    enter(&mut remote, device, genesis, added)
}

/// The device that was compared has to be in the history, and add this one next.
fn find_add(remote: &mut Remote<'_>, keys: &Keys, mut history: History) -> Result<(Hash, Pin)> {
    let target = remote.patient_head(keys)?;
    let mut head = [0; 32];
    let mut genesis = None;
    loop {
        let page = remote.after(keys, head, target.head)?;
        let objects = relay::decode_after(&page)?;
        if objects.is_empty() {
            return Err(Error::Rollback);
        }
        for object in objects {
            let (Object::Manifest(bytes) | Object::Batch(bytes)) = object;
            if history.at_cut() {
                let genesis = genesis.ok_or(Error::Rollback)?;
                return Ok((genesis, history.verify_add(bytes)?.0.pin()));
            }
            history = history.advance(object)?;
            head = hash(bytes);
            genesis.get_or_insert(head);
        }
    }
}

/// An account whose devices are all lost, opened with the recovery code.
pub struct Recovery {
    code: RecoveryCode,
    keys: Keys,
    end: Chain,
    state: Option<State>,
    fault: Option<Fault>,
}

impl Recovery {
    /// The code names the server as it was when syncing was set up. `address` is the code for
    /// a changed address or key, as in `Engine::change_endpoint`, or empty.
    pub fn open(
        vault: &Vault,
        transport: &mut dyn Transport,
        code: &str,
        address: &str,
    ) -> Result<Self> {
        let mut code = RecoveryCode::decode(&compact(code)).map_err(|_| Error::WrongCode)?;
        let address = compact(address);
        if !address.is_empty() {
            let change = EndpointChange::decode(&address).map_err(|_| Error::WrongCode)?;
            if change.instance != code.context.instance {
                return Err(Error::WrongCode);
            }
            code.endpoint = change.endpoint;
        }
        let keys = Keys::recovery(code.context, &code.seed)?;
        let mut remote = Self::connect(&code, vault, transport)?;
        let known = vault.try_write(Account::load)?;
        let known = known.filter(|account| account.context() == code.context);
        let rescue = vault.try_write(Rescue::load)?;
        let rescue = rescue.filter(|rescue| rescue.genesis == code.genesis);
        let known = known.map(|account| account.newest);
        let seen = known.into_iter().chain(rescue.map(|rescue| rescue.seen));
        let seen: Vec<Pin> = seen.collect();
        let (end, taken) = open(&mut remote, &keys, code.genesis, &seen)?;
        if let Some(err) = taken.stopped {
            return Err(err);
        }
        if end.roster().map(|roster| roster.recovery) != Some(keys.bundle()) {
            return Err(Error::WrongCode);
        }
        Ok(Self {
            state: taken.chain.map(|_| taken.state),
            fault: taken.broken.map(|found| found.fault),
            code,
            keys,
            end,
        })
    }

    fn connect<'a>(
        code: &RecoveryCode,
        vault: &'a Vault,
        transport: &'a mut dyn Transport,
    ) -> Result<Remote<'a>> {
        let mut remote = Remote {
            vault,
            transport,
            context: code.context,
            endpoint: code.endpoint.clone(),
            token: None,
            until: None,
        };
        remote.connect()?;
        Ok(remote)
    }

    /// How many records come back. `None` when there is content, but nothing can be read.
    pub fn records(&self) -> Option<usize> {
        let rows = self.state.as_ref()?.rows();
        Some(
            rows.filter(|(_, row)| row.kind() != Kind::Device && row.value().is_some())
                .count(),
        )
    }

    /// Why some or all of the content cannot be read. [`Self::finish`] loses that part.
    pub fn fault(&self) -> Option<Fault> {
        self.fault
    }

    /// Makes this the only device of the account. `secrets` only counts when nothing could
    /// be read. Can be repeated after any failure, also with the code entered again.
    pub fn finish(
        &self,
        vault: &Vault,
        transport: &mut dyn Transport,
        secrets: bool,
    ) -> Result<()> {
        let mut remote = Self::connect(&self.code, vault, transport)?;
        let genesis = self.code.genesis;
        let earlier = vault.try_write(Rescue::load)?;
        let earlier = earlier.filter(|rescue| rescue.genesis == genesis);
        let (mut devices, earlier) = match earlier {
            Some(rescue) => (rescue.devices, Some(rescue.proposal)),
            None => (Vec::new(), None),
        };
        // An earlier request did arrive. Only the answer was lost.
        let roster = self.end.roster().ok_or(Error::Rollback)?;
        for index in 0..devices.len() {
            if roster.devices.contains(&devices[index].keys()?.bundle()) {
                let device = devices.swap_remove(index);
                return enter(&mut remote, device, genesis, self.end.pin());
            }
        }

        let state = self.state.clone();
        let state = state.unwrap_or_else(|| State::empty(secrets));
        let content = state.encode()?;
        // The same bytes are right whether they arrived or not, but only for the content that
        // the user has seen.
        let earlier = earlier.filter(|earlier| {
            let mut chain = self.end.clone();
            *earlier.content == *content && chain.verify_manifest(&earlier.header).is_ok()
        });
        let proposal = match earlier {
            Some(proposal) => proposal,
            None => {
                let device = NewDeviceKeys::generate()?;
                let proposal = self.end.propose_manifest(
                    Action::Recover,
                    &self.keys,
                    self.keys.bundle(),
                    &[device.keys()?.bundle()],
                    &content,
                )?;
                devices.push(device);
                let rescue = Rescue {
                    genesis,
                    seen: self.end.pin(),
                    devices,
                    proposal: Outbox::new(true, proposal, content),
                };
                vault.try_write(|w| rescue.save(w))?;
                devices = rescue.devices;
                rescue.proposal
            }
        };
        let device = devices.pop().ok_or(Content::Unusable)?;
        let keys = device.keys()?;

        let upload = Upload {
            header: &proposal.header,
            blob: &proposal.blob,
        };
        let pin = remote.submit(&self.keys, true, upload)?;
        let mut chain = self.end.clone();
        let manifest = chain.verify_manifest(upload.header)?;
        let key = manifest.open(&keys, upload.blob)?.0;
        // The server has to know the new device before this vault relies on it.
        remote.token = None;
        if pin != chain.pin() || remote.head(&keys)? != pin {
            return Err(Error::Rollback);
        }
        let endpoint = self.code.endpoint.clone();
        let account = device.account(endpoint, genesis, chain, key, state);
        adopt(vault, &account)
    }
}
