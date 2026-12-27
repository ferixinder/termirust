//! Keeps the vault and the relay at the same point of the history.
mod signin;

use std::collections::BTreeSet;

use termirust_sync_protocol::pairing::Trusted;
use termirust_sync_protocol::records::{self, Reference, State, decode_changes};
use termirust_sync_protocol::relay::Upload;
use termirust_sync_protocol::{
    Action, Bundle, Chain, EndpointChange, Hash, Id, Keys, Pin, Proposal, Secret, hash,
};
use termirust_vault::{Vault, Writer};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::account::{
    Account, Device, MAX_NAME, News, Outbox, SignIns, Wishes, load_links, name, news, note_devices,
    save_links, save_news,
};
use crate::convert::read_all;
use crate::join::{Attempt, Compare, compact};
use crate::merge::{Preference, inner, outer};
use crate::remote::{Remote, Transport, short_id};
use crate::scope::{Scope, delete_sync, staying};
use crate::walk::{Fault, Known, Walk, was_removed};
use crate::{Choice, Conflict, Error, Result};

/// After this much, a new snapshot replaces the batches.
const JOURNAL: u64 = 8 * 1024 * 1024;
const BATCHES: u64 = if cfg!(test) { 8 } else { 256 };
/// Requests of one run. The rest follows in the next one.
const ROUNDS: usize = 16;

/// Content that this device does not take. Nothing is sent until the user has decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub fault: Fault,
    pub author: Option<Device>,
    /// Later changes that would be lost by continuing without this one.
    pub skipped: usize,
}

struct Broken {
    problem: Problem,
    id: Hash,
    /// Verified up to the head of the server, for changes that repair it.
    end: Chain,
}

#[derive(Debug, Default)]
pub struct Report {
    pub problem: Option<Problem>,
    pub too_large: Vec<Uuid>,
}

/// What there is to see and decide without asking the server. Can run on any thread.
pub struct Status {
    pub origin: String,
    pub secrets: bool,
    pub devices: Vec<Device>,
    pub news: Vec<News>,
    pub conflicts: Vec<Conflict>,
    pub signin: Option<SignedIn>,
    /// Whether only what the user picks is synced.
    pub picked: bool,
    /// Records that stay on this computer.
    pub here: BTreeSet<Uuid>,
    /// Setting a password was interrupted. It has to be set again or turned off.
    pub is_signin_unfinished: bool,
    /// Devices that should be gone are still there, such as the one of the password before.
    pub is_removing: bool,
}

/// The password that opens the account on a new computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedIn {
    /// The user name, as the server said last.
    pub name: Option<String>,
    pub device: Id,
}

impl Status {
    /// `None` when syncing is off.
    pub fn read(vault: &Vault) -> Result<Option<Self>> {
        vault.try_write(|w| {
            let Some(account) = Account::load(w)? else {
                return Ok(None);
            };
            let mut links = load_links(w)?;
            let conflicts = links.conflicts(w, &account.state)?;
            save_links(w, &links)?;
            let scope = Scope::load(w)?;
            let here = staying(&read_all(w)?, &links.ids, &scope);
            // Names can be the same, by accident or on purpose.
            let named = |id| {
                let id = inner(id)?;
                let (name, short) = (name(&account.state, id), short_id(id));
                Ok::<_, Error>(match name == short {
                    true => name,
                    false => format!("{name} ({short})"),
                })
            };
            let is_signin = |id| Ok::<_, Error>(account.is_signin(inner(id)?));
            let news = news(w)?.into_iter().map(|news| {
                Ok(match news {
                    News::Added(id) if is_signin(id)? => News::SignInAdded(named(id)?),
                    News::Removed(id) if is_signin(id)? => News::SignInRemoved(named(id)?),
                    News::Added(id) => News::Added(named(id)?),
                    News::Removed(id) => News::Removed(named(id)?),
                    News::SignInAdded(id) => News::SignInAdded(named(id)?),
                    News::SignInRemoved(id) => News::SignInRemoved(named(id)?),
                })
            });
            let news = news.collect::<Result<_>>()?;
            let devices = account.devices();
            let signins = SignIns::load(w)?;
            let drafts = signins.drafts;
            // Usually there is one. Another one comes from another computer in between.
            let is_draft = |id: &Id| drafts.contains_key(&outer(*id));
            let mut listed = account.signins().filter(|id| !is_draft(id));
            let signin = listed.next().map(|device| SignedIn {
                name: signins
                    .current
                    .and_then(|(name, id)| (id == outer(device)).then_some(name)),
                device,
            });
            drop(listed);
            Ok(Some(Self {
                here,
                picked: scope.picked,
                signin,
                is_signin_unfinished: account.signins().any(|id| is_draft(&id)),
                is_removing: !Wishes::load(w)?.remove.is_empty(),
                origin: account.endpoint.origin().to_owned(),
                secrets: account.state.secrets(),
                devices,
                news,
                conflicts,
            }))
        })
    }

    /// `shown` is [`Conflict::print`] of what the user decided about.
    pub fn resolve(vault: &Vault, id: Id, shown: Hash, choice: Choice) -> Result<()> {
        vault.try_write(|w| {
            let account = Account::load(w)?.ok_or(Error::Off)?;
            let mut links = load_links(w)?;
            let open = links.conflicts(w, &account.state)?;
            let open = open.iter().find(|conflict| conflict.id == id);
            // The background can have brought another version, or even a deletion.
            if open.is_some_and(|conflict| conflict.print() != shown) {
                return Err(Error::Changed);
            }
            links.resolve(w, &account.state, id, choice)?;
            save_links(w, &links)
        })
    }

    pub fn forget_news(vault: &Vault) -> Result<()> {
        vault.try_write(|w| save_news(w, &Vec::new()))
    }

    /// The records stay. The server and the other devices do not learn about it.
    pub fn turn_off(vault: &Vault) -> Result<()> {
        vault.try_write(delete_sync)
    }
}

enum Change {
    Add(Bundle),
    Remove(Vec<Id>),
    Compact,
    Secrets(bool),
}

/// Belongs on a thread of its own, because it waits for the network.
pub struct Engine<T> {
    vault: Vault,
    transport: T,
    name: String,
    /// Whom the next two belong to. The user can move to another account.
    device: Option<Id>,
    token: Option<Secret>,
    broken: Option<Broken>,
    /// Whether the server knows the name.
    is_named: bool,
    changed: bool,
}

impl<T: Transport> Engine<T> {
    /// The other devices show `name` for this one.
    pub fn new(vault: Vault, transport: T, name: &str) -> Self {
        Self {
            vault,
            transport,
            name: name.trim().chars().take(MAX_NAME).collect(),
            device: None,
            token: None,
            broken: None,
            is_named: false,
            changed: false,
        }
    }

    /// Whether others changed something since the last call. A run that fails can have
    /// taken over changes before.
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    fn run<R>(&mut self, work: impl FnOnce(&mut Run<'_>) -> Result<R>) -> Result<R> {
        let account = self.vault.try_write(Account::load)?;
        let account = account.ok_or(Error::Off)?;
        if self.device.replace(account.device) != Some(account.device) {
            self.token = None;
            self.broken = None;
            self.is_named = false;
        }
        let mut run = Run {
            vault: &self.vault,
            name: &self.name,
            keys: account.keys()?,
            remote: Remote {
                vault: &self.vault,
                transport: &mut self.transport,
                context: account.context(),
                endpoint: account.endpoint.clone(),
                token: self.token.take(),
                until: None,
            },
            account,
            broken: self.broken.take(),
            is_named: self.is_named,
            too_large: Vec::new(),
            changed: false,
        };
        run.remote.connect()?;
        let result = match work(&mut run) {
            Err(Error::Removed) => Err(run.leave().unwrap_or_else(|err| err)),
            result => result,
        };
        self.token = run.remote.token.take();
        self.broken = run.broken.take();
        self.is_named = run.is_named;
        self.changed |= run.changed;
        result
    }

    /// Takes over what others did and sends what changed here.
    pub fn sync(&mut self) -> Result<Report> {
        self.run(|run| {
            run.sync()?;
            run.name_signin()?;
            run.name_computer();
            Ok(run.report())
        })
    }

    /// Takes a snapshot that differs from what this device had.
    pub fn accept(&mut self) -> Result<Report> {
        self.run(|run| {
            if let Some(broken) = run.broken.take() {
                run.account.accepts = broken.id;
                run.write(|w| run.account.save(w))?;
            }
            run.sync()?;
            Ok(run.report())
        })
    }

    /// Goes on from the last content this device could use.
    pub fn repair(&mut self) -> Result<Report> {
        self.change(Change::Compact)
    }

    /// Until it has happened, also after a failure, nothing else is sent. A password that
    /// one of them may have set goes with them.
    pub fn remove(&mut self, devices: Vec<Id>) -> Result<Report> {
        self.vault.try_write(|w| {
            let account = Account::load(w)?.ok_or(Error::Off)?;
            if devices.contains(&account.device) {
                return Err(termirust_sync_protocol::Error::Forbidden.into());
            }
            let mut wishes = Wishes::load(w)?;
            wishes.remove.extend(devices.iter().copied().map(outer));
            wishes.with_signins = true;
            wishes.save(w)
        })?;
        self.run(|run| run.clean())
    }

    /// Whether passwords and private keys are synced too. Until they are off, also after a
    /// failure, nothing else is sent.
    pub fn sync_secrets(&mut self, secrets: bool) -> Result<Report> {
        self.vault.try_write(|w| {
            Account::load(w)?.ok_or(Error::Off)?;
            let mut wishes = Wishes::load(w)?;
            wishes.without_secrets = !secrets;
            wishes.save(w)
        })?;
        self.change(Change::Secrets(secrets))
    }

    fn change(&mut self, change: Change) -> Result<Report> {
        self.run(|run| run.enforce(&change))
    }

    /// Lets another computer in, after the user has compared the digits on both.
    pub fn invite(&mut self, ui: &mut dyn Compare) -> Result<()> {
        self.run(|run| {
            let attempt = Attempt::start(run.vault)?;
            run.sync()?;
            if run.broken.is_some() {
                return Err(Error::Paused);
            }
            run.remote.until = Some(attempt.end());
            let bundle = run.pair(ui, &attempt)?;
            // Never repeated: the user agreed to exactly this one.
            if run.change(&Change::Add(bundle))? {
                Ok(())
            } else {
                Err(Error::Cancelled)
            }
        })
    }

    /// For a server that moved or got another certificate. The code comes from its admin.
    pub fn change_endpoint(&mut self, code: &str) -> Result<()> {
        let change = EndpointChange::decode(&compact(code)).map_err(|_| Error::WrongCode)?;
        self.token = None;
        self.vault.try_write(|w| {
            let mut account = Account::load(w)?.ok_or(Error::Off)?;
            if account.context().instance != change.instance {
                return Err(Error::WrongCode);
            }
            account.endpoint = change.endpoint;
            account.save(w)
        })
    }
}

struct Run<'a> {
    vault: &'a Vault,
    name: &'a str,
    remote: Remote<'a>,
    account: Account,
    keys: Keys,
    broken: Option<Broken>,
    is_named: bool,
    too_large: Vec<Uuid>,
    changed: bool,
}

impl Run<'_> {
    /// Tells the server how this computer is called, once each time the app starts. Nothing
    /// depends on it, so a failure is no reason to report one.
    fn name_computer(&mut self) {
        if !self.is_named {
            let result = self.remote.name_computer(&self.keys, self.name);
            self.is_named = matches!(result, Ok(()) | Err(Error::Refused(_)));
        }
    }

    fn report(&self) -> Report {
        Report {
            problem: self.broken.as_ref().map(|broken| broken.problem.clone()),
            too_large: self.too_large.clone(),
        }
    }

    fn enforce(&mut self, change: &Change) -> Result<Report> {
        for _ in 0..3 {
            // What is waiting here goes out afterwards. Before, a removed device could
            // still read it, and a change that cannot be sent would keep it in.
            self.pull_all()?;
            if self.change(change)? {
                self.sync()?;
                return Ok(self.report());
            }
        }
        Err(Error::Busy { wait: 5 })
    }

    /// After the server did not let this device in. Its word is not enough to delete anything.
    fn leave(&mut self) -> Result<Error> {
        let Account { chain, newest, .. } = &self.account;
        if !was_removed(&mut self.remote, &self.keys, chain, *newest)? {
            return Ok(Error::Removed);
        }
        self.write(|w| {
            load_links(w)?.wipe(w, &self.account.state)?;
            delete_sync(w)
        })?;
        self.changed = true;
        Ok(Error::Left)
    }

    /// Only while this account is in use: the user can turn syncing off at any time.
    fn write<R>(&self, change: impl FnOnce(&Writer<'_>) -> Result<R>) -> Result<R> {
        self.vault.try_write(|w| {
            if Account::load(w)?.map(|account| account.device) != Some(self.account.device) {
                return Err(Error::Off);
            }
            change(w)
        })
    }

    fn pull_all(&mut self) -> Result<()> {
        self.finish_setup()?;
        for _ in 0..ROUNDS {
            match self.pull() {
                // A new snapshot came in between.
                Err(Error::Refused(404 | 410)) => (),
                result => return result,
            }
        }
        Err(Error::Busy { wait: 1 })
    }

    fn sync(&mut self) -> Result<()> {
        for _ in 0..ROUNDS {
            self.pull_all()?;
            if self.broken.is_some() {
                return Ok(());
            }
            if self.fulfil_wishes()? && !self.push()? {
                return Ok(());
            }
        }
        Err(Error::Busy { wait: 1 })
    }

    /// Who has to go. After a pull, because a stolen computer may just have set a password.
    fn unwanted(&self) -> Result<Vec<Id>> {
        self.write(|w| {
            let wishes = Wishes::load(w)?;
            let mut ids = wishes.remove;
            if wishes.with_signins {
                ids.extend(signin::foreign(w, &self.account)?);
            }
            ids.into_iter().map(inner).collect()
        })
    }

    /// Removes who has to go before anything else is sent.
    fn clean(&mut self) -> Result<Report> {
        for _ in 0..3 {
            self.pull_all()?;
            let ids = self.unwanted()?;
            if self.change(&Change::Remove(ids))? {
                self.sync()?;
                return Ok(self.report());
            }
        }
        Err(Error::Busy { wait: 5 })
    }

    /// Returns `false` when something else came first.
    fn fulfil_wishes(&mut self) -> Result<bool> {
        let wishes = self.write(Wishes::load)?;
        if wishes.remove.is_empty() && !wishes.without_secrets {
            return Ok(true);
        }
        let ids = self.unwanted()?;
        let is_done = self.change(&Change::Remove(ids))?
            && (!wishes.without_secrets || self.change(&Change::Secrets(false))?);
        if is_done {
            self.write(|w| Wishes::settle(w, &self.account))?;
        }
        Ok(is_done)
    }

    fn finish_setup(&mut self) -> Result<()> {
        let Some(token) = &self.account.token else {
            return Ok(());
        };
        let genesis = self.write(Outbox::load)?;
        let genesis = genesis.ok_or(Error::Expired)?;
        let upload = Upload {
            header: &genesis.header,
            blob: &genesis.blob,
        };
        match self.remote.enroll(token, upload) {
            Ok(_) => (),
            // The answer to an earlier try may have been lost.
            Err(Error::Refused(401 | 409)) => match self.remote.login(&self.keys) {
                Err(Error::Refused(401)) => return Err(Error::Expired),
                result => result?,
            },
            Err(err) => return Err(err),
        }
        self.account.token = None;
        self.write(|w| {
            self.account.save(w)?;
            Outbox::clear(w)
        })
    }

    fn walk(&mut self, target: Pin) -> Result<Walk> {
        let (chain, newest) = (&self.account.chain, self.account.newest);
        Walk::new(&mut self.remote, &self.keys, chain, target, &[newest], None)
    }

    fn pull(&mut self) -> Result<()> {
        let target = self.remote.head(&self.keys)?;
        let pin = self.account.chain.pin();
        if target == pin {
            // An earlier run may have seen more.
            let is_all = self.account.newest == pin;
            return is_all.then_some(()).ok_or(Error::Rollback);
        }
        if let Some(broken) = &self.broken
            && broken.end.pin() == target
        {
            return Ok(());
        }
        self.broken = None;
        let mut walk = self.walk(target)?;
        let outbox = self.write(Outbox::load)?;
        if let Some(outbox) = outbox
            && walk.first == Some(hash(&outbox.header))
        {
            self.settle(outbox, true)?;
            if self.account.chain.pin() == target {
                return Ok(());
            }
            walk = self.walk(target)?;
        }

        let known = Known {
            pin: self.account.chain.pin(),
            state: &self.account.state,
            key: Some(&self.account.key),
            journal: self.account.journal,
            accepts: self.account.accepts,
        };
        let end = walk.end.clone();
        let preference = match walk.is_flipped {
            true => Preference::Flipped,
            false => Preference::Same,
        };
        let taken = walk.take(&mut self.remote, &self.keys, known)?;
        let old_state = std::mem::replace(&mut self.account.state, taken.state);
        let old_roster = self.account.chain.roster().cloned();
        if let Some(chain) = taken.chain {
            self.account.chain = chain;
        }
        if let Some(key) = taken.key {
            self.account.key = key;
        }
        self.account.journal = taken.journal;
        self.account.newest = end.pin();
        self.write(|w| {
            let mut links = load_links(w)?;
            links.pull(w, &old_state, &self.account.state, preference)?;
            save_links(w, &links)?;
            note_devices(w, old_roster.as_ref(), self.account.chain.roster())?;
            Wishes::settle(w, &self.account)?;
            // Another object has the place that this one was made for.
            Outbox::clear(w)?;
            self.account.save(w)
        })?;
        self.changed |= old_state != self.account.state;
        self.broken = taken.broken.map(|found| Broken {
            problem: Problem {
                fault: found.fault,
                author: Device::new(&found.author, self.account.device, &self.account.state),
                skipped: found.skipped,
            },
            id: found.id,
            end,
        });
        taken.stopped.map_or(Ok(()), Err)
    }

    /// Returns whether there may be more to do.
    fn push(&mut self) -> Result<bool> {
        let mut outbox = self.write(Outbox::load)?;
        if outbox.as_ref().is_some_and(|outbox| outbox.is_epoch) {
            // It did not arrive. Letting a device in again needs the user.
            self.write(Outbox::clear)?;
            outbox = None;
        }
        let account = &self.account;
        let is_long = account.chain.pin().sequence >= BATCHES || account.journal >= JOURNAL;
        if outbox.is_none() && is_long {
            self.change(&Change::Compact)?;
            return Ok(true);
        }
        let outbox = match outbox {
            Some(outbox) => outbox,
            None => match self.next_batch()? {
                Some(outbox) => outbox,
                None => return Ok(false),
            },
        };
        match self.submit(&outbox) {
            Ok(()) => self.settle(outbox, false)?,
            Err(Error::Refused(409)) => (),
            Err(Error::Refused(507)) => {
                self.write(Outbox::clear)?;
                if self.account.chain.pin().sequence == 0 {
                    return Err(Error::Full);
                }
                self.change(&Change::Compact)?;
            }
            Err(err) => return Err(err),
        }
        Ok(true)
    }

    /// Signs what changed here, and keeps it until its fate is known.
    fn next_batch(&mut self) -> Result<Option<Outbox>> {
        let account = &self.account;
        let device = (!self.name.is_empty()).then(|| records::Device {
            id: Reference(account.device),
            name: self.name.to_owned(),
        });
        let (outbox, too_large) = self.write(|w| {
            let mut links = load_links(w)?;
            let batch = links.changes(w, &account.state, device)?;
            save_links(w, &links)?;
            let outbox = match batch.changes {
                None => None,
                Some(content) => {
                    let chain = &account.chain;
                    let proposal = chain.propose_batch(&self.keys, &account.key, &content)?;
                    let outbox = Outbox::new(false, proposal, content);
                    outbox.save(w)?;
                    Some(outbox)
                }
            };
            Ok::<_, Error>((outbox, batch.too_large))
        })?;
        self.too_large = too_large;
        Ok(outbox)
    }

    fn submit(&mut self, outbox: &Outbox) -> Result<()> {
        let upload = Upload {
            header: &outbox.header,
            blob: &outbox.blob,
        };
        let pin = self.remote.submit(&self.keys, outbox.is_epoch, upload)?;
        if pin.head != hash(&outbox.header) {
            return Err(Error::Rollback);
        }
        Ok(())
    }

    /// The server has a request of this device, directly after the last known point. With
    /// `is_late` the user was told that it failed.
    fn settle(&mut self, outbox: Outbox, is_late: bool) -> Result<()> {
        let account = &mut self.account;
        let was_newest = account.newest == account.chain.pin();
        let old = account.state.clone();
        let old_roster = account.chain.roster().cloned();
        let mut chose_secrets = false;
        if outbox.is_epoch {
            let manifest = account.chain.verify_manifest(&outbox.header)?;
            account.key = manifest.open(&self.keys, &outbox.blob)?.0;
            account.state = State::decode(&outbox.content)?;
            account.journal = 0;
            chose_secrets = manifest.action() == Action::ChangePreference;
        } else {
            account.chain.verify_batch(&outbox.header)?;
            account.state = old.apply(decode_changes(&outbox.content)?)?;
            account.journal += outbox.blob.len() as u64;
        }
        if was_newest {
            account.newest = account.chain.pin();
        }
        self.write(|w| {
            let mut links = load_links(w)?;
            if chose_secrets {
                links.pull(w, &old, &self.account.state, Preference::Chosen)?;
            }
            links.pushed(&self.account.state);
            save_links(w, &links)?;
            if is_late {
                note_devices(w, old_roster.as_ref(), self.account.chain.roster())?;
            }
            Wishes::settle(w, &self.account)?;
            Outbox::clear(w)?;
            self.account.save(w)
        })
    }

    /// Returns `false` when something else came first.
    fn change(&mut self, change: &Change) -> Result<bool> {
        // A repair goes after everything the server has, with the last content that was fine.
        let chain = match &self.broken {
            Some(broken) => &broken.end,
            None => &self.account.chain,
        };
        let state = &self.account.state;
        let roster = chain.roster().ok_or(Error::Off)?;
        let mut devices = roster.devices.clone();
        let mut content = state.encode()?;
        let action = match change {
            Change::Add(bundle) => {
                devices.push(*bundle);
                devices.sort_by_key(Bundle::id);
                Action::Add
            }
            Change::Remove(ids) => {
                devices.retain(|bundle| !bundle.id().is_some_and(|id| ids.contains(&id)));
                if devices.len() == roster.devices.len() {
                    return Ok(true);
                }
                Action::Remove
            }
            Change::Compact => Action::Compact,
            Change::Secrets(secrets) if *secrets == state.secrets() => return Ok(true),
            Change::Secrets(_) if self.broken.is_some() => return Err(Error::Paused),
            Change::Secrets(secrets) => {
                content = state.with_secrets(*secrets)?.encode()?;
                Action::ChangePreference
            }
        };
        let proposal =
            chain.propose_manifest(action, &self.keys, roster.recovery, &devices, &content)?;
        let outbox = Outbox::new(true, proposal, content);
        // A repair is not the next object from here, so it is found again by walking there.
        let is_next = self.broken.is_none();
        if is_next {
            self.write(|w| outbox.save(w))?;
        }
        match self.submit(&outbox) {
            Err(Error::Refused(409)) => {
                if is_next {
                    self.write(Outbox::clear)?;
                }
                return Ok(false);
            }
            result => result?,
        }
        if is_next {
            self.settle(outbox, false)?;
        }
        Ok(true)
    }

    fn pair(&mut self, ui: &mut dyn Compare, attempt: &Attempt) -> Result<Bundle> {
        let Account {
            chain,
            endpoint,
            genesis,
            ..
        } = &self.account;
        let (trusted, invitation, commitment) =
            Trusted::commit(chain, endpoint, *genesis, &self.keys)?;
        let slot = invitation.slot;
        self.remote.post_pair(&self.keys, &commitment.encode())?;
        ui.show_invitation(invitation.encode()?.as_str());
        let reply = loop {
            match self.remote.reply(&self.keys, slot)? {
                Some(reply) => break reply,
                None => attempt.go_on(ui.wait())?,
            }
        };
        let (opening, comparison) = trusted.accept(&reply)?.open()?;
        self.remote.post_opening(&self.keys, slot, &opening)?;
        let (digits, confirmation) = comparison.digits();
        attempt.go_on(ui.matches(&digits, attempt.left()))?;
        let current = self.remote.head(&self.keys)?;
        confirmation
            .confirm(true, current)
            .map_err(|_| Error::Cancelled)
    }
}

impl Outbox {
    pub fn new(is_epoch: bool, proposal: Proposal, content: Zeroizing<Vec<u8>>) -> Self {
        Self {
            is_epoch,
            header: proposal.header,
            blob: proposal.blob,
            content,
        }
    }
}
