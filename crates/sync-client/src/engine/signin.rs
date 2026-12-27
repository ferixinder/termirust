//! Setting and turning off the password that opens the account on a new computer.
use std::collections::BTreeSet;

use termirust_sync_protocol::signin::messages::{
    Entry, decode_registration_answer, encode_registration,
};
use termirust_sync_protocol::signin::{Locker, Password, Registration, UserName};
use termirust_sync_protocol::{Bundle, Id, MAX_DEVICES};
use termirust_vault::Writer;
use uuid::Uuid;

use super::{Change, Engine, Report, Run};
use crate::account::{Account, SignInDraft, SignIns, StoredKeys, Wishes};
use crate::join::NewDeviceKeys;
use crate::merge::{inner, outer};
use crate::remote::Transport;
use crate::signin::{prove, strong};
use crate::{Error, Result};

/// Devices that never were a computer: those say their name as soon as they are in.
fn nameless(account: &Account) -> impl Iterator<Item = Uuid> {
    let devices = account.chain.roster().map_or(&[][..], |r| &r.devices);
    let ids = devices.iter().filter_map(Bundle::id);
    ids.filter(|id| *id != account.device && account.state.row(*id).is_none())
        .map(outer)
}

/// The sign-in devices that somebody else has made. When a computer is stolen, it may have
/// set a password of its own.
pub(super) fn doubtful(writer: &Writer<'_>, account: &Account) -> Result<BTreeSet<Uuid>> {
    let signins = SignIns::load(writer)?;
    let mut found: BTreeSet<Uuid> = nameless(account).collect();
    found.extend(signins.current.map(|(_, id)| id));
    let draft = signins.draft.map(|draft| draft.keys.id());
    found.retain(|id| *id != outer(account.device) && Some(*id) != signins.mine);
    found.retain(|id| Some(*id) != draft);
    Ok(found)
}

impl<T: Transport> Engine<T> {
    /// From now on a new computer gets everything with this user name and password, and not
    /// with the ones before. Can be repeated after any failure. Takes a few seconds.
    pub fn set_password(&mut self, name: &str, password: &str) -> Result<Report> {
        let name = UserName::new(name).map_err(|_| Error::BadName)?;
        self.run(|run| {
            let password = strong(&name, run.account.endpoint.origin(), password)?;
            run.set_password(&name, &password)?;
            run.sync()?;
            Ok(run.report())
        })
    }

    /// Until it has happened, also after a failure, nothing else is sent.
    pub fn turn_off_password(&mut self) -> Result<Report> {
        self.run(|run| {
            run.pull_all()?;
            let current = run.ask_signin()?;
            run.write(|w| {
                let mut wishes = Wishes::load(w)?;
                let signins = SignIns::load(w)?;
                let nameless: BTreeSet<Uuid> = nameless(&run.account).collect();
                if let Some((_, id)) = current
                    && !nameless.contains(&outer(id))
                {
                    // The server could name any computer.
                    return Err(Error::Rollback);
                }
                wishes.remove.extend(current.map(|(_, id)| outer(id)));
                wishes.remove.extend(signins.mine);
                if let Some(draft) = signins.draft {
                    wishes.remove.insert(draft.keys.id());
                    wishes.remove.extend(draft.replaces);
                }
                wishes.save(w)?;
                SignIns::default().save(w)
            })?;
            run.clean()
        })
    }
}

impl Run<'_> {
    fn ask_signin(&mut self) -> Result<Option<(UserName, Id)>> {
        let current = self.remote.signin(&self.keys)?;
        self.write(|w| {
            let mut signins = SignIns::load(w)?;
            let shown = current.as_ref();
            signins.current = shown.map(|(name, id)| (name.as_str().to_owned(), outer(*id)));
            signins.save(w)
        })?;
        Ok(current)
    }

    /// Asks what a new device without a name is, for [`super::Status`].
    pub(super) fn name_signin(&mut self) -> Result<()> {
        let current = self.write(|w| Ok(SignIns::load(w)?.current))?;
        let current = current.map(|(_, id)| id);
        // Only one device at a time can be the current one.
        let mut unknown: Vec<Uuid> = nameless(&self.account).collect();
        unknown.retain(|id| Some(*id) != current);
        if !unknown.is_empty() && !current.is_some_and(|id| self.lists_outer(id)) {
            self.ask_signin()?;
        }
        Ok(())
    }

    fn lists_outer(&self, id: Uuid) -> bool {
        inner(id).is_ok_and(|id| self.lists(id))
    }

    fn lists(&self, id: Id) -> bool {
        let devices = self.account.chain.roster().map_or(&[][..], |r| &r.devices);
        devices.iter().any(|device| device.id() == Some(id))
    }

    /// After setting a password was interrupted: the server may have taken it.
    pub(super) fn resume_signin(&mut self) -> Result<()> {
        let draft = self.write(|w| Ok(SignIns::load(w)?.draft))?;
        let Some(draft) = draft else {
            return Ok(());
        };
        match self.ask_signin()? {
            Some((_, id)) if outer(id) == draft.keys.id() => self.complete_signin(),
            _ => Ok(()),
        }
    }

    /// The new password works, so the one before has to go.
    fn complete_signin(&mut self) -> Result<()> {
        self.write(|w| {
            let mut signins = SignIns::load(w)?;
            let Some(draft) = signins.draft.take() else {
                return Ok(());
            };
            let id = draft.keys.id();
            let mut wishes = Wishes::load(w)?;
            let old = draft.replaces.into_iter().filter(|old| *old != id);
            wishes.remove.extend(old);
            wishes.save(w)?;
            signins.mine = Some(id);
            signins.save(w)
        })
    }

    /// Keeps the keys of the new sign-in device before the server hears of them.
    fn draft_signin(&mut self, current: Option<Id>) -> Result<NewDeviceKeys> {
        self.write(|w| {
            let mut signins = SignIns::load(w)?;
            let roster = self.account.chain.roster().ok_or(Error::Off)?;
            let mut replaces = BTreeSet::new();
            let mut keys = None;
            if let Some(draft) = signins.draft.take() {
                let device = draft.keys.read()?;
                replaces = draft.replaces;
                // The one that the server has belongs to another password by now, and one that
                // had to go never comes back.
                if Some(device.id) == current || roster.retired_ids.contains(&device.id) {
                    replaces.insert(draft.keys.id());
                } else {
                    keys = Some(device);
                }
            }
            // The server could name any computer. Such a one stays.
            let current = current.map(outer);
            replaces.extend(nameless(&self.account).filter(|id| Some(*id) == current));
            let device = match keys {
                Some(device) => device,
                None => NewDeviceKeys::generate()?,
            };
            signins.draft = Some(SignInDraft {
                keys: StoredKeys::new(&device),
                replaces,
            });
            signins.save(w)?;
            Ok(device)
        })
    }

    fn set_password(&mut self, name: &UserName, password: &Password) -> Result<()> {
        self.sync()?;
        if self.broken.is_some() {
            return Err(Error::Paused);
        }
        let before = self.ask_signin()?.map(|(_, id)| id);
        let device = self.draft_signin(before)?;
        let (id, bundle) = (device.id, device.keys()?.bundle());
        for _ in 0..3 {
            if self.lists(id) {
                break;
            }
            let roster = self.account.chain.roster().ok_or(Error::Off)?;
            if roster.devices.len() >= MAX_DEVICES {
                return Err(Error::NoRoom);
            }
            match self.change(&Change::Add(bundle)) {
                Err(Error::Refused(507)) => return Err(Error::Full),
                result => result?,
            };
            self.pull_all()?;
            if self.broken.is_some() {
                return Err(Error::Paused);
            }
        }
        if !self.lists(id) {
            return Err(Error::Busy { wait: 5 });
        }

        let locker = Locker {
            context: self.account.context(),
            genesis: self.account.genesis,
            pin: self.account.chain.pin(),
            device: id,
            signing: device.signing,
            wrapping: device.wrapping,
        };
        let (registration, request) = Registration::start(name, password)?;
        let body = encode_registration(name, &request)?;
        let answer = self.remote.signin_start(&self.keys, &body)?;
        let response = decode_registration_answer(&answer)?;
        let (record, sealed) = registration.finish(response, &locker)?;
        drop(locker);
        let entry = Entry {
            name: name.clone(),
            before,
            device: id,
            record,
            locker: sealed,
        };
        match self.remote.signin_set(&self.keys, &entry.encode()?) {
            Err(Error::Refused(409)) => {
                self.pull_all()?;
                let now = self.ask_signin()?.map(|(_, id)| id);
                return Err(match now == before && self.lists(id) {
                    true => Error::NameTaken,
                    // Another computer came first.
                    false => Error::Busy { wait: 1 },
                });
            }
            result => result?,
        }

        // The server could have stored anything, so it has to work before the old one goes.
        let (_, opened) = self.prove(name, password)?;
        if opened.device != id || opened.genesis != self.account.genesis {
            return Err(Error::Rollback);
        }
        self.ask_signin()?;
        self.complete_signin()
    }

    fn prove(
        &mut self,
        name: &UserName,
        password: &Password,
    ) -> Result<(termirust_sync_protocol::Endpoint, Locker)> {
        for _ in 0..3 {
            match prove(self.vault, self.remote.transport, name, password) {
                Err(Error::Busy { wait }) => self.remote.pause(wait.min(60))?,
                result => return result,
            }
        }
        prove(self.vault, self.remote.transport, name, password)
    }
}
