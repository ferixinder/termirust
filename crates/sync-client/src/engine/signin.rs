//! Setting and turning off the password that opens the account on a new computer.
use std::collections::BTreeSet;

use termirust_sync_protocol::signin::messages::{
    Entry, decode_registration_answer, encode_registration,
};
use termirust_sync_protocol::signin::{Locker, Password, Registration, UserName};
use termirust_sync_protocol::{Id, MAX_DEVICES};
use termirust_vault::Writer;
use uuid::Uuid;

use super::{Change, Engine, Report, Run};
use crate::account::{Account, SignIns, Wishes};
use crate::join::NewDeviceKeys;
use crate::merge::outer;
use crate::remote::Transport;
use crate::signin::{prove, strong};
use crate::{Error, Result};

/// The sign-in devices that somebody else has made. When a computer is stolen, it may have
/// set a password of its own.
pub(super) fn foreign(writer: &Writer<'_>, account: &Account) -> Result<BTreeSet<Uuid>> {
    let signins = SignIns::load(writer)?;
    let mut found: BTreeSet<Uuid> = account.signins().map(outer).collect();
    found.retain(|id| Some(*id) != signins.mine && !signins.drafts.contains_key(id));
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
            Ok(run.report())
        })
    }

    /// Until it has happened, also after a failure, nothing else is sent.
    pub fn turn_off_password(&mut self) -> Result<Report> {
        self.run(|run| {
            // Also when the server cannot be reached now.
            run.drop_signins()?;
            run.pull_all()?;
            run.drop_signins()?;
            let report = run.clean()?;
            match run.account.signins().next() {
                None => Ok(report),
                // Another computer has just set one.
                Some(_) => Err(Error::Busy { wait: 1 }),
            }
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

    /// Every sign-in device that is known by now has to go.
    fn drop_signins(&self) -> Result<()> {
        self.write(|w| {
            let mut wishes = Wishes::load(w)?;
            wishes.remove.extend(self.account.signins().map(outer));
            wishes.save(w)?;
            SignIns::default().save(w)
        })
    }

    /// Asks for the user name of a password that another computer has set.
    pub(super) fn name_signin(&mut self) -> Result<()> {
        let signins = self.write(SignIns::load)?;
        let known = signins.current.map(|(_, id)| id);
        let drafts = signins.drafts;
        let is_new = |id: Uuid| Some(id) != known && !drafts.contains_key(&id);
        let has_new = self.account.signins().map(outer).any(is_new);
        if has_new {
            self.ask_signin()?;
        }
        Ok(())
    }

    fn lists(&self, id: Id) -> bool {
        self.account.signins().any(|signin| signin == id)
    }

    fn note_draft(&self, id: Id, is_sent: bool) -> Result<()> {
        self.write(|w| {
            let mut signins = SignIns::load(w)?;
            signins.drafts.insert(outer(id), is_sent);
            signins.save(w)
        })
    }

    /// Removes the sign-in devices of passwords that the server cannot get any more.
    fn drop_drafts(&mut self) -> Result<()> {
        let is_left = self.write(|w| {
            let mut signins = SignIns::load(w)?;
            let unsent = signins.drafts.extract_if(.., |_, is_sent| !*is_sent);
            let unsent: BTreeSet<Uuid> = unsent.map(|(id, _)| id).collect();
            signins.save(w)?;
            let mut wishes = Wishes::load(w)?;
            let count = wishes.remove.len();
            let listed = self.account.signins().map(outer);
            wishes
                .remove
                .extend(listed.filter(|id| unsent.contains(id)));
            wishes.save(w)?;
            Ok(wishes.remove.len() > count)
        })?;
        if is_left {
            self.sync()?;
            if self.broken.is_some() {
                return Err(Error::Paused);
            }
        }
        Ok(())
    }

    fn set_password(&mut self, name: &UserName, password: &Password) -> Result<()> {
        self.sync()?;
        if self.broken.is_some() {
            return Err(Error::Paused);
        }
        // One that was sent can still arrive and replace the one before. So it only goes once
        // the new one works. Its keys are never used again either way.
        self.drop_drafts()?;
        // Before the new device is listed. See `keep_only`.
        let before = self.ask_signin()?.map(|(_, id)| id);
        let device = NewDeviceKeys::signin()?;
        self.note_draft(device.id, false)?;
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
        let old: Vec<Id> = self.account.signins().filter(|old| *old != id).collect();
        self.note_draft(id, true)?;
        match self.remote.signin_set(&self.keys, &entry.encode()?) {
            Err(Error::Refused(409)) => {
                // This was the answer, so it cannot arrive later.
                self.note_draft(id, false)?;
                self.pull_all()?;
                let now = self.ask_signin()?.map(|(_, id)| id);
                let is_taken = now == before && self.lists(id);
                self.drop_drafts()?;
                return Err(match is_taken {
                    true => Error::NameTaken,
                    // Another computer came first.
                    false => Error::Busy { wait: 1 },
                });
            }
            result => result?,
        }

        // The server could have stored anything, so it has to work before the old one goes.
        let (_, opened) = match self.prove(name, password) {
            // Another computer has replaced it already.
            Err(Error::WrongPassword) => return Err(Error::Busy { wait: 1 }),
            result => result?,
        };
        if opened.device != id || opened.genesis != self.account.genesis {
            return Err(Error::Rollback);
        }
        self.keep_only(id, &old)?;
        // Another computer can have set a password in the meantime. Success is only what is
        // still there now, alone.
        let now = self.ask_signin()?.map(|(_, id)| id);
        if now != Some(id) || self.account.signins().ne([id]) {
            return Err(Error::Busy { wait: 1 });
        }
        Ok(())
    }

    /// The new password works, so the `old` ones have to go. It is what the signed history
    /// listed before the server got the new one that counts, not what the server says.
    ///
    /// One that was listed later may be of another computer that is just replacing this
    /// password. Without it, neither of the two would work. Those in `old` cannot be: whoever
    /// made them asked for the entry before they were listed, and it is another one now.
    fn keep_only(&mut self, id: Id, old: &[Id]) -> Result<()> {
        self.write(|w| {
            let mut wishes = Wishes::load(w)?;
            wishes.remove.extend(old.iter().copied().map(outer));
            wishes.save(w)?;
            let mut signins = SignIns::load(w)?;
            signins.mine = Some(outer(id));
            signins.drafts.clear();
            signins.save(w)
        })?;
        self.sync()?;
        match self.broken.is_some() {
            true => Err(Error::Paused),
            false => Ok(()),
        }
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
