//! Brings the vault and the accepted state of the account together.
//!
//! For each record there are three versions: the accepted one from before, the accepted one
//! from now, and the one in the vault. Whichever side changed wins. When both did, the vault
//! keeps its version until the user has chosen.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use termirust_sync_protocol::records::{
    Device, Edit, Kind, MAX_CHANGES, MAX_EDITS, Reference, State, Value, encode_changes,
};
use termirust_sync_protocol::{Hash, Id, hash};
use termirust_vault::Writer;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::convert::{Local, Locals, delete, read_all};
use crate::scope::{Scope, staying};
use crate::{Error, Result};

/// Which records of the vault and of the account belong together. Ids of the account are
/// different, so that a restored or copied vault never claims records of another one.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Links {
    /// From ids of the vault to those of the account.
    pub(crate) ids: BTreeMap<Uuid, Uuid>,
    /// Records that changed on both sides, with a fingerprint of the last common version.
    conflicts: BTreeMap<Uuid, Option<Hash>>,
    /// Secrets that stay here because they were kept out when another device turned syncing
    /// of secrets on. They go out once the user changes them.
    withheld: BTreeMap<Uuid, Hash>,
    /// The same for records in a conflict, once the account has another secret for them. The
    /// user sees both then, but a restored or second record must not bring ours along.
    set_aside: BTreeMap<Uuid, Hash>,
    /// The same for records that have no id for the account, by their ids in the vault.
    #[serde(default)]
    held: BTreeMap<Uuid, Hash>,
    /// What the user took out of the account while the others can still use it. From ids of
    /// the account to those of the vault.
    #[serde(default)]
    detached: BTreeMap<Uuid, Uuid>,
}

/// A record that changed on both sides. `None` stands for a deletion.
pub struct Conflict {
    pub id: Id,
    pub kind: Kind,
    /// Without secrets when they are not synced.
    pub mine: Option<Value>,
    pub theirs: Option<Value>,
    /// Identifies the secrets here, which are not in `mine` when they are not synced.
    secrets: Option<Hash>,
}

impl Conflict {
    /// Identifies what the user sees and decides about.
    pub fn print(&self) -> Hash {
        let print = |value: &Option<Value>| value.as_ref().map(Value::print).unwrap_or_default();
        let secrets = self.secrets.unwrap_or_default();
        hash(&[print(&self.mine), print(&self.theirs), secrets].concat())
    }
}

/// What happened to syncing of secrets between two states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preference {
    /// Nothing besides what the states show.
    Same,
    /// The user turned it on or off here, so this device sends its own secrets.
    Chosen,
    /// It was changed, maybe back to what it was.
    Flipped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Mine,
    Theirs,
    /// Theirs, and mine as a new record.
    Both,
}

/// Changes to send next.
pub struct Batch {
    /// `None` when there is nothing to send.
    pub changes: Option<Zeroizing<Vec<u8>>>,
    /// Records of the vault that are too large to sync.
    pub too_large: Vec<Uuid>,
}

pub(crate) fn outer(id: Id) -> Uuid {
    Uuid::from_bytes(id.bytes())
}

pub(crate) fn inner(id: Uuid) -> Result<Id> {
    Ok(Id::new(id.into_bytes())?)
}

fn value(state: &State, id: Id) -> Option<&Value> {
    state.row(id)?.value()
}

/// Identifies the secrets of a version of the account.
fn secrets(value: &Value) -> Option<Hash> {
    Local::from_wire(value.clone(), Uuid::nil(), None, &|_| None, false)?.secrets()
}

/// The vault next to the links, for one direction of work.
struct View<'a> {
    links: &'a mut Links,
    locals: Locals,
    /// From ids of the account to those of the vault.
    names: BTreeMap<Id, Uuid>,
}

impl<'a> View<'a> {
    /// Gives every record an id for the account that can be synced and does not stay here.
    fn new(writer: &Writer<'_>, links: &'a mut Links, state: &State) -> Result<Self> {
        let locals = read_all(writer)?;
        let mut names = BTreeMap::new();
        for (local, wire) in &links.ids {
            names.insert(inner(*wire)?, *local);
        }
        let mut scope = Scope::load(writer)?;
        scope.note(writer, &locals, &links.ids)?;
        let staying = staying(&locals, &links.ids, &scope);
        for (id, local) in &locals {
            if links.ids.contains_key(id) || staying.contains(id) || !local.is_synced() {
                continue;
            }
            // Two devices that trust the same key share one claim.
            let same = |other: &Id| {
                let mine = local.to_wire(*other, &|_| None, false);
                !names.contains_key(other) && mine.as_ref() == value(state, *other)
            };
            let known = (local.kind() == Kind::KnownHost)
                .then(|| state.rows().map(|(id, _)| id).find(same))
                .flatten();
            let wire = known.map_or_else(Id::generate, Ok)?;
            links.assign(*id, outer(wire));
            names.insert(wire, *id);
        }
        Ok(Self {
            links,
            locals,
            names,
        })
    }

    fn local(&self, id: Id) -> Option<&Local> {
        self.locals.get(self.names.get(&id)?)
    }

    /// The vault's version of a record of the account.
    fn mine(&self, id: Id, secrets: bool) -> Option<Value> {
        let local = self.local(id)?;
        let find = |id: Uuid| {
            let wire = self.links.ids.get(&id)?;
            let is_there = match self.locals.get(&id) {
                Some(target) => target.is_synced(),
                // Deleted here, but the user may still take it back.
                None => self.links.conflicts.contains_key(wire),
            };
            inner(*wire).ok().filter(|_| is_there).map(Reference)
        };
        let withheld = self.links.withheld.get(&outer(id)).copied();
        let secrets = secrets && (withheld.is_none() || withheld != local.secrets());
        local.to_wire(id, &find, secrets)
    }

    fn unlink(&mut self, id: Id) {
        if let Some(local) = self.names.remove(&id) {
            self.links.ids.remove(&local);
        }
        self.links.withheld.remove(&outer(id));
        self.links.set_aside.remove(&outer(id));
        self.links.conflicts.remove(&outer(id));
        self.links.detached.remove(&outer(id));
    }

    /// The secret of a record that the user has not agreed to send. A changed one does not
    /// count.
    fn kept_out(&self, id: Id) -> Option<Hash> {
        let mine = self.local(id).and_then(Local::secrets);
        let id = outer(id);
        let secrets = self.links.withheld.get(&id);
        let secrets = secrets.or(self.links.set_aside.get(&id)).copied();
        secrets.filter(|secrets| mine == Some(*secrets))
    }

    /// Continues a record under a new id. A secret that was kept out stays out.
    fn renew(&mut self, id: Id) -> Result<()> {
        let local = self.names.get(&id).copied();
        let withheld = self.kept_out(id);
        self.unlink(id);
        match local {
            Some(local) => self.link(local, withheld),
            None => Ok(()),
        }
    }

    /// Syncs a record that the account does not know yet, but not this secret of it.
    fn link(&mut self, local: Uuid, withheld: Option<Hash>) -> Result<()> {
        let id = Id::generate()?;
        self.links.assign(local, outer(id));
        self.names.insert(id, local);
        if let Some(secrets) = withheld {
            self.links.withheld.insert(outer(id), secrets);
        }
        Ok(())
    }

    /// Takes a version of the account over into the vault.
    fn accept(
        &mut self,
        writer: &Writer<'_>,
        id: Id,
        kind: Kind,
        theirs: Option<&Value>,
        keep: bool,
    ) -> Result<()> {
        self.links.conflicts.remove(&outer(id));
        // A missing secret says nothing when this device never showed its own.
        let keep = keep || self.links.withheld.contains_key(&outer(id));
        let Some(local) = self.names.get(&id).copied() else {
            return Ok(());
        };
        // From now on this is the record here, and not the one that was taken out before.
        self.links.detached.remove(&outer(id));
        let Some(theirs) = theirs else {
            if self.locals.remove(&local).is_some() {
                delete(writer, kind, local)?;
            }
            self.unlink(id);
            return Ok(());
        };
        let find = |id: Reference| self.names.get(&id.0).copied();
        let old = self.locals.get(&local);
        if let Some(record) = Local::from_wire(theirs.clone(), local, old, &find, keep) {
            record.put(writer)?;
            self.locals.insert(local, record);
        }
        Ok(())
    }

    /// Cleans up what still pointed to deleted records, as deleting them here does.
    fn repair(&mut self, writer: &Writer<'_>) -> Result<()> {
        let mut ids: BTreeSet<Uuid> = self.locals.keys().copied().collect();
        // Until the user has chosen, a deleted record in a conflict can come back.
        let open = |wire: &Uuid| self.links.conflicts.contains_key(wire);
        let open = self.links.ids.iter().filter(|(_, wire)| open(wire));
        ids.extend(open.map(|(local, _)| *local));
        let mut orphans = Vec::new();
        for (id, local) in &mut self.locals {
            let group = match local {
                Local::Host(host) => &mut host.group,
                Local::Group(group) => &mut group.parent,
                Local::Forward(forward) => {
                    if !ids.contains(&forward.host.uuid()) {
                        orphans.push(*id);
                    }
                    continue;
                }
                _ => continue,
            };
            if group.is_some_and(|group| !ids.contains(&group.uuid())) {
                *group = None;
                local.put(writer)?;
            }
        }
        for id in orphans {
            self.locals.remove(&id);
            delete(writer, Kind::Forward, id)?;
        }
        Ok(())
    }
}

impl View<'_> {
    /// What the vault lacks of this version of the account. Groups that are gone are cleaned up
    /// instead, but one that only stays here can be what its hosts connect through.
    fn lacks(&self, theirs: &Value) -> Vec<Id> {
        // A forward is cleaned up together with its host.
        if matches!(theirs, Value::Forward(_)) {
            return Vec::new();
        }
        let detached = &self.links.detached;
        let used = theirs.references().into_iter();
        let used = used.filter(|(kind, id)| {
            let is_asked = *kind != Kind::Group || detached.contains_key(&outer(*id));
            is_asked && self.local(*id).is_none()
        });
        used.map(|(_, id)| id).collect()
    }

    /// Others can start to use a record that the user has just taken out of the account. It
    /// stays there then, because connecting without a proxy could reveal what it hides. One
    /// that has changed here since `old` does not come back like this: what is private would
    /// go out with it.
    fn take_back(&mut self, old: &State, theirs: &Value) {
        let used = |value: &Value| match value {
            Value::Forward(_) => Vec::new(),
            value => value.references(),
        };
        let mut next = used(theirs);
        let mut back = BTreeMap::new();
        while let Some((_, id)) = next.pop() {
            let Some(local) = self.links.detached.get(&outer(id)).copied() else {
                continue;
            };
            if !self.locals.contains_key(&local) || self.links.ids.contains_key(&local) {
                continue;
            }
            if let Some(placeholder) = self.names.insert(id, local) {
                self.links.ids.remove(&placeholder);
            }
            self.links.detached.remove(&outer(id));
            self.links.assign(local, outer(id));
            back.insert(id, local);
            next.extend(value(old, id).map(used).unwrap_or_default());
        }
        // They are compared together, because they can refer to each other.
        let is_changed = |view: &Self, id: Id| {
            // What it started to use here is not in the version for the account.
            let used = view.local(id).into_iter();
            let mut used = used.flat_map(|local| local.uses().into_iter().chain(local.above()));
            let mine = view.mine(id, old.secrets());
            used.any(|id| !view.links.ids.contains_key(&id)) || mine.as_ref() != value(old, id)
        };
        while let Some(id) = back.keys().copied().find(|id| is_changed(self, *id)) {
            if let Some(local) = back.remove(&id)
                && let Some(placeholder) = self.links.detach(local)
            {
                self.names.insert(id, placeholder);
            }
        }
    }

    /// The user deleted something that others started to use at the same time, and decides
    /// again.
    fn ask_about(&mut self, state: &State, missing: Vec<Id>) -> Result<()> {
        for id in missing {
            if let Some(theirs) = value(state, id)
                && !self.links.conflicts.contains_key(&outer(id))
            {
                let mut base = theirs.clone();
                if !state.secrets() {
                    base.hide();
                }
                let base = base.fingerprint()?;
                self.links.conflicts.insert(outer(id), Some(base));
            }
        }
        Ok(())
    }

    /// Whether taking `theirs` over would drop or replace a secret that only this device
    /// has. That is up to the user. `before` is what the account had.
    fn costs_secret(
        &self,
        id: Id,
        before: Option<&Value>,
        theirs: Option<&Value>,
        keep: bool,
    ) -> bool {
        let Some(old) = self.local(id) else {
            return false;
        };
        let Some(secrets) = old.secrets() else {
            return false;
        };
        let Some(theirs) = theirs else {
            return before.and_then(self::secrets) != Some(secrets);
        };
        let next = Local::from_wire(theirs.clone(), Uuid::nil(), Some(old), &|_| None, keep);
        keep && next.is_some_and(|next| next.secrets() != Some(secrets))
    }

    /// Records that others deleted, but that something in the vault still uses.
    /// Connecting without a proxy, for example, could reveal what it is meant to hide.
    /// Groups and the forwards of a host are no such use: they are cleaned up.
    fn still_used(&self, deleted: &BTreeSet<Id>, replaced: &BTreeSet<Id>) -> BTreeSet<Id> {
        let kept = self.names.keys().filter(|id| !replaced.contains(id));
        let values = kept.filter_map(|id| self.mine(*id, false));
        let values = values.filter(|value| !matches!(value, Value::Forward(_)));
        let used = values.flat_map(|value| value.references());
        let used = used.filter(|(kind, id)| *kind != Kind::Group && deleted.contains(id));
        let used = used.map(|(_, id)| id);
        // What stays here has no id there.
        let ids = &self.links.ids;
        let here = self.locals.iter().filter(|(id, _)| !ids.contains_key(id));
        let here = here.flat_map(|(_, local)| local.uses());
        let here = here.filter_map(|id| inner(*ids.get(&id)?).ok());
        used.chain(here.filter(|id| deleted.contains(id))).collect()
    }
}

impl Links {
    /// Gives a record its id for the account. A secret that was kept out stays out.
    pub(crate) fn assign(&mut self, local: Uuid, id: Uuid) {
        self.ids.insert(local, id);
        if let Some(secrets) = self.held.remove(&local) {
            self.withheld.insert(id, secrets);
        }
    }

    /// For the account this is deleted. The vault keeps it. Returns what has its id now, as if
    /// there had been another record that is gone.
    pub(crate) fn detach(&mut self, local: Uuid) -> Option<Uuid> {
        let id = self.ids.remove(&local)?;
        let placeholder = Uuid::now_v7();
        self.ids.insert(placeholder, id);
        self.detached.insert(id, local);
        let secrets = self.withheld.remove(&id);
        if let Some(secrets) = secrets.or(self.set_aside.remove(&id)) {
            self.held.insert(local, secrets);
        }
        Some(placeholder)
    }

    /// The secrets that the user has not agreed to send, by their records in the vault.
    pub(crate) fn kept_out(&self) -> BTreeMap<Uuid, Hash> {
        let mut all = self.held.clone();
        for (local, id) in &self.ids {
            let secrets = self.withheld.get(id).or(self.set_aside.get(id));
            all.extend(secrets.map(|secrets| (*local, *secrets)));
        }
        all
    }

    /// For an account that the vault has not been in, or has left.
    pub(crate) fn holding(secrets: BTreeMap<Uuid, Hash>) -> Self {
        Self {
            held: secrets,
            ..Self::default()
        }
    }

    /// Deletes everything that the account has. What only this computer knows stays, but it
    /// cannot use the rest any more.
    pub fn wipe(&mut self, writer: &Writer<'_>, state: &State) -> Result<()> {
        // Before the view links what only looks the same, such as a host key trusted here.
        let linked: BTreeSet<Uuid> = self.ids.keys().copied().collect();
        let mut view = View::new(writer, self, state)?;
        let known = view.names.iter();
        let known = known.filter(|(id, local)| linked.contains(local) && state.row(**id).is_some());
        let known: Vec<_> = known.map(|(id, local)| (*id, *local)).collect();
        for (id, local) in &known {
            if let Some(record) = view.locals.remove(local) {
                delete(writer, record.kind(), *local)?;
            }
            view.unlink(*id);
        }
        for record in view.locals.values_mut() {
            let mut is_changed = false;
            for (_, local) in &known {
                is_changed |= record.forget(*local);
            }
            if is_changed {
                record.put(writer)?;
            }
        }
        view.repair(writer)
    }

    /// Takes over what changed between two accepted states.
    pub fn pull(
        &mut self,
        writer: &Writer<'_>,
        old: &State,
        new: &State,
        preference: Preference,
    ) -> Result<()> {
        let mut view = View::new(writer, self, new)?;
        let was_on = old.secrets() && preference != Preference::Flipped;
        if !new.secrets() {
            view.links.withheld.clear();
            view.links.set_aside.clear();
            view.links.held.clear();
        } else if !was_on && preference != Preference::Chosen {
            for id in view.names.keys().copied().collect::<Vec<_>>() {
                let mine = view.local(id).and_then(Local::secrets);
                // What the user entered while it was on is meant to be sent. Changes of
                // anything but the secret say nothing about that.
                let is_new = old.secrets() && mine != value(old, id).and_then(secrets);
                // Where the account has one, leaving ours out would delete it there.
                let theirs = value(new, id).and_then(secrets);
                if let Some(secrets) = mine.filter(|_| !is_new && mine != theirs) {
                    let kept = match theirs {
                        Some(_) => &mut view.links.set_aside,
                        None => &mut view.links.withheld,
                    };
                    kept.insert(outer(id), secrets);
                }
            }
            // The user can decide later to sync what stays here, but that is no decision
            // about the secrets.
            let links = &mut *view.links;
            let here = view.locals.iter();
            let here = here.filter(|(id, _)| !links.ids.contains_key(id));
            let here = here.filter_map(|(id, local)| Some((*id, local.secrets()?)));
            links.held.extend(here);
        }

        let changed: Vec<_> = new
            .rows()
            .filter(|(id, row)| row.kind() != Kind::Device && old.row(*id) != Some(*row))
            .collect();
        // No kind ever changes. If it does, it is not the same record.
        for (id, row) in &changed {
            if view
                .local(*id)
                .is_some_and(|local| local.kind() != row.kind())
            {
                view.renew(*id)?;
            }
        }
        // New records first, because the others can refer to them in any order.
        let mut added = BTreeSet::new();
        for (id, row) in &changed {
            let is_new = row.value().is_some() && row.kind() != Kind::KnownHost;
            if is_new && !view.names.contains_key(id) {
                let local = Uuid::now_v7();
                view.links.ids.insert(local, outer(*id));
                view.names.insert(*id, local);
                added.insert(*id);
            }
        }

        for (id, row) in &changed {
            if let Some(theirs) = row.value()
                && (added.contains(id) || view.local(*id).is_some())
            {
                view.take_back(old, theirs);
            }
        }

        // All are compared before any is changed: the comparison looks at references too.
        let mut accepted = Vec::new();
        for (id, row) in changed {
            let theirs = row.value();
            // The account has no secret here any more, so ours is as private as before.
            if theirs.is_some_and(|theirs| secrets(theirs).is_none())
                && let Some(kept) = view.kept_out(id).filter(|_| new.secrets())
            {
                view.links.set_aside.remove(&outer(id));
                view.links.withheld.insert(outer(id), kept);
            }
            let mine = view.mine(id, new.secrets());
            if row.kind() == Kind::KnownHost {
                // What this computer trusts only changes here. It sends a claim of its own.
                if mine.as_ref() != theirs {
                    view.unlink(id);
                }
                continue;
            }
            // Turning secrets off or on is no change of the records themselves.
            let secrets = was_on && new.secrets();
            let print = |value: Option<Value>| {
                let mut value = value;
                if let Some(value) = value.as_mut().filter(|_| !secrets) {
                    value.hide();
                }
                value.as_ref().map(Value::fingerprint).transpose()
            };
            let common = print(value(old, id).cloned())?;
            let open = view.links.conflicts.get(&outer(id)).copied();
            let base = open.unwrap_or(common);
            let before = print(view.mine(id, secrets))?;
            let same = open.is_none() && common == print(theirs.cloned())?;
            // Somebody went on from an older version. The user has agreed to that, but what
            // is lost there is still here.
            let is_older = old
                .row(id)
                .is_some_and(|before| before.revision() >= row.revision());
            let had_secret = value(old, id).is_some_and(|value| value.clone().hide());
            let keep = !new.secrets()
                || !was_on
                || !had_secret
                || view.links.withheld.contains_key(&outer(id));
            let costs_secret = view.costs_secret(id, value(old, id), theirs, keep);
            // With a secret from elsewhere the user has to see that ours is another one.
            if theirs.is_some_and(|value| value.clone().hide())
                && let Some(secrets) = view.links.withheld.remove(&outer(id))
            {
                view.links.set_aside.insert(outer(id), secrets);
            }
            if mine.as_ref() == theirs {
                view.links.conflicts.remove(&outer(id));
                if theirs.is_none() {
                    view.unlink(id);
                }
            } else if is_older {
                let theirs = print(theirs.cloned())?;
                view.links.conflicts.insert(outer(id), theirs);
            } else if costs_secret {
                view.links.conflicts.insert(outer(id), base);
            } else if added.contains(&id) || before == base {
                accepted.push((id, row, keep, base));
            } else if !same || theirs.is_some_and(|value| value.clone().hide()) {
                view.links.conflicts.insert(outer(id), base);
            }
        }
        loop {
            let deleted = accepted.iter().filter(|(_, row, ..)| row.value().is_none());
            let deleted = deleted.map(|(id, ..)| *id).collect();
            let replaced = accepted.iter().map(|(id, ..)| *id).collect();
            let used = view.still_used(&deleted, &replaced);
            if used.is_empty() {
                break;
            }
            for (id, _, _, base) in accepted.extract_if(.., |(id, ..)| used.contains(id)) {
                view.links.conflicts.insert(outer(id), base);
            }
        }
        let mut missing = Vec::new();
        for (id, row, keep, _) in accepted {
            view.accept(writer, id, row.kind(), row.value(), keep)?;
            missing.extend(row.value().map(|value| (id, value)));
        }
        // Some come in only now.
        missing.retain(|(id, _)| view.local(*id).is_some());
        let missing = missing.iter().flat_map(|(_, value)| view.lacks(value));
        let missing = missing.collect();
        view.ask_about(new, missing)?;
        let links = &mut *view.links;
        links
            .set_aside
            .retain(|id, _| links.conflicts.contains_key(id));
        view.repair(writer)
    }

    /// To be called instead of [`Self::pull`] for a batch this device sent itself.
    pub fn pushed(&mut self, state: &State) {
        let gone = |id: &Uuid| {
            let row = inner(*id).ok().and_then(|id| state.row(id));
            row.is_some_and(|row| row.value().is_none())
        };
        self.ids
            .retain(|_, id| !gone(id) || self.conflicts.contains_key(id));
        let known: BTreeSet<_> = self.ids.values().copied().collect();
        self.detached.retain(|id, _| known.contains(id));
        // Once the user has sent another secret, going back to the first one is a change too.
        self.withheld.retain(|id, _| {
            let theirs = inner(*id).ok().and_then(|id| value(state, id));
            theirs.and_then(secrets).is_none()
        });
    }

    pub fn conflicts(&mut self, writer: &Writer<'_>, state: &State) -> Result<Vec<Conflict>> {
        let mut view = View::new(writer, self, state)?;
        let ids: Vec<_> = view.links.conflicts.keys().copied().collect();
        let mut open = Vec::new();
        for id in ids {
            let id = inner(id)?;
            let theirs = value(state, id);
            let mine = view.mine(id, state.secrets());
            // The user may have made both the same in the meantime.
            if mine.as_ref() == theirs {
                view.links.conflicts.remove(&outer(id));
                if theirs.is_none() {
                    view.unlink(id);
                }
                continue;
            }
            // Nobody has it any more, so it is simply sent again.
            let Some(row) = state.row(id) else {
                view.links.conflicts.remove(&outer(id));
                continue;
            };
            open.push(Conflict {
                id,
                secrets: view.local(id).and_then(Local::secrets),
                kind: row.kind(),
                mine,
                theirs: theirs.cloned(),
            });
        }
        Ok(open)
    }

    /// Ends a conflict the way the user chose.
    pub fn resolve(
        &mut self,
        writer: &Writer<'_>,
        state: &State,
        id: Id,
        choice: Choice,
    ) -> Result<()> {
        let mut view = View::new(writer, self, state)?;
        if view.links.conflicts.remove(&outer(id)).is_none() {
            return Ok(());
        }
        let Some(row) = state.row(id) else {
            return Ok(());
        };
        let is_deleted = row.value().is_none();
        if choice == Choice::Mine || (choice == Choice::Both && is_deleted) {
            // A deleted record cannot come back, but its content can under another id.
            if is_deleted {
                view.renew(id)?;
            }
            // This is what the user wants to send, whatever it contains.
            view.links.set_aside.remove(&outer(id));
            return view.repair(writer);
        }
        if is_deleted && let Some(gone) = view.names.get(&id).copied() {
            // The others get these records without it too.
            for local in view.locals.values_mut() {
                if local.forget(gone) {
                    local.put(writer)?;
                }
            }
        }
        if choice == Choice::Both
            && let Some(mine) = view.local(id)
        {
            let copy = mine.copy();
            copy.put(writer)?;
            view.link(copy.id(), view.kept_out(id))?;
        }
        view.links.set_aside.remove(&outer(id));
        if let Some(theirs) = row.value() {
            view.take_back(state, theirs);
        }
        view.accept(writer, id, row.kind(), row.value(), !state.secrets())?;
        if let Some(theirs) = row.value() {
            let missing = view.lacks(theirs);
            view.ask_about(state, missing)?;
        }
        view.repair(writer)
    }

    /// The next changes of the vault that the account does not have yet. Each batch leaves
    /// the account in a valid state, so they can be sent one after another. `device` is what
    /// this one calls itself.
    pub fn changes(
        &mut self,
        writer: &Writer<'_>,
        state: &State,
        device: Option<Device>,
    ) -> Result<Batch> {
        let mut view = View::new(writer, self, state)?;
        view.break_cycles(writer, state)?;

        let mut puts = BTreeMap::new();
        let mut deletes = BTreeSet::new();
        let mut too_large = Vec::new();
        for (id, local) in &view.names {
            if view.links.conflicts.contains_key(&outer(*id)) {
                continue;
            }
            let theirs = value(state, *id);
            let mine = view.mine(*id, state.secrets());
            match mine {
                None if theirs.is_some() => {
                    deletes.insert(*id);
                }
                Some(mine) if theirs != Some(&mine) => match state.edit(*id, Some(mine.clone())) {
                    Ok(edit) => {
                        puts.insert(*id, (mine, edit));
                    }
                    Err(_) => too_large.push(*local),
                },
                _ => (),
            }
        }
        if let Some(device) = device {
            let (id, device) = (device.id.0, Value::Device(device));
            // Fails when another device deleted the name. That must not stop the rest.
            if value(state, id) != Some(&device)
                && let Ok(edit) = state.edit(id, Some(device.clone()))
            {
                puts.insert(id, (device, edit));
            }
        }
        drop_unresolved(state, &mut puts, &mut deletes);

        let needs = |id: Id| -> Vec<Id> {
            let refs = puts
                .get(&id)
                .map_or(Vec::new(), |(mine, _)| mine.references());
            let needed = refs.into_iter().map(|(_, id)| id);
            needed.filter(|id| puts.contains_key(id)).collect()
        };
        let mut chosen = Chosen::default();
        for unit in units(puts.keys().copied(), needs) {
            let size = unit.iter().map(|id| puts[id].1.size()).sum();
            if !chosen.add(unit, size)? {
                break;
            }
        }
        // A deleted record goes after or together with those that still refer to it.
        if chosen.ids.len() == puts.len() {
            let mut users: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
            for id in &deletes {
                for (_, used) in value(state, *id).map_or(Vec::new(), Value::references) {
                    if deletes.contains(&used) {
                        users.entry(used).or_default().push(*id);
                    }
                }
            }
            let needs = |id: Id| users.get(&id).cloned().unwrap_or_default();
            for unit in units(deletes.iter().copied(), needs) {
                let edits = unit.iter().map(|id| Ok(state.edit(*id, None)?.size()));
                let size = edits.sum::<Result<usize>>()?;
                if !chosen.add(unit, size)? {
                    break;
                }
            }
        }
        if chosen.ids.is_empty() {
            return Ok(Batch {
                changes: None,
                too_large,
            });
        }
        let edits = chosen.ids.iter().map(|id| match puts.remove(id) {
            Some((_, edit)) => Ok(edit),
            None => state.edit(*id, None),
        });
        let edits = edits.collect::<Result<Vec<Edit>, _>>()?;
        let changes = encode_changes(&edits)?;
        // Everything else was checked above, so only the size can be wrong.
        state.apply(edits).map_err(|_| Error::Full)?;
        Ok(Batch {
            changes: Some(changes),
            too_large,
        })
    }
}

impl View<'_> {
    /// Two devices can each move a group into the other one's. The group that this device
    /// moved goes to the top level then.
    fn break_cycles(&mut self, writer: &Writer<'_>, state: &State) -> Result<()> {
        let groups: Vec<Uuid> = self.locals.keys().copied().collect();
        for start in groups {
            let mut path = Vec::new();
            let mut next = Some(start);
            while let Some(id) = next.filter(|id| !path.contains(id)) {
                path.push(id);
                next = match self.locals.get(&id) {
                    Some(Local::Group(group)) => group.parent.map(|parent| parent.uuid()),
                    _ => None,
                };
            }
            let Some(entry) = next else {
                continue;
            };
            let begin = path.iter().position(|id| *id == entry).unwrap_or(0);
            let cycle = &path[begin..];
            let moved_here = |local: &&Uuid| {
                let id = self.links.ids.get(local).and_then(|id| inner(*id).ok());
                id.is_some_and(|id| self.mine(id, false).as_ref() != value(state, id))
            };
            let chosen = cycle.iter().find(moved_here).unwrap_or(&entry);
            if let Some(Local::Group(group)) = self.locals.get_mut(chosen) {
                group.parent = None;
                writer.put(&*group)?;
            }
        }
        Ok(())
    }
}

/// Keeps back what refers to a record that the account does not have, for example because it
/// is part of a conflict, and keeps records that others still need.
fn drop_unresolved(
    state: &State,
    puts: &mut BTreeMap<Id, (Value, Edit)>,
    deletes: &mut BTreeSet<Id>,
) {
    loop {
        let mut missing = BTreeSet::new();
        let mut needed = BTreeSet::new();
        let unchanged = state.rows().filter_map(|(id, row)| {
            let is_changed = puts.contains_key(&id) || deletes.contains(&id);
            row.value().filter(|_| !is_changed).map(|value| (id, value))
        });
        let changed = puts.iter().map(|(id, (value, _))| (*id, value));
        for (id, value) in unchanged.chain(changed) {
            for (_, used) in value.references() {
                if deletes.contains(&used) {
                    needed.insert(used);
                } else if !puts.contains_key(&used) && self::value(state, used).is_none() {
                    missing.insert(id);
                }
            }
        }
        // A group in a conflict still has its old place there.
        let parent = |id: Id| {
            let value = puts.get(&id).map(|(value, _)| value);
            match value.or_else(|| self::value(state, id)) {
                Some(Value::Group(group)) => group.parent.map(|parent| parent.0),
                _ => None,
            }
        };
        for start in puts.keys() {
            let mut path = BTreeSet::from([*start]);
            let mut next = parent(*start);
            while let Some(id) = next.filter(|id| path.insert(*id)) {
                next = parent(id);
            }
            if next == Some(*start) {
                missing.insert(*start);
            }
        }
        if missing.is_empty() && needed.is_empty() {
            return;
        }
        puts.retain(|id, _| !missing.contains(id));
        deletes.retain(|id| !needed.contains(id));
    }
}

/// Splits records into groups that must be sent together, in an order in which each group
/// only needs earlier ones. Only hosts that connect through each other end up together.
fn units(all: impl Iterator<Item = Id>, needs: impl Fn(Id) -> Vec<Id>) -> Vec<Vec<Id>> {
    let needs: BTreeMap<Id, Vec<Id>> = all.map(|id| (id, needs(id))).collect();
    let mut users: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
    let mut open: BTreeMap<Id, usize> = BTreeMap::new();
    for (id, needed) in &needs {
        open.insert(*id, needed.len());
        for needed in needed {
            users.entry(*needed).or_default().push(*id);
        }
    }
    let mut ready: Vec<Id> = Vec::new();
    ready.extend(
        open.iter()
            .filter(|(_, count)| **count == 0)
            .map(|(id, _)| *id),
    );
    let mut found = Vec::new();
    loop {
        let unit = match ready.pop() {
            Some(id) => vec![id],
            None => {
                // Everything left waits for a circle. The smallest closed set is one.
                let closed = |start: &Id| {
                    let mut set = BTreeSet::new();
                    let mut next = vec![*start];
                    while let Some(id) = next.pop() {
                        if open.contains_key(&id) && set.insert(id) {
                            next.extend(&needs[&id]);
                        }
                    }
                    set
                };
                match open.keys().map(closed).min_by_key(BTreeSet::len) {
                    Some(set) => set.into_iter().collect(),
                    None => return found,
                }
            }
        };
        for id in &unit {
            open.remove(id);
        }
        for user in unit.iter().filter_map(|id| users.get(id)).flatten() {
            if let Some(count) = open.get_mut(user) {
                *count -= 1;
                if *count == 0 {
                    ready.push(*user);
                }
            }
        }
        found.push(unit);
    }
}

#[derive(Default)]
struct Chosen {
    ids: BTreeSet<Id>,
    size: usize,
}

impl Chosen {
    /// Returns `false` when there is no room left in this batch.
    fn add(&mut self, unit: Vec<Id>, size: usize) -> Result<bool> {
        if self.ids.len() + unit.len() <= MAX_EDITS && self.size + size <= MAX_CHANGES {
            self.size += size;
            self.ids.extend(unit);
            return Ok(true);
        }
        if self.ids.is_empty() {
            return Err(Error::Full);
        }
        Ok(false)
    }
}
