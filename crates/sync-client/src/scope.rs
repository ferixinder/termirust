//! What stays on this computer although syncing is on.
//!
//! The user decides about hosts and groups. Everything else follows the hosts that use it.
//! A record that stays has no id for the account, so nothing can send it. One that has an id
//! is synced together with all that it needs, because without its proxy, for example, a host
//! would connect directly on the other computers.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use termirust_sync_protocol::Id;
use termirust_vault::{Vault, Writer};
use uuid::Uuid;

use crate::account::{Account, load_links, save_links};
use crate::convert::{Local, Locals, read_all};
use crate::merge::outer;
use crate::{Error, Hash, Links, Result, Status};

/// Outlives the account, so that joining one again does not send what should stay here.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Scope {
    /// Only what the user picks is synced. Otherwise everything but `kept`.
    pub picked: bool,
    /// Hosts and groups that the user wants only here, and what stayed because of them.
    pub kept: BTreeSet<Uuid>,
    /// Hosts and groups that the user wants everywhere.
    pub shared: BTreeSet<Uuid>,
    /// Secrets that the user had not agreed to send to this account when syncing was turned
    /// off.
    pub secrets: BTreeMap<Uuid, Hash>,
    pub account: Option<Uuid>,
}

impl Scope {
    pub fn load(writer: &Writer<'_>) -> Result<Self> {
        Ok(writer.sync_part("scope")?.unwrap_or_default())
    }

    fn save(&self, writer: &Writer<'_>) -> Result<()> {
        Ok(writer.put_sync_part("scope", self)?)
    }

    /// Marks what stays only because of something else, such as the identity of a kept host.
    /// It must not go out only because that host is deleted.
    pub fn note(
        &mut self,
        writer: &Writer<'_>,
        locals: &Locals,
        ids: &BTreeMap<Uuid, Uuid>,
    ) -> Result<()> {
        // The user has said nothing about what is only not picked.
        let marks = Self {
            picked: false,
            ..self.clone()
        };
        let count = self.kept.len();
        self.kept.extend(staying(locals, ids, &marks));
        match self.kept.len() == count {
            true => Ok(()),
            false => self.save(writer),
        }
    }

    /// What the user said about a host or a group, or about the closest group around it.
    fn is_kept(&self, locals: &Locals, id: Uuid) -> Option<bool> {
        let mut path = std::iter::once(id).chain(around(locals, id));
        path.find_map(|id| match self.kept.contains(&id) {
            true => Some(true),
            false => self.shared.contains(&id).then_some(false),
        })
    }
}

/// Forgets everything about syncing but what should stay here.
pub(crate) fn delete_sync(writer: &Writer<'_>) -> Result<()> {
    let mut scope = Scope::load(writer)?;
    if let Some(account) = Account::load(writer)? {
        scope.secrets = match account.state.secrets() {
            true => load_links(writer)?.kept_out(),
            // Another device can turn them on in the meantime.
            false => {
                let locals = read_all(writer)?.into_iter();
                let secrets = locals.filter_map(|(id, local)| Some((id, local.secrets()?)));
                secrets.collect()
            }
        };
        scope.account = Some(outer(account.context().account));
    }
    writer.delete_sync()?;
    match scope == Scope::default() {
        true => Ok(()),
        false => scope.save(writer),
    }
}

/// These and everything that they use, also through the groups around them.
fn with_needs(locals: &Locals, start: impl IntoIterator<Item = Uuid>) -> BTreeSet<Uuid> {
    let mut found = BTreeSet::new();
    let mut next: Vec<Uuid> = start.into_iter().collect();
    while let Some(id) = next.pop() {
        if let Some(local) = locals.get(&id)
            && found.insert(id)
        {
            next.extend(local.uses());
            next.extend(local.above());
        }
    }
    found
}

/// The groups around a record, the closest first.
fn around(locals: &Locals, id: Uuid) -> Vec<Uuid> {
    let mut path = Vec::new();
    let mut next = locals.get(&id).and_then(Local::above);
    while let Some(group) = next.filter(|group| !path.contains(group)) {
        path.push(group);
        next = locals.get(&group).and_then(Local::above);
    }
    path
}

fn is_place(local: &Local) -> bool {
    matches!(local, Local::Host(_) | Local::Group(_))
}

/// Adds to `kept` what connects through it, as long as `can` allows that.
fn add_users(locals: &Locals, kept: &mut BTreeSet<Uuid>, can: impl Fn(&Uuid) -> bool) {
    type Map = BTreeMap<Uuid, Vec<Uuid>>;
    fn of(map: &Map, id: &Uuid) -> Vec<Uuid> {
        map.get(id).cloned().unwrap_or_default()
    }
    let mut users: Map = BTreeMap::new();
    let mut members: Map = BTreeMap::new();
    for (id, local) in locals {
        for host in local.jump_hosts() {
            users.entry(host).or_default().push(*id);
        }
        if let Some(group) = local.above() {
            members.entry(group).or_default().push(*id);
        }
    }
    let mut found = BTreeSet::new();
    let mut next: Vec<Uuid> = kept.iter().flat_map(|id| of(&users, id)).collect();
    while let Some(id) = next.pop() {
        if !found.insert(id) {
            continue;
        }
        // Hosts take the jump hosts over from their groups.
        next.extend(of(&members, &id));
        if can(&id) && kept.insert(id) {
            next.extend(of(&users, &id));
        }
    }
}

/// Finds the port of a host key, which is part of what identifies it.
fn port(locals: &Locals, id: Uuid) -> u16 {
    let mut path = std::iter::once(id).chain(around(locals, id));
    path.find_map(|id| locals.get(&id)?.port()).unwrap_or(22)
}

/// The records that have no id for the account and get none.
pub(crate) fn staying(
    locals: &Locals,
    ids: &BTreeMap<Uuid, Uuid>,
    scope: &Scope,
) -> BTreeSet<Uuid> {
    let is_free = |id: &Uuid| !ids.contains_key(id);
    if !scope.picked && scope.kept.is_empty() {
        return BTreeSet::new();
    }
    let places = locals.iter().filter(|(_, local)| is_place(local));
    let said: BTreeMap<Uuid, bool> = places
        .filter_map(|(id, _)| Some((*id, scope.is_kept(locals, *id)?)))
        .collect();
    let mut kept: BTreeSet<Uuid> = scope.kept.iter().copied().filter(is_free).collect();
    // A group can have an id because of another host in it.
    let marked = said.iter().filter(|(id, kept)| **kept && is_free(id));
    kept.extend(marked.map(|(id, _)| *id));
    add_users(locals, &mut kept, is_free);

    let theirs = with_needs(locals, kept.iter().copied());
    let synced = locals.iter().filter(|(id, local)| match local {
        _ if !is_free(id) => true,
        Local::Forward(_) | Local::KnownHost(_) => false,
        _ if kept.contains(id) => false,
        _ => said.get(id) == Some(&false) || !scope.picked && !theirs.contains(id),
    });
    let mut synced = with_needs(locals, synced.map(|(id, _)| *id));

    // These say something about a host, which decides for them.
    let mut ours = BTreeSet::new();
    let mut others = BTreeSet::new();
    for (id, local) in locals {
        if let Local::Host(host) = local {
            let place = (host.address.to_ascii_lowercase(), port(locals, *id));
            match synced.contains(id) {
                true => others.insert(place),
                false => ours.insert(place),
            };
        }
    }
    let follow = locals.iter().filter(|(id, local)| match local {
        // Its host can come back because others use it, but they do not use the forward.
        Local::Forward(forward) => !kept.contains(id) && synced.contains(&forward.host.uuid()),
        Local::KnownHost(known) => {
            let place = (known.address.to_ascii_lowercase(), known.port);
            let is_ours = scope.picked || kept.contains(id) || ours.contains(&place);
            others.contains(&place) || !is_ours
        }
        _ => false,
    });
    let follow: Vec<Uuid> = follow.map(|(id, _)| *id).collect();
    synced.extend(follow);
    let staying = locals
        .iter()
        .filter(|(id, _)| is_free(id) && !synced.contains(id));
    staying.map(|(id, _)| *id).collect()
}

/// The hosts and groups among these, and those in the groups.
fn content(locals: &Locals, chosen: &[Uuid]) -> BTreeSet<Uuid> {
    let chosen: BTreeSet<Uuid> = chosen.iter().copied().collect();
    let places = locals.iter().filter(|(_, local)| is_place(local));
    let places = places.map(|(id, _)| *id);
    let is_in =
        |id: &Uuid| chosen.contains(id) || around(locals, *id).iter().any(|id| chosen.contains(id));
    places.filter(is_in).collect()
}

impl Links {
    /// Takes these out of the account, but not out of the vault. What connects through them
    /// follows, because it would need them there.
    pub(crate) fn keep(&mut self, writer: &Writer<'_>, chosen: &[Uuid]) -> Result<()> {
        let locals = read_all(writer)?;
        let mut kept = content(&locals, chosen);
        add_users(&locals, &mut kept, |_| true);

        let mut scope = Scope::load(writer)?;
        scope.kept.retain(|id| locals.contains_key(id));
        scope.kept.extend(&kept);
        let is_shared = |id: &Uuid| locals.contains_key(id) && !kept.contains(id);
        scope.shared.retain(is_shared);
        let forwards = locals.iter().filter_map(|(id, local)| match local {
            Local::Forward(forward) => kept.contains(&forward.host.uuid()).then_some(*id),
            _ => None,
        });
        for id in forwards.chain(kept.iter().copied()) {
            self.detach(id);
        }
        // A login that was entered directly on a host belongs to it. Nobody would find it in
        // the account, and this computer would lose it together with the account.
        let is_other = |id: &Uuid| self.ids.contains_key(id) || !scope.kept.contains(id);
        let others = locals.iter().filter(|(id, _)| is_other(id));
        let used: BTreeSet<Uuid> = others.flat_map(|(_, local)| local.uses()).collect();
        let own = kept.iter().flat_map(|id| locals[id].uses());
        for id in own.filter(|id| !used.contains(id)) {
            if matches!(&locals.get(&id), Some(Local::Identity(it)) if it.label.is_empty()) {
                self.detach(id);
                // The host may be gone before anything marks what it used.
                scope.kept.insert(id);
            }
        }
        scope.save(writer)
    }

    /// Syncs these from now on, whatever was said about them before.
    pub(crate) fn share(&mut self, writer: &Writer<'_>, chosen: &[Uuid]) -> Result<()> {
        let locals = read_all(writer)?;
        let mut scope = Scope::load(writer)?;
        let mut shared = content(&locals, chosen);
        scope.shared.extend(&shared);
        // These stayed because of something else, and can be meant on their own.
        let is_other = |id: &&Uuid| locals.get(id).is_some_and(|local| !is_place(local));
        shared.extend(chosen.iter().filter(is_other));
        for id in &shared {
            scope.kept.remove(id);
            if locals[id].is_synced() && !self.ids.contains_key(id) {
                self.assign(*id, outer(Id::generate()?));
            }
        }
        let forwards = locals.iter().filter(|(_, local)| match local {
            Local::Forward(forward) => shared.contains(&forward.host.uuid()),
            _ => false,
        });
        for (id, _) in forwards {
            scope.kept.remove(id);
        }
        // What they use goes out with them.
        for id in with_needs(&locals, shared) {
            if !is_place(&locals[&id]) {
                scope.kept.remove(&id);
            }
        }
        scope.save(writer)
    }
}

impl Status {
    /// Whether only what the user picks is synced. Can be said before there is an account.
    pub fn pick(vault: &Vault, picked: bool) -> Result<()> {
        vault.try_write(|w| {
            let mut scope = Scope::load(w)?;
            if scope.picked != picked {
                scope.picked = picked;
                scope.save(w)?;
            }
            Ok(())
        })
    }

    pub fn is_picked(vault: &Vault) -> Result<bool> {
        vault.try_write(|w| Ok(Scope::load(w)?.picked))
    }

    /// Hosts and groups that are no longer synced. They stay here and go everywhere else.
    /// Something that is being sent just now can still arrive there first.
    pub fn keep_here(vault: &Vault, ids: &[Uuid]) -> Result<()> {
        change(vault, |writer, links| links.keep(writer, ids))
    }

    /// Hosts and groups that are synced from now on.
    pub fn share(vault: &Vault, ids: &[Uuid]) -> Result<()> {
        change(vault, |writer, links| links.share(writer, ids))
    }
}

fn change(vault: &Vault, work: impl FnOnce(&Writer<'_>, &mut Links) -> Result<()>) -> Result<()> {
    vault.try_write(|w| {
        Account::load(w)?.ok_or(Error::Off)?;
        let mut links = load_links(w)?;
        work(w, &mut links)?;
        save_links(w, &links)
    })
}
