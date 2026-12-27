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
use crate::{Error, Links, Result, Status};

/// Outlives the account, so that joining one again does not send what should stay here.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Scope {
    /// Only what the user picks is synced. Otherwise everything but `kept`.
    pub picked: bool,
    /// Hosts and groups that the user wants only here.
    pub kept: BTreeSet<Uuid>,
}

impl Scope {
    pub fn load(writer: &Writer<'_>) -> Result<Self> {
        Ok(writer.sync_part("scope")?.unwrap_or_default())
    }

    fn save(&self, writer: &Writer<'_>) -> Result<()> {
        Ok(writer.put_sync_part("scope", self)?)
    }

    /// Marks the hosts that stay because of a group or a jump host. They must not go out only
    /// because that one is deleted.
    pub fn note(
        &mut self,
        writer: &Writer<'_>,
        locals: &Locals,
        staying: &BTreeSet<Uuid>,
    ) -> Result<()> {
        // Then the user has not said anything about them.
        if self.picked {
            return Ok(());
        }
        let count = self.kept.len();
        let hosts = staying
            .iter()
            .filter(|id| locals.get(id).is_some_and(is_host));
        self.kept.extend(hosts);
        match self.kept.len() == count {
            true => Ok(()),
            false => self.save(writer),
        }
    }
}

/// Forgets everything about syncing but what should stay here.
pub(crate) fn delete_sync(writer: &Writer<'_>) -> Result<()> {
    let scope = Scope::load(writer)?;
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

fn is_host(local: &Local) -> bool {
    matches!(local, Local::Host(_))
}

/// Adds to `kept` what connects through it, as long as `can` allows that.
fn add_users(locals: &Locals, kept: &mut BTreeSet<Uuid>, can: impl Fn(&Uuid, &Local) -> bool) {
    loop {
        let is_kept = |id: Uuid| {
            let own = locals.get(&id).map(Local::jump_hosts).unwrap_or_default();
            own.iter().any(|host| kept.contains(host))
        };
        let more = locals.iter().filter(|(id, local)| {
            let mut path = around(locals, **id).into_iter();
            !kept.contains(id)
                && can(id, local)
                && (is_kept(**id) || path.any(|group| kept.contains(&group) || is_kept(group)))
        });
        let more: Vec<Uuid> = more.map(|(id, _)| *id).collect();
        if more.is_empty() {
            return;
        }
        kept.extend(more);
    }
}

/// The records that have no id for the account and get none.
pub(crate) fn staying(
    locals: &Locals,
    ids: &BTreeMap<Uuid, Uuid>,
    scope: &Scope,
) -> BTreeSet<Uuid> {
    let is_free = |id: &Uuid| !ids.contains_key(id);
    if *scope == Scope::default() {
        return BTreeSet::new();
    }
    let mut kept: BTreeSet<Uuid> = scope.kept.iter().copied().filter(is_free).collect();
    if scope.picked {
        let hosts = locals
            .iter()
            .filter(|(id, local)| is_free(id) && is_host(local));
        kept.extend(hosts.map(|(id, _)| *id));
    }
    // A group can have an id because of another host in it.
    let marked = locals.keys().filter(|id| {
        let path = around(locals, **id);
        is_free(id) && path.iter().any(|group| scope.kept.contains(group))
    });
    kept.extend(marked);
    add_users(locals, &mut kept, |id, local| is_free(id) && is_host(local));

    let theirs = with_needs(locals, kept.iter().copied());
    let synced = locals.iter().filter(|(id, local)| match local {
        _ if !is_free(id) => true,
        Local::Forward(_) | Local::KnownHost(_) => false,
        _ => !scope.picked && !theirs.contains(id),
    });
    let mut synced = with_needs(locals, synced.map(|(id, _)| *id));

    // These say something about a host, which decides for them.
    let addresses = |is_synced: bool| -> BTreeSet<String> {
        let hosts = locals.iter().filter_map(|(id, local)| match local {
            Local::Host(host) if synced.contains(id) == is_synced => Some(host),
            _ => None,
        });
        hosts
            .map(|host| host.address.to_ascii_lowercase())
            .collect()
    };
    let (ours, others) = (addresses(false), addresses(true));
    let follow = locals.iter().filter(|(_, local)| match local {
        Local::Forward(forward) => synced.contains(&forward.host.uuid()),
        Local::KnownHost(known) => {
            let address = known.address.to_ascii_lowercase();
            others.contains(&address) || !scope.picked && !ours.contains(&address)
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

impl Links {
    /// Takes these out of the account, but not out of the vault. What connects through them
    /// follows, because it would need them there.
    pub(crate) fn keep(&mut self, writer: &Writer<'_>, chosen: &[Uuid]) -> Result<()> {
        let locals = read_all(writer)?;
        let is_place = |local: &Local| matches!(local, Local::Host(_) | Local::Group(_));
        let mut kept: BTreeSet<Uuid> = chosen.iter().copied().collect();
        kept.retain(|id| locals.get(id).is_some_and(is_place));
        add_users(&locals, &mut kept, |_, local| is_place(local));

        let mut scope = Scope::load(writer)?;
        scope.kept.retain(|id| locals.contains_key(id));
        scope.kept.extend(&kept);
        scope.save(writer)?;
        let forwards = locals.iter().filter_map(|(id, local)| match local {
            Local::Forward(forward) => kept.contains(&forward.host.uuid()).then_some(*id),
            _ => None,
        });
        for id in forwards.chain(kept.iter().copied()) {
            self.detach(id);
        }
        Ok(())
    }

    /// Syncs these from now on, whatever was said about them before.
    pub(crate) fn share(&mut self, writer: &Writer<'_>, chosen: &[Uuid]) -> Result<()> {
        let locals = read_all(writer)?;
        let mut scope = Scope::load(writer)?;
        for (id, local) in &locals {
            let is_chosen = |id: &Uuid| chosen.contains(id);
            if !is_chosen(id) && !around(&locals, *id).iter().any(is_chosen) {
                continue;
            }
            scope.kept.remove(id);
            let is_place = matches!(local, Local::Host(_) | Local::Group(_));
            if is_place && local.is_synced() && !self.ids.contains_key(id) {
                self.ids.insert(*id, outer(Id::generate()?));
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
