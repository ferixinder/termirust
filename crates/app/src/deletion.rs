//! Deletes entries together with what only they use.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use termirust_vault::{
    Forward, Group, GroupId, Host, Identity, KnownHost, Proxy, Result, SessionLog, Settings,
    Snippet, SshKey, WorkspaceTemplate, Writer,
};

use crate::editor::Item;
use crate::store::Data;

/// The entries with everything inside of the groups among them.
pub fn with_content(items: &HashSet<Item>, data: &Data) -> HashSet<Item> {
    let mut all = items.clone();
    loop {
        let inside = |group: Option<GroupId>| group.is_some_and(|g| all.contains(&Item::Group(g)));
        let groups = data.groups.iter().filter(|g| inside(g.parent));
        let hosts = data.hosts.iter().filter(|h| inside(h.group));
        let found: Vec<_> = groups
            .map(|g| Item::Group(g.id))
            .chain(hosts.map(|h| Item::Host(h.id)))
            .filter(|item| !all.contains(item))
            .collect();
        if found.is_empty() {
            return all;
        }
        all.extend(found);
    }
}

/// Everything is read again in here: syncing can have changed it since the user looked.
/// Returns how many entries stay because others still use them. `logs` is where the
/// recordings are.
pub fn delete(w: &Writer<'_>, items: &HashSet<Item>, logs: Option<&Path>) -> Result<usize> {
    // Logins that were entered in a host or group go with it.
    let mut own = HashSet::new();
    let mut used: Vec<Settings> = Vec::new();

    let groups = w.list::<Group>()?;
    let parents: HashMap<_, _> = groups.iter().map(|g| (g.id, g.parent)).collect();
    // The content moves to the next group that stays.
    let place = |group: Option<GroupId>| {
        let mut next = group;
        // Groups inside each other must not keep this going forever.
        for _ in 0..=parents.len() {
            match next {
                Some(id) if items.contains(&Item::Group(id)) => {
                    next = parents.get(&id).copied().flatten();
                }
                _ => return next,
            }
        }
        None
    };
    for mut group in groups {
        if items.contains(&Item::Group(group.id)) {
            own.extend(group.settings.identity);
            w.delete::<Group>(group.id.uuid())?;
            continue;
        }
        let parent = place(group.parent);
        if parent != group.parent {
            group.parent = parent;
            w.put(&group)?;
        }
        used.push(group.settings);
    }
    let mut hosts = HashSet::new();
    for mut host in w.list::<Host>()? {
        if items.contains(&Item::Host(host.id)) {
            own.extend(host.settings.identity);
            hosts.insert(host.id);
            w.delete::<Host>(host.id.uuid())?;
            continue;
        }
        let group = place(host.group);
        if group != host.group {
            host.group = group;
            w.put(&host)?;
        }
        used.push(host.settings);
    }
    for forward in w.list::<Forward>()? {
        if hosts.contains(&forward.host) || items.contains(&Item::Forward(forward.id)) {
            w.delete::<Forward>(forward.id.uuid())?;
        }
    }

    let mut kept = 0;
    let mut keys = HashSet::new();
    for identity in w.list::<Identity>()? {
        let id = identity.id;
        let is_wanted = items.contains(&Item::Identity(id));
        // It may have got a name or another user by now.
        let is_own = own.contains(&id) && identity.label.is_empty();
        let is_used = used.iter().any(|settings| settings.identity == Some(id));
        if (is_wanted || is_own) && !is_used {
            w.delete::<Identity>(id.uuid())?;
        } else {
            kept += usize::from(is_wanted);
            keys.extend(identity.key);
        }
    }
    for key in w.list::<SshKey>()? {
        match (items.contains(&Item::Key(key.id)), keys.contains(&key.id)) {
            (true, true) => kept += 1,
            (true, false) => w.delete::<SshKey>(key.id.uuid())?,
            _ => {}
        }
    }
    for proxy in w.list::<Proxy>()? {
        // Connecting without the proxy could reveal what it is meant to hide.
        let is_used = used.iter().any(|settings| settings.proxy == Some(proxy.id));
        match (items.contains(&Item::Proxy(proxy.id)), is_used) {
            (true, true) => kept += 1,
            (true, false) => w.delete::<Proxy>(proxy.id.uuid())?,
            _ => {}
        }
    }
    for item in items {
        match item {
            Item::Snippet(id) => w.delete::<Snippet>(id.uuid())?,
            Item::KnownHost(id) => w.delete::<KnownHost>(id.uuid())?,
            Item::Template(id) => w.delete::<WorkspaceTemplate>(id.uuid())?,
            _ => {}
        }
    }
    if items.iter().any(|item| matches!(item, Item::Log(_))) {
        for log in w.list::<SessionLog>()? {
            if items.contains(&Item::Log(log.id)) {
                w.delete::<SessionLog>(log.id.uuid())?;
                // Without its key the file is worthless, so a leftover does no harm.
                logs.map_or(Ok(()), |dir| log.delete(dir))?;
            }
        }
    }
    Ok(kept)
}
