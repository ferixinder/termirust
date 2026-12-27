//! What stays on this computer.
use super::*;
use crate::Status;

fn group_in(label: &str, parent: Option<GroupId>) -> Group {
    Group {
        parent,
        ..group(label)
    }
}

fn identity(label: &str) -> Identity {
    Identity {
        label: label.into(),
        ..super::identity("secret")
    }
}

fn proxy(label: &str) -> Proxy {
    Proxy {
        id: ProxyId::new(),
        label: label.into(),
        kind: ProxyKind::Socks5,
        address: "proxy.example".into(),
        port: 1080,
        command: String::new(),
        username: String::new(),
        password: None,
    }
}

fn known(address: &str) -> KnownHost {
    KnownHost {
        id: KnownHostId::new(),
        address: address.into(),
        port: 22,
        key: KEY.into(),
    }
}

impl Device {
    /// Before there is an account.
    fn pick(&self) {
        Status::pick(&self.vault, true).expect("picked");
    }

    fn keep(&mut self, ids: &[uuid::Uuid]) {
        let links = &mut self.links;
        self.vault.try_write(|w| links.keep(w, ids)).expect("kept");
    }

    fn share(&mut self, ids: &[uuid::Uuid]) {
        let links = &mut self.links;
        self.vault
            .try_write(|w| links.share(w, ids))
            .expect("shared");
    }

    fn labels(&self) -> Vec<String> {
        let mut labels: Vec<_> = self.all::<Host>().into_iter().map(|h| h.label).collect();
        labels.sort();
        labels
    }
}

/// How many records the account has.
fn count(account: &Account) -> usize {
    let rows = account.state().rows();
    rows.filter(|(_, row)| row.value().is_some()).count()
}

#[test]
fn a_picked_host_brings_what_it_needs_and_nothing_else() {
    let mut account = Account::new(true);
    let (mut a, mut b) = (Device::new(), Device::new());
    let folder = group("folder");
    let (mine, other) = (identity("mine"), identity("other"));
    let jump = host("jump");
    let mut picked = host("picked");
    picked.address = "picked.example".into();
    picked.group = Some(folder.id);
    picked.settings.identity = Some(mine.id);
    picked.settings.jump_hosts = Some(vec![jump.id]);
    let mut private = host("private");
    private.address = "private.example".into();
    private.group = Some(folder.id);
    private.settings.identity = Some(other.id);
    a.put(&folder);
    a.put(&mine);
    a.put(&other);
    for host in [&jump, &picked, &private] {
        a.put(host);
    }
    a.put(&known("PICKED.example"));
    a.put(&known("private.example"));
    a.pick();
    a.sync(&mut account);
    assert_eq!(count(&account), 0);

    a.share(&[picked.id.uuid()]);
    a.sync(&mut account);
    // The host, its jump host, identity, group and host key.
    assert_eq!(count(&account), 5);
    b.sync(&mut account);
    assert_eq!(b.labels(), ["jump", "picked"]);
    assert_eq!(b.one::<Identity>().label, "mine");

    // What comes from there stays synced, and what is new here does not go out.
    let mut changed = b.all::<Host>().remove(0);
    changed.notes = "changed".into();
    b.put(&changed);
    b.put(&host("from b"));
    a.put(&host("new"));
    b.sync(&mut account);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(a.labels(), ["from b", "jump", "new", "picked", "private"]);
    assert_eq!(b.labels(), ["from b", "jump", "picked"]);
    assert!(a.all::<Host>().iter().any(|host| host.notes == "changed"));

    // A synced host cannot work without what it uses, so that goes out with it.
    let late = proxy("late");
    picked.settings.proxy = Some(late.id);
    a.put(&late);
    a.put(&picked);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.one::<Proxy>().label, "late");
    let there = b.all::<Host>().into_iter();
    assert!(there.filter(|host| host.settings.proxy.is_some()).count() == 1);
}

#[test]
fn what_is_kept_here_goes_everywhere_else() {
    let mut account = Account::new(true);
    let (mut a, mut b) = (Device::new(), Device::new());
    let folder = group("folder");
    let below = group_in("below", Some(folder.id));
    let gate = host("gate");
    let mut inside = host("inside");
    inside.group = Some(below.id);
    let mut behind = host("behind");
    behind.settings.jump_hosts = Some(vec![inside.id]);
    a.put(&folder);
    a.put(&below);
    a.put(&inside);
    a.put(&forward(&a));
    a.put(&gate);
    a.put(&behind);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.labels(), ["behind", "gate", "inside"]);

    a.keep(&[folder.id.uuid()]);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.labels(), ["gate"]);
    assert!(b.all::<Group>().is_empty() && b.all::<Forward>().is_empty());
    assert_eq!(a.labels(), ["behind", "gate", "inside"]);
    assert_eq!(a.all::<Forward>().len(), 1);
    // New ones in the group stay here too, and so does what they alone use.
    let own = identity("own");
    let mut new = host("new");
    new.group = Some(below.id);
    new.settings.identity = Some(own.id);
    a.put(&own);
    a.put(&new);
    a.put(&host("elsewhere"));
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.labels(), ["elsewhere", "gate"]);
    assert!(b.all::<Identity>().is_empty());

    // Without the group they still stay.
    let mut alone = host("alone");
    alone.group = Some(below.id);
    a.put(&alone);
    a.sync(&mut account);
    alone.group = None;
    a.put(&alone);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.labels(), ["elsewhere", "gate"]);

    // And back again.
    a.share(&[folder.id.uuid()]);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.labels(), ["elsewhere", "gate", "inside", "new"]);
    a.share(&[behind.id.uuid()]);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.all::<Host>().len(), 5);
    let there = b.all::<Host>().into_iter();
    let there = there.filter(|host| host.settings.jump_hosts.is_some());
    assert_eq!(there.count(), 1);
}

#[test]
fn others_cannot_take_away_what_a_kept_host_uses() {
    let mut account = Account::new(true);
    let (mut a, mut b) = (Device::new(), Device::new());
    let hidden = proxy("hidden");
    let mut only = host("only");
    only.settings.proxy = Some(hidden.id);
    a.put(&hidden);
    a.put(&only);
    a.sync(&mut account);
    b.sync(&mut account);
    a.keep(&[only.id.uuid()]);
    a.sync(&mut account);
    b.sync(&mut account);
    let there = b.one::<Proxy>();
    b.vault.delete::<Proxy>(there.id.uuid()).expect("deleted");
    b.sync(&mut account);
    a.sync(&mut account);
    // The user decides.
    assert_eq!(a.open_conflicts(&account).len(), 1);
    assert_eq!(a.one::<Host>().settings.proxy, Some(a.one::<Proxy>().id));
}

#[test]
fn a_change_elsewhere_is_not_lost_by_keeping_a_host_here() {
    let mut account = Account::new(true);
    let (mut a, mut b) = (Device::new(), Device::new());
    a.put(&host("both"));
    a.sync(&mut account);
    b.sync(&mut account);
    let mut changed = b.one::<Host>();
    changed.notes = "from b".into();
    b.put(&changed);
    b.sync(&mut account);
    a.keep(&[a.one::<Host>().id.uuid()]);
    a.sync(&mut account);
    let open = a.open_conflicts(&account);
    assert_eq!(open.len(), 1);
    a.resolve(&account, Choice::Mine);
    a.sync(&mut account);
    b.sync(&mut account);
    assert!(b.all::<Host>().is_empty());
    assert_eq!(a.one::<Host>().notes, "");
}
