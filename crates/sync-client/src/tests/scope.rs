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

    /// Adds a host that was never synced.
    fn keep_before(&mut self, host: &Host, is_picked: bool) {
        Status::pick(&self.vault, is_picked).expect("picked");
        self.put(host);
        self.keep(&[host.id.uuid()]);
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

#[test]
fn a_secret_that_was_kept_out_stays_out_when_its_host_is_shared() {
    let mut account = Account::new(false);
    let (mut a, mut b) = (Device::new(), Device::new());
    let own = super::identity("secret");
    let mut only = host("only");
    only.settings.identity = Some(own.id);
    a.put(&own);
    a.put(&only);
    a.pick();
    a.sync(&mut account);
    // Somebody else turns syncing of secrets on.
    account.set_secrets(true);
    a.sync(&mut account);
    a.share(&[only.id.uuid()]);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.labels(), ["only"]);
    assert!(b.one::<Identity>().password.is_none());

    // It does not matter how often the user changes their mind.
    a.keep(&[only.id.uuid()]);
    a.sync(&mut account);
    a.share(&[only.id.uuid()]);
    a.sync(&mut account);
    b.sync(&mut account);
    assert!(b.one::<Identity>().password.is_none());
    assert!(a.one::<Identity>().password.is_some());
}

#[test]
fn a_new_user_of_a_kept_jump_host_brings_it_back() {
    let mut account = Account::new(true);
    let (mut a, mut b) = (Device::new(), Device::new());
    let folder = group("folder");
    let mut jump = host("jump");
    jump.group = Some(folder.id);
    a.put(&folder);
    a.put(&jump);
    a.sync(&mut account);
    b.sync(&mut account);

    a.keep(&[folder.id.uuid()]);
    let mut late = host("late");
    late.settings.jump_hosts = Some(vec![b.one::<Host>().id]);
    b.put(&late);
    b.sync(&mut account);
    a.sync(&mut account);
    b.sync(&mut account);
    assert!(a.open_conflicts(&account).is_empty());
    for device in [&a, &b] {
        assert_eq!(device.labels(), ["jump", "late"]);
        let all = device.all::<Host>();
        let jump = all.iter().find(|host| host.label == "jump").expect("there");
        let late = all.iter().find(|host| host.label == "late").expect("there");
        assert_eq!(late.settings.jump_hosts, Some(vec![jump.id]));
        assert_eq!(jump.group, Some(device.one::<Group>().id));
    }
}

#[test]
fn a_new_user_of_a_deleted_jump_host_is_a_question() {
    for choice in [Choice::Mine, Choice::Theirs] {
        let mut account = Account::new(true);
        let (mut a, mut b) = (Device::new(), Device::new());
        let jump = host("jump");
        a.put(&jump);
        a.sync(&mut account);
        b.sync(&mut account);
        a.vault.delete::<Host>(jump.id.uuid()).expect("deleted");
        let mut late = host("late");
        late.settings.jump_hosts = Some(vec![b.one::<Host>().id]);
        b.put(&late);
        b.sync(&mut account);
        a.sync(&mut account);
        b.sync(&mut account);
        assert_eq!(a.open_conflicts(&account).len(), 1);
        let used = |device: &Device| {
            let mut all = device.all::<Host>().into_iter();
            let late = all.find(|host| host.label == "late").expect("there");
            late.settings.jump_hosts.unwrap_or_default().len()
        };
        assert_eq!(used(&b), 1);
        a.resolve(&account, choice);
        a.sync(&mut account);
        b.sync(&mut account);
        let is_back = choice == Choice::Theirs;
        assert_eq!(b.labels().len(), 1 + usize::from(is_back));
        assert_eq!(a.labels(), b.labels());
        assert_eq!(used(&b), usize::from(is_back));
    }
}

#[test]
fn deleting_a_kept_host_does_not_send_what_it_used() {
    for is_picked in [false, true] {
        let mut account = Account::new(true);
        let mut a = Device::new();
        a.sync(&mut account);
        let own = identity("own");
        let mut only = host("only");
        only.settings.identity = Some(own.id);
        a.keep_before(&only, is_picked);
        a.put(&own);
        a.put(&known(&only.address));
        a.sync(&mut account);
        a.vault.delete::<Host>(only.id.uuid()).expect("deleted");
        a.sync(&mut account);
        Status::pick(&a.vault, false).expect("everything");
        a.sync(&mut account);
        assert_eq!(count(&account), 0);
        // But the user can still send it.
        a.share(&[own.id.uuid()]);
        a.sync(&mut account);
        assert_eq!(count(&account), 1);
    }
}

#[test]
fn a_host_key_follows_the_host_on_its_port() {
    let mut account = Account::new(true);
    let mut a = Device::new();
    let mut folder = group("folder");
    folder.settings.port = Some(2222);
    let mut only = host("only");
    only.group = Some(folder.id);
    let mut open = host("open");
    open.settings.port = Some(2200);
    a.put(&folder);
    a.keep_before(&only, false);
    a.put(&open);
    for port in [2222, 2200] {
        let mut known = known(&only.address);
        known.port = port;
        a.put(&known);
    }
    a.sync(&mut account);
    let rows = account.state().rows();
    let ports = rows.filter_map(|(_, row)| match row.value()? {
        Value::KnownHost(known) => Some(known.port),
        _ => None,
    });
    assert_eq!(ports.collect::<Vec<_>>(), [2200]);
}

#[test]
fn a_shared_group_counts_for_what_comes_into_it_later() {
    let mut account = Account::new(true);
    let mut a = Device::new();
    let folder = group("folder");
    a.put(&folder);
    a.pick();
    a.share(&[folder.id.uuid()]);
    a.sync(&mut account);
    let below = group_in("below", Some(folder.id));
    let mut first = host("first");
    first.group = Some(below.id);
    a.put(&below);
    a.put(&first);
    a.put(&host("outside"));
    a.sync(&mut account);
    assert_eq!(count(&account), 3);

    // The closest decision counts.
    a.keep(&[below.id.uuid()]);
    let mut second = host("second");
    second.group = Some(below.id);
    let mut third = host("third");
    third.group = Some(folder.id);
    a.put(&second);
    a.put(&third);
    a.sync(&mut account);
    assert_eq!(count(&account), 2);
}

#[test]
fn a_long_chain_of_jump_hosts_is_followed_quickly() {
    let mut account = Account::new(true);
    let mut a = Device::new();
    let mut last: Option<Host> = None;
    let mut first = None;
    a.vault
        .try_write(|w| {
            for number in 0..3000 {
                let mut next = host(&number.to_string());
                next.settings.jump_hosts = last.as_ref().map(|host| vec![host.id]);
                w.put(&next)?;
                first.get_or_insert(next.id);
                last = Some(next);
            }
            Ok::<_, crate::Error>(())
        })
        .expect("stored");
    let start = std::time::Instant::now();
    a.keep(&[first.expect("first").uuid()]);
    a.sync(&mut account);
    assert_eq!(count(&account), 0);
    assert!(start.elapsed().as_secs() < 20);
}

#[test]
fn what_changed_here_does_not_go_out_with_a_new_user_of_it() {
    for is_group in [false, true] {
        let mut account = Account::new(true);
        let (mut a, mut b) = (Device::new(), Device::new());
        let mut folder = group("folder");
        let mut jump = host("jump");
        a.put(&folder);
        a.put(&jump);
        a.sync(&mut account);
        b.sync(&mut account);
        let kept = match is_group {
            true => folder.id.uuid(),
            false => jump.id.uuid(),
        };
        a.keep(&[kept]);
        // Now this is private, together with what it starts to use.
        let own = identity("private");
        a.put(&own);
        jump.notes = "private".into();
        jump.settings.identity = Some(own.id);
        folder.settings.identity = Some(own.id);
        match is_group {
            true => a.put(&folder),
            false => a.put(&jump),
        }
        let mut late = host("late");
        match is_group {
            true => late.group = Some(b.one::<Group>().id),
            false => late.settings.jump_hosts = Some(vec![b.one::<Host>().id]),
        }
        b.put(&late);
        b.sync(&mut account);
        a.sync(&mut account);
        b.sync(&mut account);
        assert!(b.all::<Identity>().is_empty());
        assert!(b.all::<Host>().iter().all(|host| host.notes.is_empty()));
        assert_eq!(a.open_conflicts(&account).len(), 1);

        // The version of the others comes in beside the private one, and stays apart from it.
        a.resolve(&account, Choice::Theirs);
        late.id = HostId::new();
        late.label = "later".into();
        b.put(&late);
        b.sync(&mut account);
        a.sync(&mut account);
        b.sync(&mut account);
        assert!(a.open_conflicts(&account).is_empty());
        assert!(b.all::<Identity>().is_empty());
        assert!(b.all::<Host>().iter().all(|host| host.notes.is_empty()));
        let (hosts, groups) = (a.all::<Host>().len(), a.all::<Group>().len());
        assert_eq!((hosts, groups), if is_group { (3, 2) } else { (4, 1) });
        let all = a.all::<Host>().into_iter();
        let mut later = all.filter(|host| host.label.starts_with("late"));
        let is_whole = |host: Host| match is_group {
            true => host.group.is_some_and(|group| group != folder.id),
            false => host.settings.jump_hosts.is_some_and(|all| all != [jump.id]),
        };
        assert!(later.all(is_whole));
    }
}

#[test]
fn a_private_forward_stays_when_its_host_comes_back() {
    let mut account = Account::new(true);
    let (mut a, mut b) = (Device::new(), Device::new());
    let jump = host("jump");
    a.put(&jump);
    a.sync(&mut account);
    b.sync(&mut account);
    a.keep(&[jump.id.uuid()]);
    a.put(&forward(&a));
    let mut late = host("late");
    late.settings.jump_hosts = Some(vec![b.one::<Host>().id]);
    b.put(&late);
    b.sync(&mut account);
    a.sync(&mut account);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.labels(), ["jump", "late"]);
    assert!(b.all::<Forward>().is_empty());
    assert_eq!(a.all::<Forward>().len(), 1);
    a.share(&[jump.id.uuid()]);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.all::<Forward>().len(), 1);
}

#[test]
fn a_login_entered_on_a_kept_host_stays_with_it() {
    let mut account = Account::new(true);
    let (mut a, mut b) = (Device::new(), Device::new());
    let (own, both, listed) = (identity(""), identity(""), identity("listed"));
    let with = |label: &str, login: &Identity| {
        let mut host = host(label);
        host.settings.identity = Some(login.id);
        host
    };
    let only = with("only", &own);
    let hosts = [&only, &with("one", &both), &with("two", &both)];
    let listed_host = with("listed", &listed);
    for login in [&own, &both, &listed] {
        a.put(login);
    }
    for host in hosts.into_iter().chain([&listed_host]) {
        a.put(host);
    }
    a.sync(&mut account);
    b.sync(&mut account);
    let kept = [&only, hosts[1], &listed_host].map(|host| host.id.uuid());
    a.keep(&kept);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.labels(), ["two"]);
    // The one of the host that is still synced, and the one that the user sees in a list.
    let mut logins: Vec<_> = b.all::<Identity>().into_iter().map(|i| i.label).collect();
    logins.sort();
    assert_eq!(logins, ["", "listed"]);
    // Here nothing changes, also when the account goes.
    assert_eq!(a.all::<Identity>().len(), 3);
    assert!(!a.links.ids.contains_key(&own.id.uuid()));

    a.share(&[only.id.uuid()]);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.labels(), ["only", "two"]);
    let hosts = b.all::<Host>();
    let back = hosts.iter().find(|host| host.label == "only");
    let login = back.and_then(|host| host.settings.identity);
    let there = b.all::<Identity>();
    assert!(
        there
            .iter()
            .any(|it| Some(it.id) == login && it.password.is_some())
    );
}

#[test]
fn a_login_of_several_hosts_stays_with_the_last_one() {
    let mut account = Account::new(true);
    let (mut a, mut b) = (Device::new(), Device::new());
    let login = identity("");
    a.put(&login);
    let [one, two] = ["one", "two"].map(|label| {
        let mut host = host(label);
        host.settings.identity = Some(login.id);
        a.put(&host);
        host
    });
    a.sync(&mut account);
    b.sync(&mut account);
    a.keep(&[one.id.uuid()]);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.all::<Identity>().len(), 1);

    a.keep(&[two.id.uuid()]);
    // Before anything is sent, nothing refers to it any more.
    for host in [&one, &two] {
        a.vault.delete::<Host>(host.id.uuid()).expect("deleted");
    }
    assert_eq!(a.all::<Identity>().len(), 1);
    a.sync(&mut account);
    b.sync(&mut account);
    assert!(b.all::<Identity>().is_empty());
    assert_eq!(count(&account), 0);
}
