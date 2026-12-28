mod engine;
mod scope;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use termirust_sync_protocol::records::{State, Value, decode_changes};
use termirust_vault::{
    DeviceKeys, Forward, ForwardId, ForwardKind, Group, GroupId, Host, HostId, Identity,
    IdentityId, KeyId, KnownHost, KnownHostId, Opened, Protocol, Proxy, ProxyId, ProxyKind, Record,
    Secret, Settings, SshKey, Vault,
};
use zeroize::Zeroizing;

use crate::merge::Preference;
use crate::{Choice, Links, Result};

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";

/// The history that all devices agree on, as the relay would hand it out.
struct Account(Vec<State>);

struct Device {
    vault: Vault,
    links: Links,
    /// The position up to which this device has read.
    seen: usize,
    _dir: tempfile::TempDir,
}

impl Account {
    fn new(secrets: bool) -> Self {
        Self(vec![State::empty(secrets)])
    }

    fn state(&self) -> &State {
        self.0.last().expect("a state")
    }

    fn set_secrets(&mut self, secrets: bool) {
        let next = self.state().with_secrets(secrets).expect("switched");
        self.0.push(next);
    }
}

impl Device {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("vault.db");
        let Opened::Unlocked(vault) = Vault::open(&path, Arc::<Keys>::default()).expect("opens")
        else {
            panic!("locked");
        };
        Self {
            vault,
            links: Links::default(),
            seen: 0,
            _dir: dir,
        }
    }

    fn pull_as(&mut self, account: &Account, preference: Preference) {
        while self.seen + 1 < account.0.len() {
            let (old, new) = (&account.0[self.seen], &account.0[self.seen + 1]);
            let links = &mut self.links;
            self.vault
                .try_write(|w| links.pull(w, old, new, preference))
                .expect("pulled");
            self.seen += 1;
        }
    }

    fn pull(&mut self, account: &Account) {
        self.pull_as(account, Preference::Same);
    }

    /// Returns how many batches it took.
    fn push(&mut self, account: &mut Account) -> usize {
        for count in 0..50 {
            let links = &mut self.links;
            let batch = self
                .vault
                .try_write(|w| links.changes(w, account.state(), None))
                .expect("compared");
            let Some(changes) = batch.changes else {
                return count;
            };
            let edits = decode_changes(&changes).expect("readable");
            let next = account.state().apply(edits).expect("fits");
            self.links.pushed(&next);
            account.0.push(next);
            self.seen = account.0.len() - 1;
        }
        panic!("never done");
    }

    fn sync(&mut self, account: &mut Account) {
        self.pull(account);
        self.push(account);
    }

    fn all<T: Record>(&self) -> Vec<T> {
        self.vault.list().expect("listed")
    }

    fn one<T: Record>(&self) -> T {
        let mut all = self.all();
        assert_eq!(all.len(), 1);
        all.remove(0)
    }

    fn put(&self, record: &impl Record) {
        self.vault.put(record).expect("stored");
    }

    fn open_conflicts(&mut self, account: &Account) -> Vec<crate::Conflict> {
        let links = &mut self.links;
        let found: Result<_> = self
            .vault
            .try_write(|w| links.conflicts(w, account.state()));
        found.expect("listed")
    }

    fn resolve(&mut self, account: &Account, choice: Choice) {
        let id = self.open_conflicts(account)[0].id;
        let links = &mut self.links;
        self.vault
            .try_write(|w| links.resolve(w, account.state(), id, choice))
            .expect("resolved");
    }
}

#[derive(Default)]
struct Keys(Mutex<BTreeMap<String, Vec<u8>>>);

impl DeviceKeys for Keys {
    fn load(&self, name: &str) -> termirust_vault::Result<Option<Zeroizing<Vec<u8>>>> {
        let keys = self.0.lock().expect("lock");
        Ok(keys.get(name).cloned().map(Zeroizing::new))
    }
    fn save(&self, name: &str, key: &[u8]) -> termirust_vault::Result<()> {
        self.0.lock().expect("lock").insert(name.into(), key.into());
        Ok(())
    }
    fn delete(&self, name: &str) -> termirust_vault::Result<()> {
        self.0.lock().expect("lock").remove(name);
        Ok(())
    }
}

fn host(label: &str) -> Host {
    Host {
        id: HostId::new(),
        label: label.into(),
        address: "a.example".into(),
        protocol: Protocol::Ssh,
        group: None,
        tags: Vec::new(),
        notes: String::new(),
        settings: Settings::default(),
    }
}

fn group(label: &str) -> Group {
    Group {
        id: GroupId::new(),
        label: label.into(),
        parent: None,
        settings: Settings::default(),
    }
}

fn identity(password: &str) -> Identity {
    Identity {
        id: IdentityId::new(),
        label: "me".into(),
        username: "root".into(),
        password: Some(Secret::new(password)),
        key: None,
    }
}

/// A new forward over the only host.
fn forward(device: &Device) -> Forward {
    Forward {
        id: ForwardId::new(),
        label: "web".into(),
        host: device.one::<Host>().id,
        kind: ForwardKind::Dynamic,
        bind_address: "127.0.0.1".into(),
        bind_port: 8080,
        target_address: String::new(),
        target_port: 0,
    }
}

fn password(device: &Device) -> Option<String> {
    let password = device.one::<Identity>().password;
    password.map(|password| password.expose().to_owned())
}

fn pair(secrets: bool) -> (Account, Device, Device) {
    (Account::new(secrets), Device::new(), Device::new())
}

/// Both devices have the host "one".
fn shared_host() -> (Account, Device, Device) {
    let (mut account, mut a, mut b) = pair(true);
    a.put(&host("one"));
    a.sync(&mut account);
    b.sync(&mut account);
    (account, a, b)
}

fn rename(device: &Device, label: &str) {
    let mut host = device.one::<Host>();
    host.label = label.into();
    device.put(&host);
}

#[test]
fn records_arrive_with_their_references() {
    let (mut account, mut a, mut b) = pair(true);
    let key = SshKey {
        id: KeyId::new(),
        label: "key".into(),
        private: Secret::new("private"),
        passphrase: Some(Secret::new("phrase")),
        public: "ssh-ed25519 AAAA".into(),
        certificate: None,
    };
    let mut me = identity("pw");
    me.key = Some(key.id);
    let mut inside = group("inside");
    let outside = group("outside");
    inside.parent = Some(outside.id);
    let mut server = host("server");
    server.group = Some(inside.id);
    server.settings.identity = Some(me.id);
    server.settings.log_sessions = Some(true);
    a.put(&server);
    a.put(&inside);
    a.put(&outside);
    a.put(&me);
    a.put(&key);
    a.sync(&mut account);
    b.sync(&mut account);

    let server = b.one::<Host>();
    let groups = b.all::<Group>();
    let inside = groups.iter().find(|g| g.label == "inside").expect("inside");
    let outside = groups
        .iter()
        .find(|g| g.label == "outside")
        .expect("outside");
    assert_eq!(server.group, Some(inside.id));
    assert_eq!(inside.parent, Some(outside.id));
    assert_eq!(server.settings.identity, Some(b.one::<Identity>().id));
    assert_eq!(server.settings.log_sessions, None);
    assert_eq!(b.one::<Identity>().key, Some(b.one::<SshKey>().id));
    assert_eq!(b.one::<SshKey>().private.expose(), "private");
    assert_eq!(b.push(&mut account), 0);
    a.pull(&account);
    assert_eq!(a.push(&mut account), 0);
}

#[test]
fn host_system_stays_local_and_follows_remote_deletion() {
    use termirust_vault::{HostSystem, HostUse, OperatingSystem, SystemId, UseId};
    let (mut account, mut a, mut b) = shared_host();
    let host = b.one::<Host>().id;
    b.put(&HostUse {
        id: UseId::new(),
        host,
        written: 0,
        connected: 42,
    });
    b.put(&HostSystem {
        id: SystemId::new(),
        host,
        system: OperatingSystem::Debian,
    });
    assert_eq!(b.push(&mut account), 0);
    // A snapshot starts with the secrets flag, row count and first record id.
    let mut incoming = account.state().encode().expect("snapshot");
    for kind in [HostSystem::KIND, HostUse::KIND] {
        incoming[1 + 4 + 16] = kind;
        assert!(matches!(
            State::decode(&incoming),
            Err(termirust_sync_protocol::Error::Newer)
        ));
    }
    a.vault
        .delete::<Host>(a.one::<Host>().id.uuid())
        .expect("deleted");
    a.sync(&mut account);
    b.sync(&mut account);
    assert!(b.all::<Host>().is_empty());
    assert!(b.all::<HostSystem>().is_empty());
    assert!(b.all::<HostUse>().is_empty());
}

#[test]
fn changes_and_deletions_travel_both_ways() {
    let (mut account, mut a, mut b) = shared_host();
    rename(&b, "two");
    b.sync(&mut account);
    a.sync(&mut account);
    assert_eq!(a.one::<Host>().label, "two");
    a.vault
        .delete::<Host>(a.one::<Host>().id.uuid())
        .expect("deleted");
    a.sync(&mut account);
    b.sync(&mut account);
    assert!(b.all::<Host>().is_empty());
    assert_eq!(b.push(&mut account), 0);
}

#[test]
fn the_vault_keeps_its_version_until_the_user_chooses() {
    for choice in [Choice::Mine, Choice::Theirs, Choice::Both] {
        let (mut account, mut a, mut b) = shared_host();
        rename(&a, "from a");
        rename(&b, "from b");
        a.sync(&mut account);
        b.sync(&mut account);
        assert_eq!(b.one::<Host>().label, "from b");
        assert_eq!(b.open_conflicts(&account).len(), 1);
        b.resolve(&account, choice);
        assert!(b.open_conflicts(&account).is_empty());
        b.sync(&mut account);
        a.sync(&mut account);
        let expected: &[&str] = match choice {
            Choice::Mine => &["from b"],
            Choice::Theirs => &["from a"],
            Choice::Both => &["from a", "from b"],
        };
        for device in [&a, &b] {
            let mut labels: Vec<_> = device.all::<Host>().into_iter().map(|h| h.label).collect();
            labels.sort();
            assert_eq!(labels, expected);
        }
    }
}

#[test]
fn a_change_against_a_deletion_is_a_conflict() {
    for (choice, count) in [(Choice::Mine, 1), (Choice::Theirs, 0)] {
        let (mut account, mut a, mut b) = shared_host();
        a.vault
            .delete::<Host>(a.one::<Host>().id.uuid())
            .expect("deleted");
        rename(&b, "kept");
        a.sync(&mut account);
        b.sync(&mut account);
        assert_eq!(b.one::<Host>().label, "kept");
        b.resolve(&account, choice);
        b.sync(&mut account);
        a.sync(&mut account);
        assert_eq!(a.all::<Host>().len(), count);
        assert_eq!(b.all::<Host>().len(), count);
    }
}

#[test]
fn a_deletion_against_a_change_is_a_conflict() {
    for (choice, count) in [(Choice::Mine, 0), (Choice::Theirs, 1)] {
        let (mut account, mut a, mut b) = shared_host();
        rename(&a, "changed");
        b.vault
            .delete::<Host>(b.one::<Host>().id.uuid())
            .expect("deleted");
        a.sync(&mut account);
        b.sync(&mut account);
        assert!(b.all::<Host>().is_empty());
        b.resolve(&account, choice);
        b.sync(&mut account);
        a.sync(&mut account);
        assert_eq!(a.all::<Host>().len(), count);
        assert_eq!(b.all::<Host>().len(), count);
    }
}

#[test]
fn equal_changes_are_no_conflict() {
    let (mut account, mut a, mut b) = shared_host();
    rename(&a, "same");
    rename(&b, "same");
    a.sync(&mut account);
    b.sync(&mut account);
    assert!(b.open_conflicts(&account).is_empty());

    rename(&a, "x");
    rename(&b, "y");
    a.sync(&mut account);
    b.sync(&mut account);
    rename(&b, "x");
    assert!(b.open_conflicts(&account).is_empty());
}

#[test]
fn secrets_stay_out_until_the_user_wants_them_synced() {
    let (mut account, mut a, mut b) = pair(false);
    a.put(&identity("of a"));
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(password(&b), None);
    let mut mine = b.one::<Identity>();
    mine.password = Some(Secret::new("of b"));
    b.put(&mine);
    assert_eq!(b.push(&mut account), 0);

    // Labels keep syncing without touching the passwords.
    mine.label = "renamed".into();
    b.put(&mine);
    b.sync(&mut account);
    a.sync(&mut account);
    assert_eq!(password(&a).as_deref(), Some("of a"));
    assert_eq!(a.one::<Identity>().label, "renamed");

    // The other device does not send what it was told to keep.
    account.set_secrets(true);
    b.pull(&account);
    assert_eq!(b.push(&mut account), 0);
    assert_eq!(password(&b).as_deref(), Some("of b"));
    a.pull_as(&account, Preference::Chosen);
    assert_eq!(a.push(&mut account), 1);
    // Nobody but the user can know which of two passwords is right.
    b.sync(&mut account);
    assert_eq!(password(&b).as_deref(), Some("of b"));
    b.resolve(&account, Choice::Theirs);
    assert_eq!(password(&b).as_deref(), Some("of a"));
    assert!(b.open_conflicts(&account).is_empty());
    assert_eq!(b.push(&mut account), 0);

    // Off again: everybody keeps what they have, even with a change on the way.
    account.set_secrets(false);
    let mut mine = b.one::<Identity>();
    mine.label = "again".into();
    b.put(&mine);
    b.sync(&mut account);
    a.sync(&mut account);
    assert!(b.open_conflicts(&account).is_empty());
    assert_eq!(a.one::<Identity>().label, "again");
    assert_eq!(password(&a).as_deref(), Some("of a"));
    assert_eq!(password(&b).as_deref(), Some("of a"));
}

#[test]
fn withheld_secrets_go_out_once_they_change() {
    let (mut account, mut a, mut b) = pair(false);
    a.put(&identity("old"));
    a.sync(&mut account);
    account.set_secrets(true);
    a.pull(&account);
    let mut mine = a.one::<Identity>();
    mine.label = "renamed".into();
    a.put(&mine);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(b.one::<Identity>().label, "renamed");
    assert_eq!(password(&b), None);

    // A change from elsewhere does not cost this device its password either.
    let mut theirs = b.one::<Identity>();
    theirs.label = "by b".into();
    b.put(&theirs);
    b.sync(&mut account);
    a.sync(&mut account);
    assert_eq!(password(&a).as_deref(), Some("old"));

    let mut mine = a.one::<Identity>();
    mine.password = Some(Secret::new("new"));
    a.put(&mine);
    a.sync(&mut account);
    b.sync(&mut account);
    assert_eq!(password(&b).as_deref(), Some("new"));
}

#[test]
fn secrets_survive_being_turned_off_and_on_elsewhere() {
    let (mut account, mut a, _) = pair(true);
    a.put(&identity("only here"));
    a.sync(&mut account);
    let before = account.0.len() - 1;
    account.set_secrets(false);
    account.set_secrets(true);
    // This device sees only the result.
    let states = [&account.0[before], account.state()];
    let links = &mut a.links;
    a.vault
        .try_write(|w| links.pull(w, states[0], states[1], Preference::Flipped))
        .expect("pulled");
    a.seen = account.0.len() - 1;
    assert_eq!(password(&a).as_deref(), Some("only here"));
    assert!(a.open_conflicts(&account).is_empty());
    assert_eq!(a.push(&mut account), 0);
}

#[test]
fn a_new_label_does_not_send_an_excluded_password() {
    let (mut account, mut a, _) = pair(true);
    a.put(&identity("excluded"));
    a.sync(&mut account);
    let before = account.0.len() - 1;
    account.set_secrets(false);
    account.set_secrets(true);
    let mut mine = a.one::<Identity>();
    mine.label = "renamed".into();
    a.put(&mine);
    let states = [&account.0[before], account.state()];
    let links = &mut a.links;
    a.vault
        .try_write(|w| links.pull(w, states[0], states[1], Preference::Flipped))
        .expect("pulled");
    a.seen = account.0.len() - 1;
    assert_eq!(a.push(&mut account), 1);
    let mut values = account.state().rows().filter_map(|(_, row)| row.value());
    assert!(values.all(|value| !value.clone().hide()));
    assert_eq!(password(&a).as_deref(), Some("excluded"));
}

#[test]
fn a_deletion_elsewhere_does_not_cost_a_secret_that_is_only_here() {
    for (choice, count) in [(Choice::Mine, 1), (Choice::Both, 1), (Choice::Theirs, 0)] {
        let (mut account, mut a, mut b) = pair(false);
        a.put(&identity("only here"));
        a.sync(&mut account);
        b.sync(&mut account);
        b.vault
            .delete::<Identity>(b.one::<Identity>().id.uuid())
            .expect("deleted");
        b.sync(&mut account);
        a.sync(&mut account);
        assert_eq!(password(&a).as_deref(), Some("only here"));
        a.resolve(&account, choice);
        a.sync(&mut account);
        b.sync(&mut account);
        assert_eq!(a.all::<Identity>().len(), count);
        assert_eq!(b.all::<Identity>().len(), count);
    }
}

#[test]
fn a_restored_record_keeps_its_excluded_password_out() {
    for choice in [Choice::Mine, Choice::Both] {
        let (mut account, mut a, mut b) = pair(false);
        a.put(&identity("excluded"));
        a.sync(&mut account);
        b.sync(&mut account);
        account.set_secrets(true);
        b.sync(&mut account);
        b.vault
            .delete::<Identity>(b.one::<Identity>().id.uuid())
            .expect("deleted");
        b.sync(&mut account);
        a.sync(&mut account);
        a.resolve(&account, choice);
        a.sync(&mut account);
        b.sync(&mut account);
        assert_eq!(password(&a).as_deref(), Some("excluded"));
        assert_eq!(password(&b), None);
        // Until the user changes it.
        let mut mine = a.one::<Identity>();
        mine.password = Some(Secret::new("shared"));
        a.put(&mine);
        a.sync(&mut account);
        b.sync(&mut account);
        assert_eq!(password(&b).as_deref(), Some("shared"));
    }
}

#[test]
fn an_excluded_password_stays_out_of_what_a_conflict_adds() {
    // With and without a deletion after the other password.
    for (is_deleted, choice) in [
        (false, Choice::Both),
        (true, Choice::Both),
        (true, Choice::Mine),
    ] {
        let (mut account, mut a, mut b) = excluded_and_other();
        if is_deleted {
            b.vault
                .delete::<Identity>(b.one::<Identity>().id.uuid())
                .expect("deleted");
            b.sync(&mut account);
            a.sync(&mut account);
        }
        a.resolve(&account, choice);
        a.sync(&mut account);
        b.sync(&mut account);
        let passwords = |device: &Device| {
            let all = device.all::<Identity>().into_iter();
            let shown = all.map(|i| i.password.map(|p| p.expose().to_owned()));
            let mut shown: Vec<_> = shown.collect();
            shown.sort();
            shown
        };
        let mut expected = vec![None];
        expected.extend((!is_deleted).then(|| Some("of b".to_owned())));
        assert_eq!(passwords(&b), expected);
        assert!(passwords(&a).contains(&Some("excluded".to_owned())));
    }
}

/// A keeps "excluded" to itself, while the account has "of b" for the same record.
fn excluded_and_other() -> (Account, Device, Device) {
    let (mut account, mut a, mut b) = pair(false);
    a.put(&identity("excluded"));
    a.sync(&mut account);
    b.sync(&mut account);
    account.set_secrets(true);
    a.sync(&mut account);
    b.sync(&mut account);
    let mut theirs = b.one::<Identity>();
    theirs.password = Some(Secret::new("of b"));
    b.put(&theirs);
    b.sync(&mut account);
    a.sync(&mut account);
    assert_eq!(a.open_conflicts(&account).len(), 1);
    (account, a, b)
}

#[test]
fn an_excluded_password_stays_out_when_the_other_one_goes() {
    // Because syncing of secrets went off and on, or because somebody removed it.
    for is_flipped in [true, false] {
        let (mut account, mut a, mut b) = excluded_and_other();
        let before = account.0.len() - 1;
        if is_flipped {
            account.set_secrets(false);
            account.set_secrets(true);
        } else {
            let mut theirs = b.one::<Identity>();
            theirs.password = None;
            b.put(&theirs);
            b.sync(&mut account);
        }
        let preference = match is_flipped {
            true => Preference::Flipped,
            false => Preference::Same,
        };
        let states = [&account.0[before], account.state()];
        let links = &mut a.links;
        a.vault
            .try_write(|w| links.pull(w, states[0], states[1], preference))
            .expect("pulled");
        a.seen = account.0.len() - 1;
        a.push(&mut account);
        let mut values = account.state().rows().filter_map(|(_, row)| row.value());
        assert!(values.all(|value| !value.clone().hide()));
        assert_eq!(password(&a).as_deref(), Some("excluded"));
    }
}

#[test]
fn a_password_changed_during_a_conflict_is_no_longer_excluded() {
    let (mut account, mut a, mut b) = excluded_and_other();
    let mut mine = a.one::<Identity>();
    mine.password = Some(Secret::new("new"));
    a.put(&mine);
    b.vault
        .delete::<Identity>(b.one::<Identity>().id.uuid())
        .expect("deleted");
    b.sync(&mut account);
    a.sync(&mut account);
    a.resolve(&account, Choice::Mine);
    send_in_turn(&mut account, &mut a, &mut b);
}

/// Also when the user goes back to the first one.
fn send_in_turn(account: &mut Account, a: &mut Device, b: &mut Device) {
    let mut mine = a.one::<Identity>();
    for text in ["new", "excluded"] {
        mine.password = Some(Secret::new(text));
        a.put(&mine);
        a.sync(account);
        b.sync(account);
        assert_eq!(password(b).as_deref(), Some(text));
    }
}

#[test]
fn a_password_is_no_longer_excluded_after_another_was_sent() {
    let (mut account, mut a, mut b) = excluded_and_other();
    let mut theirs = b.one::<Identity>();
    theirs.password = None;
    b.put(&theirs);
    b.sync(&mut account);
    a.sync(&mut account);
    assert_eq!(password(&a).as_deref(), Some("excluded"));
    assert_eq!(password(&b), None);
    send_in_turn(&mut account, &mut a, &mut b);
}

#[test]
fn edits_elsewhere_do_not_cost_a_secret_that_is_only_here() {
    let (mut account, mut a, mut b) = pair(false);
    let key = SshKey {
        id: KeyId::new(),
        label: "key".into(),
        private: Secret::new("private"),
        passphrase: None,
        public: "ssh-ed25519 AAAA".into(),
        certificate: None,
    };
    a.put(&key);
    a.put(&identity("pw"));
    a.sync(&mut account);
    b.sync(&mut account);
    let mut key = b.one::<SshKey>();
    key.public = "ssh-ed25519 AAAA me@laptop".into();
    b.put(&key);
    b.sync(&mut account);
    a.sync(&mut account);
    assert_eq!(a.one::<SshKey>().private.expose(), "private");
    assert_eq!(a.one::<SshKey>().public, "ssh-ed25519 AAAA me@laptop");
    assert!(a.open_conflicts(&account).is_empty());

    // The password belongs to another user now.
    let mut other = b.one::<Identity>();
    other.username = "admin".into();
    b.put(&other);
    b.sync(&mut account);
    a.sync(&mut account);
    assert_eq!(password(&a).as_deref(), Some("pw"));
    assert_eq!(a.one::<Identity>().username, "root");
    a.resolve(&account, Choice::Theirs);
    assert_eq!(password(&a), None);
    assert_eq!(a.one::<Identity>().username, "admin");
}

#[test]
fn a_proxy_in_use_does_not_vanish() {
    for (choice, count) in [(Choice::Mine, 1), (Choice::Theirs, 0)] {
        let (mut account, mut a, mut b) = shared_host();
        a.put(&Proxy {
            id: ProxyId::new(),
            label: "tor".into(),
            kind: ProxyKind::Socks5,
            address: "127.0.0.1".into(),
            port: 9050,
            command: String::new(),
            username: String::new(),
            password: None,
        });
        a.sync(&mut account);
        b.sync(&mut account);
        b.vault
            .delete::<Proxy>(b.one::<Proxy>().id.uuid())
            .expect("deleted");
        b.sync(&mut account);
        let mut host = a.one::<Host>();
        host.settings.proxy = Some(a.one::<Proxy>().id);
        a.put(&host);
        a.sync(&mut account);
        assert_eq!(a.all::<Proxy>().len(), 1);
        // The others do not hear of a host without its proxy.
        b.sync(&mut account);
        assert!(b.open_conflicts(&account).is_empty());
        a.resolve(&account, choice);
        a.sync(&mut account);
        b.sync(&mut account);
        assert_eq!(b.all::<Proxy>().len(), count);
        assert_eq!(b.one::<Host>().settings.proxy.is_some(), count == 1);
        // Here nothing points to what is gone either.
        assert_eq!(a.one::<Host>().settings.proxy.is_some(), count == 1);
    }
}

#[test]
fn an_open_conflict_does_not_reach_other_records() {
    for (choice, count) in [(Choice::Mine, 0), (Choice::Theirs, 1)] {
        let (mut account, mut a, mut b) = shared_host();
        b.vault
            .delete::<Host>(b.one::<Host>().id.uuid())
            .expect("deleted");
        rename(&a, "changed");
        a.put(&forward(&a));
        a.sync(&mut account);
        b.sync(&mut account);
        a.sync(&mut account);
        assert_eq!(a.all::<Forward>().len(), 1);
        b.resolve(&account, choice);
        b.sync(&mut account);
        a.sync(&mut account);
        for device in [&a, &b] {
            assert_eq!(device.all::<Host>().len(), count);
            assert_eq!(device.all::<Forward>().len(), count);
        }
    }
}

#[test]
fn a_record_never_becomes_another_kind() {
    let (mut account, mut a, _) = shared_host();
    let id = account.state().rows().next().expect("a row").0;
    let wrong = State::empty(true);
    let value = Value::Snippet(termirust_sync_protocol::records::Snippet {
        id: termirust_sync_protocol::records::Reference(id),
        label: "not a host".into(),
        package: String::new(),
        script: String::new(),
    });
    let edit = wrong.edit(id, Some(value)).expect("fits");
    let wrong = wrong.apply(vec![edit]).expect("fits");
    assert_eq!(account.state().follows(&wrong), None);
    account.0.push(wrong);
    a.sync(&mut account);
    assert_eq!(a.one::<Host>().label, "one");
    assert_eq!(a.push(&mut account), 0);
}

#[test]
fn deleting_a_group_elsewhere_keeps_new_hosts_in_it() {
    let (mut account, mut a, mut b) = pair(true);
    a.put(&group("g"));
    a.sync(&mut account);
    b.sync(&mut account);
    a.vault
        .delete::<Group>(a.one::<Group>().id.uuid())
        .expect("deleted");
    a.sync(&mut account);
    let mut new = host("new");
    new.group = Some(b.one::<Group>().id);
    b.put(&new);
    b.sync(&mut account);
    assert_eq!(b.one::<Host>().group, None);
    a.sync(&mut account);
    assert_eq!(a.one::<Host>().label, "new");
}

#[test]
fn deleting_a_host_elsewhere_deletes_new_forwards_of_it() {
    let (mut account, mut a, mut b) = shared_host();
    a.vault
        .delete::<Host>(a.one::<Host>().id.uuid())
        .expect("deleted");
    a.sync(&mut account);
    b.put(&forward(&b));
    b.sync(&mut account);
    assert!(b.all::<Forward>().is_empty());
    assert_eq!(b.push(&mut account), 0);
}

#[test]
fn groups_moved_into_each_other_come_apart() {
    let (mut account, mut a, mut b) = pair(true);
    a.put(&group("x"));
    a.put(&group("y"));
    a.sync(&mut account);
    b.sync(&mut account);
    let put_into = |device: &Device, child: &str, parent: &str| {
        let groups = device.all::<Group>();
        let find = |label: &str| groups.iter().find(|g| g.label == label).expect("there");
        let mut child = find(child).clone();
        child.parent = Some(find(parent).id);
        device.put(&child);
    };
    put_into(&a, "x", "y");
    put_into(&b, "y", "x");
    a.sync(&mut account);
    b.sync(&mut account);
    a.sync(&mut account);
    for device in [&a, &b] {
        for group in device.all::<Group>() {
            assert_eq!(group.parent.is_some(), group.label == "x");
        }
    }
}

#[test]
fn a_group_in_a_conflict_does_not_stop_the_others() {
    let (mut account, mut a, mut b) = pair(true);
    a.put(&group("x"));
    a.put(&group("y"));
    a.sync(&mut account);
    b.sync(&mut account);
    let find = |device: &Device, label: &str| {
        let mut groups = device.all::<Group>().into_iter();
        groups.find(|g| g.label == label).expect("there")
    };
    let mut x = find(&a, "x");
    x.parent = Some(find(&a, "y").id);
    a.put(&x);
    a.sync(&mut account);
    // Here x stays outside, so that y can go into it.
    let mut x = find(&b, "x");
    x.settings.port = Some(23);
    b.put(&x);
    let mut y = find(&b, "y");
    y.parent = Some(x.id);
    b.put(&y);
    b.put(&host("other"));
    b.sync(&mut account);
    assert_eq!(b.open_conflicts(&account).len(), 1);
    a.sync(&mut account);
    assert_eq!(a.one::<Host>().label, "other");
}

#[test]
fn many_records_take_several_valid_batches() {
    let (mut account, mut a, mut b) = pair(true);
    let me = identity("pw");
    a.put(&me);
    let mut hosts: Vec<Host> = (0..300).map(|n| host(&n.to_string())).collect();
    for n in 0..hosts.len() {
        // Pairs that connect through each other can only arrive together.
        hosts[n].settings.jump_hosts = Some(vec![hosts[n ^ 1].id]);
        hosts[n].settings.identity = Some(me.id);
    }
    let store = a.vault.write(|w| hosts.iter().try_for_each(|h| w.put(h)));
    store.expect("stored");
    assert_eq!(a.push(&mut account), 3);
    b.sync(&mut account);
    assert_eq!(b.all::<Host>().len(), 300);

    // The identity and all that used it go at once, users first.
    let (hosts, me) = (b.all::<Host>(), b.one::<Identity>());
    let delete = b.vault.write(|w| {
        w.delete::<Identity>(me.id.uuid())?;
        let mut hosts = hosts.iter();
        hosts.try_for_each(|h| w.delete::<Host>(h.id.uuid()))
    });
    delete.expect("deleted");
    assert_eq!(b.push(&mut account), 3);
    a.sync(&mut account);
    assert!(a.all::<Host>().is_empty());
    assert!(a.all::<Identity>().is_empty());
}

#[test]
fn trust_is_reported_but_never_taken_over() {
    let (mut account, mut a, mut b) = pair(true);
    let known = |address: &str| KnownHost {
        id: KnownHostId::new(),
        address: address.into(),
        port: 22,
        key: KEY.into(),
    };
    a.put(&known("a.example"));
    a.put(&known("not valid!"));
    assert_eq!(a.push(&mut account), 1);
    b.sync(&mut account);
    assert!(b.all::<KnownHost>().is_empty());

    // The same key at the same address stays one claim.
    b.put(&known("A.example"));
    assert_eq!(b.push(&mut account), 0);
    assert_eq!(account.state().rows().count(), 1);
    b.vault
        .delete::<KnownHost>(b.one::<KnownHost>().id.uuid())
        .expect("deleted");
    b.sync(&mut account);
    a.sync(&mut account);
    assert_eq!(a.all::<KnownHost>().len(), 2);
    let claims = account.state().rows().filter_map(|(_, row)| row.value());
    assert!(claims.into_iter().all(|v| matches!(v, Value::KnownHost(_))));
}
