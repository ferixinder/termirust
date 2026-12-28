//! The vault as the UI sees it: a decrypted copy of all records, kept up to date.

use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::sync::Arc;

use gpui::*;
use serde::Serialize;
use termirust_vault::{
    CommandHistory, DeviceKeys, Error, Forward, Group, GroupId, HistoryId, Host, HostId, HostUse,
    Identity, IdentityId, KeyId, KnownHost, LockedVault, Opened, Protocol, Proxy, ProxyId, Result,
    Secret, SessionLog, Settings, Snippet, SnippetId, SshKey, TemplateId, UseId, Vault,
    WorkspaceTemplate, Writer, group_chain,
};
use zeroize::Zeroizing;

use crate::editor::Item;
use crate::settings;

#[derive(Default)]
pub struct Data {
    pub hosts: Vec<Host>,
    pub uses: HashMap<HostId, HostUse>,
    pub systems: std::collections::HashMap<HostId, termirust_vault::OperatingSystem>,
    pub groups: Vec<Group>,
    pub identities: Vec<Identity>,
    pub keys: Vec<SshKey>,
    pub known_hosts: Vec<KnownHost>,
    pub proxies: Vec<Proxy>,
    pub snippets: Arc<[Snippet]>,
    pub history: Arc<termirust_complete::History>,
    pub forwards: Vec<Forward>,
    pub logs: Vec<SessionLog>,
    pub templates: Vec<WorkspaceTemplate>,
    pub has_password: bool,
}

fn history(vault: &Vault) -> Result<CommandHistory> {
    let id = HistoryId::from_uuid(Default::default());
    match vault.get(id.uuid()) {
        Err(Error::NotFound) => Ok(CommandHistory {
            id,
            entries: Default::default(),
        }),
        result => result,
    }
}

impl Data {
    fn load(vault: &Vault) -> Result<Self> {
        let mut data = Self {
            hosts: vault.list()?,
            uses: vault
                .list::<HostUse>()?
                .into_iter()
                .map(|r| (r.host, r))
                .collect(),
            systems: vault
                .list::<termirust_vault::HostSystem>()?
                .into_iter()
                .map(|r| (r.host, r.system))
                .collect(),
            groups: vault.list()?,
            identities: vault.list()?,
            keys: vault.list()?,
            known_hosts: vault.list()?,
            proxies: vault.list()?,
            snippets: vault.list::<Snippet>()?.into(),
            history: Arc::new(history(vault)?.entries),
            forwards: vault.list()?,
            logs: vault.list()?,
            templates: vault.list()?,
            has_password: vault.has_password()?,
        };
        data.logs.sort_by_key(|log| std::cmp::Reverse(log.started));
        data.hosts.sort_by_cached_key(|h| h.name().to_lowercase());
        data.groups.sort_by_cached_key(|g| g.label.to_lowercase());
        data.identities
            .sort_by_cached_key(|i| i.label.to_lowercase());
        data.keys.sort_by_cached_key(|k| k.label.to_lowercase());
        data.proxies.sort_by_cached_key(|p| p.label.to_lowercase());
        data.forwards.sort_by_cached_key(|f| f.label.to_lowercase());
        data.templates
            .sort_by_cached_key(|t| t.label.to_lowercase());
        data.known_hosts
            .sort_by(|a, b| (&a.address, a.port).cmp(&(&b.address, b.port)));
        Arc::make_mut(&mut data.snippets)
            .sort_by_cached_key(|s| (s.package.to_lowercase(), s.label.to_lowercase()));
        Ok(data)
    }

    /// What [`Self::print`] needs, as it is in the middle of a change.
    pub fn editable(writer: &Writer<'_>) -> Result<Self> {
        Ok(Self {
            hosts: writer.list()?,
            groups: writer.list()?,
            identities: writer.list()?,
            keys: writer.list()?,
            proxies: writer.list()?,
            snippets: writer.list::<Snippet>()?.into(),
            forwards: writer.list()?,
            templates: writer.list()?,
            ..Self::default()
        })
    }

    /// Differs when a form for this entry would show something else.
    pub fn print(&self, item: Item) -> u64 {
        fn print(value: &impl Serialize) -> u64 {
            let mut hasher = DefaultHasher::new();
            // Records are plain data, which always works.
            let bytes = Zeroizing::new(serde_json::to_vec(value).unwrap_or_default());
            bytes.hash(&mut hasher);
            hasher.finish()
        }
        let own = |settings: Option<&Settings>| {
            let identity = settings?.identity.and_then(|id| self.identity(id))?;
            identity.label.is_empty().then_some(identity)
        };
        match item {
            Item::Host(id) => {
                let host = self.host(id);
                print(&(host, own(host.map(|h| &h.settings))))
            }
            Item::Group(id) => {
                let group = self.group(id);
                print(&(group, own(group.map(|g| &g.settings))))
            }
            Item::Identity(id) => print(&self.identity(id)),
            Item::Key(id) => print(&self.key(id)),
            Item::Snippet(id) => print(&self.snippet(id)),
            Item::Forward(id) => print(&self.forwards.iter().find(|f| f.id == id)),
            Item::Proxy(id) => print(&self.proxy(id)),
            Item::Template(id) => print(&self.template(id)),
            // There is no form for these.
            Item::KnownHost(_) | Item::Log(_) => 0,
        }
    }

    pub fn contains(&self, item: Item) -> bool {
        match item {
            Item::Host(id) => self.host(id).is_some(),
            Item::Group(id) => self.group(id).is_some(),
            Item::Identity(id) => self.identity(id).is_some(),
            Item::Key(id) => self.key(id).is_some(),
            Item::Snippet(id) => self.snippet(id).is_some(),
            Item::KnownHost(id) => self.known_hosts.iter().any(|k| k.id == id),
            Item::Forward(id) => self.forwards.iter().any(|f| f.id == id),
            Item::Proxy(id) => self.proxy(id).is_some(),
            Item::Log(id) => self.logs.iter().any(|l| l.id == id),
            Item::Template(id) => self.template(id).is_some(),
        }
    }

    pub fn group(&self, id: GroupId) -> Option<&Group> {
        self.groups.iter().find(|g| g.id == id)
    }

    pub fn identity(&self, id: IdentityId) -> Option<&Identity> {
        self.identities.iter().find(|i| i.id == id)
    }

    /// The hosts that files, port forwards and other connections can use.
    pub fn ssh_hosts(&self) -> impl Iterator<Item = &Host> {
        self.hosts.iter().filter(|h| h.protocol == Protocol::Ssh)
    }

    pub fn host(&self, id: HostId) -> Option<&Host> {
        self.hosts.iter().find(|h| h.id == id)
    }

    pub fn key(&self, id: KeyId) -> Option<&SshKey> {
        self.keys.iter().find(|k| k.id == id)
    }

    pub fn proxy(&self, id: ProxyId) -> Option<&Proxy> {
        self.proxies.iter().find(|p| p.id == id)
    }

    pub fn snippet(&self, id: SnippetId) -> Option<&Snippet> {
        self.snippets.iter().find(|s| s.id == id)
    }

    pub fn template(&self, id: TemplateId) -> Option<&WorkspaceTemplate> {
        self.templates.iter().find(|t| t.id == id)
    }

    /// How to log in to a host. Fields left empty in a host's own login come from its
    /// groups.
    pub fn login(&self, host: &Host) -> Login {
        let mut login = Login::default();
        let groups = group_chain(host.group, |id| self.group(id));
        let settings = [&host.settings]
            .into_iter()
            .chain(groups.into_iter().map(|g| &g.settings));
        for identity in settings.filter_map(|s| self.identity(s.identity?)) {
            // A password belongs to its username, so another one does not get it.
            let same_user = login.username.is_empty() || login.username == identity.username;
            if login.username.is_empty() {
                login.username.clone_from(&identity.username);
            }
            if same_user && login.password.is_none() {
                login.password.clone_from(&identity.password);
            }
            login.key = login.key.or(identity.key);
            // Saved logins are complete.
            if !identity.label.is_empty() {
                break;
            }
        }
        login
    }

    /// The settings of a host including everything it inherits from its groups.
    pub fn effective(&self, host: &Host) -> Settings {
        host.settings
            .inherit(group_chain(host.group, |id| self.group(id)))
    }

    /// The names of a group and the ones around it, outermost first.
    pub fn group_path(&self, group: Option<GroupId>) -> String {
        let chain = group_chain(group, |id| self.group(id));
        let names: Vec<_> = chain.iter().rev().map(|g| g.label.as_str()).collect();
        names.join(" / ")
    }

    /// How many hosts and groups log in with an identity.
    pub fn identity_uses(&self, id: IdentityId) -> usize {
        let hosts = self.hosts.iter().map(|h| &h.settings);
        let groups = self.groups.iter().map(|g| &g.settings);
        hosts
            .chain(groups)
            .filter(|s| s.identity == Some(id))
            .count()
    }
}

#[derive(Default)]
pub struct Login {
    pub username: String,
    pub password: Option<Secret>,
    pub key: Option<KeyId>,
}

pub enum State {
    Opening,
    Failed(Error),
    Locked(Arc<LockedVault>),
    Open(Vault),
}

pub struct Store {
    /// None while or after probing. A banner takes precedence over a pending probe.
    pub detected: std::collections::HashMap<HostId, Option<termirust_vault::OperatingSystem>>,
    pub state: State,
    pub data: Data,
    /// Counts how often the records were read again. The command history does not count.
    pub revision: u64,
    // Keep immediate ordering even when a second connection is too soon to write.
    use_writes: HashMap<HostId, Option<Task<()>>>,
    pending: Option<async_channel::Receiver<()>>,
}

struct Current(Entity<Store>);

impl Global for Current {}

/// Opens the vault in the background. `keys` holds its key when there is no password.
pub fn init(keys: Arc<dyn DeviceKeys>, cx: &mut App) {
    let dir = settings::dir(cx);
    let store = cx.new(|cx| {
        let opened = cx.background_spawn(async move {
            let dir = dir.ok_or(std::io::Error::from(std::io::ErrorKind::NotFound))?;
            let opened = Vault::open(&dir.join("vault.db"), keys)?;
            Ok(match opened {
                Opened::Unlocked(vault) => {
                    let data = Data::load(&vault)?;
                    (State::Open(vault), data)
                }
                Opened::Locked(locked) => (State::Locked(Arc::new(locked)), Data::default()),
            })
        });
        cx.spawn(async move |this: WeakEntity<Store>, cx| {
            let result = opened.await;
            let _ = this.update(cx, |this, cx| {
                (this.state, this.data) =
                    result.unwrap_or_else(|err| (State::Failed(err), Data::default()));
                cx.notify();
            });
        })
        .detach();
        Store {
            detected: Default::default(),
            use_writes: HashMap::new(),
            pending: None,
            state: State::Opening,
            data: Data::default(),
            revision: 0,
        }
    });
    cx.set_global(Current(store));
}

pub fn store(cx: &App) -> Entity<Store> {
    cx.global::<Current>().0.clone()
}

pub fn data(cx: &App) -> &Data {
    &cx.global::<Current>().0.read(cx).data
}

/// Called only once the terminal or remote filesystem is ready.
pub fn connected(host: HostId, cx: &mut App) {
    store(cx).update(cx, |store, cx| {
        if store.data.host(host).is_none() {
            return;
        }
        let now = jiff::Timestamp::now().as_microsecond();
        let usage = store.data.uses.entry(host).or_insert_with(|| HostUse {
            id: UseId::new(),
            host,
            connected: 0,
            written: 0,
        });
        usage.connected = now;
        cx.notify();
        let pending = store.use_writes.entry(host).or_default();
        if pending.is_some() {
            return;
        }
        let elapsed = now.saturating_sub(usage.written);
        if (0..60_000_000).contains(&elapsed) {
            // Coalesce reconnects into one write at the end of the minute.
            let delay = std::time::Duration::from_micros((60_000_000 - elapsed) as u64);
            *pending = Some(cx.spawn(async move |this, cx| {
                cx.background_executor().timer(delay).await;
                let _ = this.update(cx, |store, cx| store.save_use(host, cx));
            }));
        } else {
            store.save_use(host, cx);
        }
    });
}

impl Store {
    fn save_use(&mut self, host: HostId, cx: &mut Context<Self>) {
        let Some(usage) = self.data.uses.get_mut(&host) else {
            return;
        };
        usage.written = jiff::Timestamp::now().as_microsecond();
        let record = *usage;
        self.use_writes.insert(host, None);
        self.queued(cx, move |vault| vault.write(|w| w.record_use(&record)))
            .detach();
    }

    fn vault(&self) -> Result<Vault> {
        match &self.state {
            State::Open(vault) => Ok(vault.clone()),
            _ => Err(Error::Locked),
        }
    }

    /// Keep saves and clears in request order, even across several panes.
    fn queued<R: Send + 'static, E: From<Error> + Send + 'static>(
        &mut self,
        cx: &mut Context<Self>,
        work: impl FnOnce(&Vault) -> Result<R, E> + Send + 'static,
    ) -> Task<Result<(R, async_channel::Sender<()>), E>> {
        let vault = self.vault();
        let (done, wait) = async_channel::bounded(1);
        let previous = self.pending.replace(wait);
        cx.background_spawn(async move {
            if let Some(previous) = previous {
                let _ = previous.recv().await;
            }
            let vault = vault?;
            // Locked while waiting: drop the request with its passwords right away.
            vault.check_open()?;
            // Release the next request only after the UI has the new snapshot.
            Ok((work(&vault)?, done))
        })
    }

    pub fn history(
        &mut self,
        submission: Option<(termirust_complete::Submitted, termirust_complete::HostId)>,
        cx: &mut Context<Self>,
    ) -> Task<Result<()>> {
        let saved = self.queued(cx, move |vault| {
            let mut record = history(vault)?;
            if let Some((submitted, host)) = submission {
                let now = jiff::Timestamp::now().as_second().max(0) as u64;
                if !record.entries.record(submitted, host, now) {
                    return Ok::<_, Error>(None);
                }
            } else {
                record.entries = Default::default();
            }
            vault.put(&record)?;
            Ok(Some(Arc::new(record.entries)))
        });
        cx.spawn(async move |this, cx| {
            let (history, _done) = saved.await?;
            if let Some(history) = history {
                let _ = this.update(cx, |this, cx| {
                    if this.is_open() {
                        this.data.history = history;
                        cx.notify();
                    }
                });
            }
            Ok(())
        })
    }

    /// Runs `work` with the vault in the background, then shows the new content.
    pub fn with_vault<R: Send + 'static, E: From<Error> + Send + 'static>(
        &mut self,
        cx: &mut Context<Self>,
        work: impl FnOnce(&Vault) -> Result<R, E> + Send + 'static,
    ) -> Task<Result<R, E>> {
        let work = self.queued(cx, move |vault| {
            let result = work(vault)?;
            Ok::<_, E>((result, Data::load(vault)?))
        });
        cx.spawn(async move |this, cx| {
            let ((result, mut data), _done) = work.await?;
            let _ = this.update(cx, |this, cx| {
                // The vault can have been locked in the meantime.
                if matches!(this.state, State::Open(_)) {
                    // A snapshot may predate a connection or a rate-limited reconnect.
                    let hosts: HashSet<_> = data.hosts.iter().map(|h| h.id).collect();
                    this.use_writes.retain(|id, _| hosts.contains(id));
                    for id in this.use_writes.keys() {
                        if let Some(usage) = this.data.uses.get(id) {
                            data.uses.insert(*id, *usage);
                        }
                    }
                    this.data = data;
                    this.revision += 1;
                    cx.notify();
                }
            });
            Ok(result)
        })
    }

    /// Stores changes: either all of them or none.
    pub fn change<R: Send + 'static>(
        &mut self,
        cx: &mut Context<Self>,
        change: impl FnOnce(&Writer<'_>) -> Result<R> + Send + 'static,
    ) -> Task<Result<R>> {
        self.with_vault(cx, |vault| vault.write(change))
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open(_))
    }

    pub fn set_password(
        &mut self,
        password: Option<Secret>,
        cx: &mut Context<Self>,
    ) -> Task<Result<()>> {
        self.with_vault(cx, move |vault| vault.set_password(password.as_ref()))
    }

    pub fn verify_password(
        &mut self,
        password: Secret,
        cx: &mut Context<Self>,
    ) -> Task<Result<bool>> {
        self.with_vault(cx, move |vault| vault.verify_password(&password))
    }

    pub fn lock(&self, cx: &mut Context<Self>) -> Task<Result<()>> {
        let vault = self.vault();
        // It waits for changes that are being stored.
        let locked = cx.background_spawn(async move { vault?.lock() });
        cx.spawn(async move |this, cx| {
            if let Some(locked) = locked.await? {
                let _ = this.update(cx, |this, cx| {
                    this.state = State::Locked(Arc::new(locked));
                    this.use_writes.clear();
                    this.data = Data::default();
                    cx.notify();
                });
            }
            Ok(())
        })
    }

    pub fn unlock(&self, password: Secret, cx: &mut Context<Self>) -> Task<Result<()>> {
        let State::Locked(locked) = &self.state else {
            return Task::ready(Ok(()));
        };
        let locked = locked.clone();
        let unlocked = cx.background_spawn(async move {
            let vault = locked.unlock(&password)?;
            let data = Data::load(&vault)?;
            Ok::<_, Error>((vault, data))
        });
        cx.spawn(async move |this, cx| {
            let (vault, data) = unlocked.await?;
            let _ = this.update(cx, |this, cx| {
                this.state = State::Open(vault);
                this.data = data;
                cx.notify();
            });
            Ok(())
        })
    }
}
