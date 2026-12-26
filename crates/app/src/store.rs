//! The vault as the UI sees it: a decrypted copy of all records, kept up to date.

use std::sync::Arc;

use gpui::*;
use termirust_vault::{
    DeviceKeys, Error, Forward, Group, GroupId, Host, HostId, Identity, IdentityId, KeyId,
    KnownHost, LockedVault, Opened, OsKeychain, Protocol, Proxy, ProxyId, Result, Secret,
    SessionLog, Settings, Snippet, SnippetId, SshKey, Vault, Writer, group_chain,
};

use crate::settings;

#[derive(Default)]
pub struct Data {
    pub hosts: Vec<Host>,
    pub groups: Vec<Group>,
    pub identities: Vec<Identity>,
    pub keys: Vec<SshKey>,
    pub known_hosts: Vec<KnownHost>,
    pub proxies: Vec<Proxy>,
    pub snippets: Vec<Snippet>,
    pub forwards: Vec<Forward>,
    pub logs: Vec<SessionLog>,
    pub has_password: bool,
}

impl Data {
    fn load(vault: &Vault) -> Result<Self> {
        let mut data = Self {
            hosts: vault.list()?,
            groups: vault.list()?,
            identities: vault.list()?,
            keys: vault.list()?,
            known_hosts: vault.list()?,
            proxies: vault.list()?,
            snippets: vault.list()?,
            forwards: vault.list()?,
            logs: vault.list()?,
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
        data.known_hosts
            .sort_by(|a, b| (&a.address, a.port).cmp(&(&b.address, b.port)));
        data.snippets
            .sort_by_cached_key(|s| (s.package.to_lowercase(), s.label.to_lowercase()));
        Ok(data)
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
    pub state: State,
    pub data: Data,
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
            state: State::Opening,
            data: Data::default(),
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

impl Store {
    fn vault(&self) -> Result<Vault> {
        match &self.state {
            State::Open(vault) => Ok(vault.clone()),
            _ => Err(Error::Locked),
        }
    }

    /// Runs `work` with the vault in the background, then shows the new content.
    fn with_vault<R: Send + 'static>(
        &self,
        cx: &mut Context<Self>,
        work: impl FnOnce(&Vault) -> Result<R> + Send + 'static,
    ) -> Task<Result<R>> {
        let vault = self.vault();
        let work = cx.background_spawn(async move {
            let vault = vault?;
            let result = work(&vault)?;
            Ok::<_, Error>((result, Data::load(&vault)?))
        });
        cx.spawn(async move |this, cx| {
            let (result, data) = work.await?;
            let _ = this.update(cx, |this, cx| {
                // The vault can have been locked in the meantime.
                if matches!(this.state, State::Open(_)) {
                    this.data = data;
                    cx.notify();
                }
            });
            Ok(result)
        })
    }

    /// Stores changes: either all of them or none.
    pub fn change<R: Send + 'static>(
        &self,
        cx: &mut Context<Self>,
        change: impl FnOnce(&Writer<'_>) -> Result<R> + Send + 'static,
    ) -> Task<Result<R>> {
        self.with_vault(cx, |vault| vault.write(change))
    }

    pub fn import_termius(
        &self,
        cx: &mut Context<Self>,
    ) -> Task<
        Result<
            (termirust_import::Added, termirust_import::Skipped),
            termirust_import::termius::Error,
        >,
    > {
        use termirust_import::termius;
        let read = cx.background_spawn(async {
            let dir = termius::find().ok_or(termius::Error::NotInstalled)?;
            let keychain = OsKeychain::default();
            termius::read(&dir, |service| keychain.foreign(service, termius::ACCOUNT))
        });
        cx.spawn(async move |this, cx| {
            let import = read.await?;
            let skipped = import.skipped;
            let saved = this
                .update(cx, |this, cx| {
                    this.with_vault(cx, move |vault| import.save(vault))
                })
                .map_err(|_| Error::Locked)?;
            Ok((saved.await?, skipped))
        })
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open(_))
    }

    pub fn set_password(
        &self,
        password: Option<Secret>,
        cx: &mut Context<Self>,
    ) -> Task<Result<()>> {
        self.with_vault(cx, move |vault| vault.set_password(password.as_ref()))
    }

    pub fn verify_password(&self, password: Secret, cx: &mut Context<Self>) -> Task<Result<bool>> {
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
