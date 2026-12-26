use super::*;
use crate::common::testing::{HOST_KEY, PRIVATE_KEY};
use termirust_vault::Forward;

/// A home folder.
struct Fixture(tempfile::TempDir);

impl Fixture {
    fn new(config: &str) -> Self {
        Self(tempfile::tempdir().expect("dir")).write("config", config)
    }

    fn write(self, name: &str, content: &str) -> Self {
        let path = self.0.path().join(".ssh").join(name);
        std::fs::create_dir_all(path.parent().expect("folder")).expect("folder");
        std::fs::write(path, content).expect("written");
        self
    }

    fn try_read(&self) -> Result<Import, Error> {
        let ssh = self.0.path().join(".ssh");
        read(&ssh.join("config"), &ssh.join("known_hosts"), self.0.path())
    }

    fn read(&self) -> Import {
        self.try_read().expect("imports")
    }
}

fn host<'a>(import: &'a Import, name: &str) -> &'a Host {
    let mut hosts = import.hosts.iter().filter(|host| host.name() == name);
    let host = hosts.next().expect("host");
    assert!(hosts.next().is_none(), "{name} exists twice");
    host
}

fn login<'a>(import: &'a Import, name: &str) -> &'a Identity {
    let id = host(import, name).settings.identity;
    let login = import.identities.iter().find(|i| Some(i.id) == id);
    login.expect("identity")
}

fn jumps<'a>(import: &'a Import, name: &str) -> Vec<&'a str> {
    let jumps = host(import, name).settings.jump_hosts.iter().flatten();
    let find = |id: &HostId| import.hosts.iter().find(|h| h.id == *id);
    jumps
        .map(|id| find(id).expect("jump host").name())
        .collect()
}

#[test]
fn first_value_wins_across_matching_blocks() {
    let f = Fixture::new(
        "ServerAliveInterval=1m
         Host web db !old
           HostName %h.example.org
           User = deploy
           port 2222
         Host *b !db
           Port 1
           User other
           ForwardAgent yes
           SetEnv LANG=C \"A=x y\" LANG=no
           SetEnv B=2
         Match host web
           User matched
         Host *
           User nobody
           ServerAliveInterval 5
           Unknown thing
         Host old 192.0.2.1",
    );
    let import = f.read();
    assert_eq!(import.hosts.len(), 4);
    let web = host(&import, "web");
    assert_eq!(web.address, "web.example.org");
    assert_eq!(login(&import, "web").username, "deploy");
    assert_eq!(web.settings.port, Some(2222));
    assert_eq!(web.settings.agent_forwarding, Some(true));
    assert_eq!(web.settings.keepalive_seconds, Some(60));
    let environment = [("LANG", "C"), ("A", "x y")].map(|(n, v)| (n.into(), v.into()));
    assert_eq!(web.settings.environment, environment);
    assert_eq!(host(&import, "db").settings.agent_forwarding, None);
    assert_eq!(login(&import, "old").username, "nobody");
    assert_eq!(host(&import, "192.0.2.1").label, "");
    assert_eq!(import.skipped.match_blocks, 1);
    assert_eq!(import.skipped.unreadable, 0);
}

#[test]
fn unusable_values_are_counted_once() {
    let f = Fixture::new(
        "Host a b
           HostName %x
           Port 99999
           ForwardAgent $SSH_AUTH_SOCK
           ServerAliveInterval x
           SetEnv broken
           User \"open",
    );
    let import = f.read();
    assert_eq!(host(&import, "a").address, "a");
    assert_eq!(host(&import, "a").settings, Settings::default());
    assert_eq!(import.skipped.unreadable, 6);
}

#[test]
fn includes_belong_to_the_block_they_are_in() {
    let f = Fixture::new(
        "Include conf.d/*.conf ~/.ssh/extra missing
         Host a*
           Include inner
         Match all
           Include extra
         Host b
           Port 5",
    )
    .write("conf.d/2.conf", "Host b\nUser second")
    .write("conf.d/1.conf", "Host b\nUser first")
    .write("conf.d/.hidden.conf", "Host hidden")
    .write("conf.d/other", "Host other")
    .write("extra", "Host abc")
    // The outer block has to match as well. The last line is a cycle.
    .write("inner", "Port 7\nHost b ab\nUser inner\nInclude config");
    let import = f.read();
    let mut names: Vec<_> = import.hosts.iter().map(Host::name).collect();
    names.sort();
    assert_eq!(names, ["ab", "abc", "b"]);
    assert_eq!(login(&import, "b").username, "first");
    assert_eq!(host(&import, "b").settings.port, Some(5));
    assert_eq!(host(&import, "abc").settings.port, Some(7));
    assert_eq!(login(&import, "ab").username, "inner");
    assert_eq!(import.skipped.unreadable, 1);
}

#[test]
fn too_much_is_an_error() {
    let refused = |f: Fixture| assert!(matches!(f.try_read(), Err(Error::TooLarge)));

    let mut deep = Fixture::new("Include 0");
    for i in 0..20 {
        deep = deep.write(&i.to_string(), &format!("Include {}", i + 1));
    }
    refused(deep);

    let bomb = "Include b/*\n".repeat(50);
    let mut wide = Fixture::new("Include a/*");
    for i in 0..50 {
        wide = wide.write(&format!("a/{i}"), &bomb);
        wide = wide.write(&format!("b/{i}"), "");
    }
    refused(wide);

    refused(Fixture::new(&format!("Host {}", "x ".repeat(20_000))));
    let many: String = (0..=MAX_HOSTS).map(|i| format!("Host h{i}\n")).collect();
    refused(Fixture::new(&many));
}

#[test]
fn endless_jumps_end() {
    // Every jump host needs yet another one.
    let import = Fixture::new("Host a\nHost *\nProxyJump x.%h").read();
    assert_eq!(import.hosts.len(), 128);
    assert_eq!(import.skipped.unreadable, 1);
}

#[test]
fn hosts_share_key_files() {
    let certificate = "ssh-ed25519-cert-v01@openssh.com AAAA comment";
    let f = Fixture::new(
        "Host a b
           IdentityFile ~/.ssh/missing
           IdentityFile ~/.ssh/id
         Host c
           IdentityFile \"%d/.ssh/%n.key\"
         Host d
           IdentityFile ~/.ssh/id
           CertificateFile ~/.ssh/d.pub
         Host e
           IdentityFile ~/.ssh/config
         Host f
           IdentityFile none
         Host *
           IdentityFile ~/.ssh/id",
    )
    .write("id", PRIVATE_KEY)
    .write("id.pub", &format!("ssh-ed25519 {HOST_KEY} me@here"))
    .write("c.key", PRIVATE_KEY)
    .write("c.key-cert.pub", certificate)
    .write("d.pub", certificate);
    let import = f.read();
    let key = |name| {
        let id = login(&import, name).key;
        let key = import.keys.iter().find(|k| Some(k.id) == id);
        key.expect("key")
    };
    assert_eq!(import.keys.len(), 3);
    assert_eq!(key("a").id, key("b").id);
    assert_eq!(key("a").private.expose(), PRIVATE_KEY);
    assert_eq!(key("a").public, format!("ssh-ed25519 {HOST_KEY}"));
    assert_eq!(key("a").certificate, None);
    assert_eq!(key("c").label, "c.key");
    assert_eq!(key("c").certificate.as_deref(), Some(certificate));
    assert_eq!(key("d").certificate.as_deref(), Some(certificate));
    // The config itself is not a key, so the next file is used.
    assert_eq!(key("e").id, key("a").id);
    assert_eq!(host(&import, "f").settings.identity, None);
    assert_eq!(import.skipped.unreadable, 2);
    assert!(!format!("{import:?}").contains("OPENSSH"));
}

#[test]
fn jump_hosts_are_complete_and_exist() {
    let f = Fixture::new(
        "Host app
           ProxyJump root@inner:2200,last
           ProxyCommand ignored
         Host inner
           User root
           Port 2200
           ProxyJump outer
           LocalForward 1 a:1
         Host same
           ProxyJump ssh://other@inner
         Host broken
           ProxyJump a:b
         Host off
           ProxyJump none
           ProxyCommand ignored
         Host *
           ProxyJump outer",
    );
    let import = f.read();
    assert_eq!(jumps(&import, "app"), ["outer", "inner", "last"]);
    assert_eq!(jumps(&import, "last"), ["outer"]);
    assert_eq!(jumps(&import, "outer"), [""; 0]);
    assert_eq!(jumps(&import, "same"), ["outer", "other@inner"]);
    let other = host(&import, "other@inner");
    assert_eq!(login(&import, "other@inner").username, "other");
    assert_eq!(
        (&*other.address, other.settings.port),
        ("inner", Some(2200))
    );
    assert_eq!(jumps(&import, "off"), [""; 0]);
    assert_eq!(import.hosts.len(), 8);
    assert_eq!(import.forwards.len(), 1);
    assert_eq!(import.skipped.unreadable, 1);
    assert!(import.proxies.is_empty());

    let cycle = Fixture::new("Host a\nProxyJump b\nHost b\nProxyJump c\nHost c\nProxyJump a");
    assert_eq!(jumps(&cycle.read(), "a"), ["c", "b"]);
}

#[test]
fn proxy_commands_and_forwards() {
    let f = Fixture::new(
        "Host a b
           ProxyCommand nc -x \"proxy:1080\" %h %p # %%n
           LocalForward 8080 db:5432
           LocalForward *:8081 [::1]:80
           RemoteForward localhost:9000 127.0.0.1:9001
           RemoteForward 1080
           DynamicForward 1081
           LocalForward /run/a.sock db:1
           LocalForward 0 db:1
         Host c
           ProxyCommand ssh -l %r %n
           User $(x)
         Host d
           ProxyCommand none
         Host *
           ProxyCommand other",
    );
    let import = f.read();
    let proxy = |name| {
        let id = host(&import, name).settings.proxy;
        let proxy = import.proxies.iter().find(|p| Some(p.id) == id);
        proxy.map(|proxy| proxy.command.as_str())
    };
    let shared = r#"nc -x "proxy:1080" %h %p # %%n"#;
    assert_eq!((proxy("a"), proxy("b")), (Some(shared), Some(shared)));
    assert_eq!(proxy("c"), Some("ssh -l %r c"));
    assert_eq!(proxy("d"), None);
    assert_eq!(import.proxies.len(), 2);

    let of_a = |f: &&Forward| f.host == host(&import, "a").id;
    let forwards: Vec<_> = import
        .forwards
        .iter()
        .filter(of_a)
        .map(|f| {
            let bind = (&*f.bind_address, f.bind_port);
            (f.kind, bind, (&*f.target_address, f.target_port))
        })
        .collect();
    let localhost = "127.0.0.1";
    let expected = [
        (ForwardKind::Local, (localhost, 8080), ("db", 5432)),
        (ForwardKind::Local, ("0.0.0.0", 8081), ("::1", 80)),
        (ForwardKind::Remote, (localhost, 9000), (localhost, 9001)),
        (ForwardKind::Dynamic, (localhost, 1081), ("", 0)),
    ];
    assert_eq!(forwards, expected);
    assert_eq!(import.skipped.unreadable, 3);
}

#[test]
fn known_hosts_without_a_config() {
    let f = Fixture::new("");
    std::fs::remove_file(f.0.path().join(".ssh/config")).expect("removed");
    assert!(matches!(f.try_read(), Err(Error::NotFound)));
    let key = format!("ssh-ed25519 {HOST_KEY}");
    let f = f.write(
        "known_hosts",
        &format!(
            "# comment\n\na.example,[b.example]:2200,192.0.2.1 {key} me\r\n\
             |1|c2FsdA==|aGFzaA== {key}\n*.example,!x.example {key}\n\
             @revoked c.example {key}\nd.example ssh-rsa {HOST_KEY}\n\
             e.example\n[f.example]:0 {key}\n"
        ),
    );
    let import = f.read();
    let known: Vec<_> = import
        .known_hosts
        .iter()
        .map(|k| (&*k.address, k.port))
        .collect();
    let expected = [("a.example", 22), ("b.example", 2200), ("192.0.2.1", 22)];
    assert_eq!(known, expected);
    assert_eq!(import.known_hosts[0].key, key);
    assert_eq!(import.skipped.known_hosts, 4);
    assert_eq!(import.skipped.unreadable, 3);
}

#[test]
fn ids_are_stable() {
    let f = Fixture::new("Host a\nUser x\nIdentityFile ~/.ssh/id\nLocalForward 1 b:2")
        .write("id", PRIVATE_KEY);
    let (first, second) = (f.read(), f.read());
    assert_eq!(first.hosts, second.hosts);
    assert_eq!(first.identities, second.identities);
    assert_eq!(first.keys, second.keys);
    assert_eq!(first.forwards, second.forwards);
}

#[test]
fn times() {
    assert_eq!(seconds("30"), Some(30));
    assert_eq!(seconds("1h30m5"), Some(5405));
    for text in ["", "x", "m", "5x", "99999999w", "ş"] {
        assert_eq!(seconds(text), None);
    }
}
