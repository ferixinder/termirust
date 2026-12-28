use crate::store::store;
use gpui::*;
use termirust_vault::{HostId, HostSystem, OperatingSystem as Os, SystemId};

// Start the probe only once the user's channel is running. Some servers allow just one.
pub enum Detection {
    Identified(Os),
    Probe(termirust_ssh::Connection),
}

pub fn detect(host: HostId, detection: Detection, cx: &mut App) {
    store(cx).update(cx, |store, cx| {
        match detection {
            Detection::Identified(os) => {
                store.detected.insert(host, Some(os));
            }
            Detection::Probe(_) => {
                if store.detected.contains_key(&host) {
                    return;
                }
                store.detected.insert(host, None);
            }
        }
        cx.spawn(async move |this, cx| {
            let probe = matches!(detection, Detection::Probe(_));
            let system = match detection {
                Detection::Identified(os) => os,
                Detection::Probe(connection) => {
                    let Some(output) = connection.os_release().await else {
                        return;
                    };
                    let Some(os) = release(&output.stdout) else {
                        return;
                    };
                    os
                }
            };
            let _ = this.update(cx, |store, cx| {
                let expected = (!probe).then_some(system);
                if store.detected.get(&host) != Some(&expected)
                    || store.data.host(host).is_none()
                    || store.data.systems.get(&host) == Some(&system)
                {
                    return;
                }
                store
                    .change(cx, move |w| {
                        if !w
                            .list::<termirust_vault::Host>()?
                            .iter()
                            .any(|h| h.id == host)
                        {
                            return Ok(());
                        }
                        let old = w.list::<HostSystem>()?.into_iter().find(|r| r.host == host);
                        if old.as_ref().is_some_and(|record| record.system == system) {
                            return Ok(());
                        }
                        let id = old.map_or_else(SystemId::new, |r| r.id);
                        w.put(&HostSystem { id, host, system })
                    })
                    .detach();
            });
        })
        .detach();
    });
}

fn named(id: &str) -> Option<Os> {
    Some(match id {
        "ubuntu" => Os::Ubuntu,
        "debian" => Os::Debian,
        "fedora" => Os::Fedora,
        "rhel" | "redhat" => Os::RedHat,
        "centos" => Os::CentOs,
        "rocky" => Os::Rocky,
        "almalinux" => Os::AlmaLinux,
        "arch" | "archlinux" => Os::Arch,
        "alpine" => Os::Alpine,
        "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" => Os::OpenSuse,
        "raspbian" => Os::RaspberryPi,
        "amzn" => Os::Amazon,
        "linux" => Os::Linux,
        "freebsd" => Os::FreeBsd,
        "darwin" | "macos" => Os::MacOs,
        "windows" => Os::Windows,
        _ => return None,
    })
}

pub fn identification(bytes: &[u8]) -> Option<Os> {
    if bytes.len() > 255 || !bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return None;
    }
    let lower = std::str::from_utf8(bytes).ok()?.to_ascii_lowercase();
    let text = lower
        .strip_prefix("ssh-2.0-")
        .or_else(|| lower.strip_prefix("ssh-1.99-"))?;
    if text.starts_with("openssh_for_windows_") {
        return Some(Os::Windows);
    }
    text.split_ascii_whitespace()
        .find_map(|word| named(word.split_once('-').map_or(word, |p| p.0)))
}

fn release(bytes: &[u8]) -> Option<Os> {
    if bytes.len() > 4096
        || bytes
            .iter()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\r' | b'\n' | b'\t'))
    {
        return None;
    }
    let text = std::str::from_utf8(bytes)
        .ok()?
        .trim_end_matches(['\r', '\n']);
    match text {
        "Linux" => return Some(Os::Linux),
        "Darwin" => return Some(Os::MacOs),
        "FreeBSD" => return Some(Os::FreeBsd),
        _ => {}
    }
    let mut ids = text.lines().filter_map(|line| line.strip_prefix("ID="));
    let value = ids.next()?;
    if ids.next().is_some() {
        return None;
    }
    let id = match value.as_bytes().first()? {
        b'"' => value[1..].strip_suffix('"')?,
        b'\'' => value[1..].strip_suffix('\'')?,
        _ => value,
    };
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    {
        return None;
    }
    if id.starts_with("opensuse-") && id.len() > "opensuse-".len() {
        return Some(Os::OpenSuse);
    }
    Some(named(id).unwrap_or(Os::Linux))
}

#[cfg(test)]
mod tests {
    use super::{Os, identification, release};
    #[test]
    fn banners() {
        for (id, os) in [
            ("OpenSSH_9.6p1 Ubuntu-3ubuntu13", Os::Ubuntu),
            ("OpenSSH_for_Windows_9.5", Os::Windows),
            ("OpenSSH_9 Debian-2", Os::Debian),
            ("OpenSSH_9 Raspbian-2", Os::RaspberryPi),
            ("OpenSSH_9 FreeBSD-1", Os::FreeBsd),
        ] {
            assert_eq!(identification(format!("SSH-2.0-{id}").as_bytes()), Some(os));
        }
        assert_eq!(identification(b"garbage Ubuntu"), None);
        assert_eq!(identification(&[b'a'; 256]), None);
    }
    #[test]
    fn releases() {
        assert_eq!(release(b"NAME=Example\nID=\"ubuntu\"\n"), Some(Os::Ubuntu));
        assert_eq!(release(b"ID='rocky'"), Some(Os::Rocky));
        assert_eq!(release(b"Darwin\n"), Some(Os::MacOs));
        for id in ["kali", "linuxmint", "nixos", "ol", "sles", "test.os-1_2"] {
            assert_eq!(release(format!("ID={id}").as_bytes()), Some(Os::Linux));
        }
        assert_eq!(release(b"ID=opensuse-slowroll"), Some(Os::OpenSuse));
        for bad in [
            "ID='ubuntu",
            "ID=ubuntu;echo",
            "ID=ubuntu\nID=debian",
            "ID=",
            "ID=bad id",
            "ID=ubuntu ",
            "ID=Linux",
            "ID='bad$'",
            "garbage",
            "ID=ubuntu\0",
        ] {
            assert_eq!(release(bad.as_bytes()), None);
        }
        assert_eq!(release(&[b'x'; 4097]), None);
    }
}
