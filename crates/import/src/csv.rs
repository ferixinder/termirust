//! Reads a list of hosts from a table with a header line.
//!
//! Known columns are name, address, port, username, password, group (`/` separates nested
//! groups) and tags. Only the address is required, unknown columns are ignored.

use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;

use termirust_vault::{
    Group, GroupId, Host, HostId, Identity, IdentityId, Protocol, Secret, Settings,
};

use crate::common::{parse_port, read_file, uuid};
use crate::{Error, Import};

const MAX_FILE: usize = 16 * 1024 * 1024;
const MAX_ROWS: usize = 50_000;
const MAX_GROUP_DEPTH: usize = 32;

pub fn read(path: &Path) -> Result<Import, Error> {
    let bytes = read_file(path, MAX_FILE)?.ok_or(Error::NotFound)?;
    parse(std::str::from_utf8(&bytes).map_err(|_| Error::NotText)?)
}

pub fn parse(text: &str) -> Result<Import, Error> {
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let mut rows = Rows {
        rest: text,
        separator: separator(text),
    };
    let header = rows.next().unwrap_or_default();
    let find = |names: &[&str]| {
        header.iter().position(|cell| {
            let title = cell.text().trim().to_lowercase();
            names.contains(&&*title)
        })
    };
    let address = find(&["address", "host", "hostname", "ip"]).ok_or(Error::NoAddressColumn)?;
    let name = find(&["name", "label", "title"]);
    let port = find(&["port"]);
    let username = find(&["username", "user", "login"]);
    let password = find(&["password"]);
    let group = find(&["group", "folder"]);
    let tags = find(&["tags", "tag"]);

    let mut out = Import::default();
    let mut groups = HashSet::new();
    for (index, row) in rows.enumerate() {
        if index >= MAX_ROWS {
            return Err(Error::TooLarge);
        }
        if row.iter().all(|cell| cell.raw.trim().is_empty()) {
            continue;
        }
        let cell = |column: Option<usize>| match column.and_then(|column| row.get(column)) {
            Some(cell) => cell.text(),
            None => Cow::Borrowed(""),
        };
        let (address, name) = (cell(Some(address)), cell(name));
        let (address, name) = (address.trim(), name.trim());
        let (port_text, username) = (cell(port), cell(username));
        let (port_text, username) = (port_text.trim(), username.trim());
        let port = parse_port(port_text);
        let group = cell(group);
        let path = group.split('/').map(str::trim);
        let path: Vec<_> = path.filter(|part| !part.is_empty()).collect();
        if address.is_empty()
            || (port.is_none() && !port_text.is_empty())
            || path.len() > MAX_GROUP_DEPTH
            || row.iter().any(|cell| cell.unclosed)
        {
            out.skipped.unreadable += 1;
            continue;
        }

        let mut group = None;
        for depth in 1..=path.len() {
            let id = GroupId::from_uuid(uuid("csv group", &path[..depth]));
            if groups.insert(id) {
                out.groups.push(Group {
                    id,
                    label: path[depth - 1].into(),
                    parent: group,
                    settings: Settings::default(),
                });
            }
            group = Some(id);
        }

        // Everything that tells two rows apart, but nothing secret.
        let group_path = path.join("/");
        let parts = [&*group_path, name, address, port_text, username];
        // Not trimmed: spaces can be part of a password.
        let password = Some(cell(password)).filter(|password| !password.is_empty());
        let identity = (!username.is_empty() || password.is_some()).then(|| Identity {
            id: IdentityId::from_uuid(uuid("csv login", &parts)),
            label: String::new(),
            username: username.into(),
            password: password.map(Secret::new),
            key: None,
        });
        out.hosts.push(Host {
            id: HostId::from_uuid(uuid("csv host", &parts)),
            label: if name == address { "" } else { name }.into(),
            address: address.into(),
            protocol: Protocol::Ssh,
            group,
            tags: cell(tags)
                .split([',', ';', '|'])
                .map(str::trim)
                .filter(|tag| !tag.is_empty())
                .map(str::to_owned)
                .collect(),
            notes: String::new(),
            settings: Settings {
                port,
                identity: identity.as_ref().map(|identity| identity.id),
                ..Settings::default()
            },
        });
        out.identities.extend(identity);
    }
    Ok(out)
}

/// The one that is most frequent in the header line. A comma if there is only one column.
fn separator(text: &str) -> char {
    let header = text.split(['\r', '\n']).next().unwrap_or_default();
    let count = |separator: &char| header.matches(*separator).count();
    // The last one of equal counts wins.
    let candidates = ['\t', ';', ','];
    candidates.into_iter().max_by_key(count).unwrap_or(',')
}

/// Part of the text, so that passwords are not copied more than necessary.
struct Cell<'a> {
    /// Without the quotes around it.
    raw: &'a str,
    quoted: bool,
    /// The quote never ended, so the cell swallowed the rest of the file.
    unclosed: bool,
}

impl<'a> Cell<'a> {
    fn text(&self) -> Cow<'a, str> {
        if self.quoted && self.raw.contains("\"\"") {
            self.raw.replace("\"\"", "\"").into()
        } else {
            self.raw.into()
        }
    }
}

struct Rows<'a> {
    rest: &'a str,
    separator: char,
}

impl<'a> Iterator for Rows<'a> {
    type Item = Vec<Cell<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let ends = [self.separator, '\r', '\n'];
        let mut row = Vec::new();
        loop {
            let cell;
            if let Some(content) = self.rest.trim_start_matches(' ').strip_prefix('"') {
                let end = closing_quote(content);
                cell = Cell {
                    raw: &content[..end.unwrap_or(content.len())],
                    quoted: true,
                    unclosed: end.is_none(),
                };
                let after = end.map_or("", |end| &content[end + 1..]);
                // Anything between the quote and the separator is a mistake.
                self.rest = after.find(ends).map_or("", |next| &after[next..]);
            } else {
                let end = self.rest.find(ends).unwrap_or(self.rest.len());
                cell = Cell {
                    raw: &self.rest[..end],
                    quoted: false,
                    unclosed: false,
                };
                self.rest = &self.rest[end..];
            }
            row.push(cell);
            if let Some(rest) = self.rest.strip_prefix(self.separator) {
                self.rest = rest;
                continue;
            }
            let line_end = self.rest.strip_prefix("\r\n");
            let line_end = line_end.or_else(|| self.rest.strip_prefix(['\r', '\n']));
            self.rest = line_end.unwrap_or_default();
            return Some(row);
        }
    }
}

/// The first quote that is not doubled.
fn closing_quote(text: &str) -> Option<usize> {
    let mut from = 0;
    loop {
        let quote = from + text[from..].find('"')?;
        if !text[quote + 1..].starts_with('"') {
            return Some(quote);
        }
        from = quote + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_table() {
        let import = parse(
            "\u{feff}Name;Address;Port;Username;Password;Group;Tags;Extra\r\n\
             Web;web.example;2222;root;\" p;\"\"w\"\"\n \";Müşteriler/Web;prod, eu;x\r\n\
             ;192.0.2.1;;;;Müşteriler;\r\n\
             \r\n\
             Bad port;b.example;99999;;;;\r\n\
             No address;;22;;;;\r\n\
             short;c.example",
        )
        .expect("imports");
        assert_eq!(import.skipped.unreadable, 2);
        assert_eq!(import.hosts.len(), 3);
        let web = &import.hosts[0];
        assert_eq!((web.name(), &*web.address), ("Web", "web.example"));
        assert_eq!(web.settings.port, Some(2222));
        assert_eq!(web.tags, ["prod", "eu"]);
        assert_eq!(import.identities.len(), 1);
        let login = &import.identities[0];
        assert_eq!(web.settings.identity, Some(login.id));
        assert_eq!(login.username, "root");
        assert_eq!(login.password, Some(Secret::new(" p;\"w\"\n ")));

        let [outer, inner] = &import.groups[..] else {
            panic!("groups");
        };
        assert_eq!((&*outer.label, &*inner.label), ("Müşteriler", "Web"));
        assert_eq!(inner.parent, Some(outer.id));
        assert_eq!(web.group, Some(inner.id));
        assert_eq!(import.hosts[1].group, Some(outer.id));
        assert_eq!(import.hosts[1].name(), "192.0.2.1");
        assert_eq!(import.hosts[2].name(), "short");
    }

    #[test]
    fn other_separators_and_single_columns() {
        for text in [
            "host,user\na,b\n",
            "host\tuser\ra\tb",
            " \"host\" x, \"user\"\n \"a\" , b",
        ] {
            let import = parse(text).expect("imports");
            assert_eq!(import.hosts[0].address, "a", "{text}");
            assert_eq!(import.identities[0].username, "b", "{text}");
        }
        assert_eq!(parse("ip\na\nb").expect("imports").hosts.len(), 2);
    }

    #[test]
    fn broken_files() {
        assert!(matches!(parse(""), Err(Error::NoAddressColumn)));
        assert!(matches!(parse("a,b\n1,2"), Err(Error::NoAddressColumn)));
        let import = parse("host,password\na,\"open\nb,c\n").expect("imports");
        assert_eq!((import.hosts.len(), import.skipped.unreadable), (0, 1));
        let deep = format!("host,group\na,{}", "x/".repeat(100_000));
        assert_eq!(parse(&deep).expect("imports").skipped.unreadable, 1);
        let long = format!("host\n{}", "a\n".repeat(MAX_ROWS + 1));
        assert!(matches!(parse(&long), Err(Error::TooLarge)));
        for text in [
            "host\n\"",
            "host\n\"\"\"",
            "\"host",
            "host\n,,,\n\"\",",
            "ş\"é",
        ] {
            let _ = parse(text);
        }
    }

    #[test]
    fn files_are_checked() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("hosts.csv");
        assert!(matches!(read(&path), Err(Error::NotFound)));
        std::fs::write(&path, b"host\n\xfe").expect("written");
        assert!(matches!(read(&path), Err(Error::NotText)));
        std::fs::write(&path, "host\na").expect("written");
        let (first, second) = (read(&path).expect("read"), read(&path).expect("read"));
        assert_eq!(first.hosts, second.hosts);
    }
}
