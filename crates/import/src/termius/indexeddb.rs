//! Reads object stores from Chromium's IndexedDB files.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use super::leveldb::{self, Reader};
use super::v8::{self, Value};

/// Every key starts with the database, object store and index it belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Prefix {
    database: u64,
    store: u64,
    index: u64,
}

fn prefix(r: &mut Reader<'_>) -> Option<Prefix> {
    let sizes = r.byte()?;
    let mut number = |size: u8| {
        let bytes = r.take(size as usize + 1)?;
        Some(little_endian(bytes))
    };
    Some(Prefix {
        database: number(sizes >> 5)?,
        store: number(sizes >> 2 & 7)?,
        index: number(sizes & 3)?,
    })
}

fn little_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .take(8)
        .rev()
        .fold(0, |n, b| n << 8 | u64::from(*b))
}

fn utf16(bytes: &[u8]) -> String {
    let (units, _) = bytes.as_chunks();
    let units = units.iter().map(|u| u16::from_be_bytes(*u));
    char::decode_utf16(units)
        .map(|c| c.unwrap_or('\u{fffd}'))
        .collect()
}

fn string(r: &mut Reader<'_>) -> Option<String> {
    let units = r.length()?;
    r.take(units.checked_mul(2)?).map(utf16)
}

pub(super) struct Row {
    /// The record's key when it is a number.
    pub key: Option<f64>,
    pub fields: HashMap<String, Value>,
}

#[derive(Default)]
pub(super) struct Tables {
    pub rows: HashMap<String, Vec<Row>>,
    /// Records in a format this reader does not know.
    pub unreadable: usize,
}

/// Reads the first object store of every database accepted by `wanted`.
pub(super) fn read(dir: &Path, wanted: impl Fn(&str) -> bool) -> Result<Tables, leveldb::Error> {
    const DATABASE_NAME: u8 = 201;
    const RECORDS: u64 = 1;

    let is_needed = |key: &[u8]| {
        let mut r = Reader(key);
        match prefix(&mut r) {
            Some(Prefix { database: 0, .. }) => r.byte() == Some(DATABASE_NAME),
            Some(p) => p.store != 0 && p.index == RECORDS,
            None => false,
        }
    };
    let entries = leveldb::read(dir, is_needed)?;

    let mut names = HashMap::new();
    for (key, value) in &entries {
        let mut r = Reader(key);
        if prefix(&mut r).is_some_and(|p| p.database == 0) {
            r.byte();
            let _origin = string(&mut r);
            if let Some(name) = string(&mut r) {
                names.insert(little_endian(value), name);
            }
        }
    }

    let mut tables = Tables::default();
    let mut left = Some(leveldb::BUDGET);
    let mut stores: BTreeMap<u64, u64> = BTreeMap::new();
    for (key, value) in &entries {
        let mut r = Reader(key);
        let Some(p) = prefix(&mut r).filter(|p| p.database != 0) else {
            continue;
        };
        let Some(name) = names.get(&p.database).filter(|name| wanted(name)) else {
            continue;
        };
        // Entries are sorted, so the first store seen is the one with the lowest id.
        if *stores.entry(p.database).or_insert(p.store) != p.store {
            continue;
        }
        let key = match r.byte() {
            Some(3) => r.array().map(f64::from_le_bytes),
            _ => None,
        };
        let mut content = Reader(value);
        let decoded = content
            .varint()
            .and_then(|_| v8::decode(content.0, &mut left));
        if left.is_none() {
            return Err(leveldb::Error::Damaged("value limit"));
        }
        match decoded {
            Some(Value::Object(fields)) => tables
                .rows
                .entry(name.clone())
                .or_default()
                .push(Row { key, fields }),
            Some(_) => {}
            None => tables.unreadable += 1,
        }
    }
    Ok(tables)
}

/// Builds databases for tests.
#[cfg(test)]
pub(super) mod testing {
    use super::super::leveldb::testing::{batch, database, log, table, varint};
    use super::super::v8::testing::encode;
    use super::*;

    fn string(text: &str) -> Vec<u8> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut out = varint(units.len() as u64);
        out.extend(units.iter().flat_map(|u| u.to_be_bytes()));
        out
    }

    /// Every database has one store with the given rows. The key is the row's number.
    pub fn write(dir: &Path, databases: &[(&str, Vec<Value>)]) {
        let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (i, (name, rows)) in databases.iter().enumerate() {
            let id = i as u8 + 1;
            let key = [vec![0, 0, 0, 0, 201], string("file__0"), string(name)].concat();
            entries.push((key, vec![id]));
            for (n, row) in rows.iter().enumerate() {
                let mut key = vec![0, id, 1, 1, 3];
                key.extend((n as f64 + 1.).to_le_bytes());
                entries.push((key, [vec![9], encode(row)].concat()));
            }
        }
        let batches: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(i, (k, v))| batch(i as u64 + 10, &[(k.as_slice(), Some(v.as_slice()))]))
            .collect();
        database(dir, &table(&[(b"unrelated", 1, Some(b""))]), &log(&batches));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_found_by_database_name() {
        let dir = tempfile::tempdir().expect("dir");
        let row =
            |name: &str| Value::Object(HashMap::from([("label".into(), Value::Text(name.into()))]));
        testing::write(
            dir.path(),
            &[
                ("hosts", vec![row("a"), row("ş")]),
                ("history", vec![row("ignored")]),
            ],
        );
        let tables = read(dir.path(), |name| name == "hosts").expect("reads");
        assert_eq!(tables.rows.len(), 1);
        let hosts = &tables.rows["hosts"];
        let second = hosts.iter().find(|row| row.key == Some(2.)).expect("row");
        assert_eq!(second.fields["label"], Value::Text("ş".into()));
        assert_eq!(tables.unreadable, 0);
    }
}
