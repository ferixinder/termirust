//! A read-only LevelDB reader.
//!
//! It never locks, repairs or compacts the database, so it is safe to use on the live
//! files of a running application.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::{fs, io};

pub(super) const BUDGET: usize = 1024 * 1024 * 1024;
const LOG_BLOCK: usize = 32 * 1024;
const TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;
/// Far above any real profile; protects against reading something absurd.
const MAX_BLOCK: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("the database is damaged ({0})")]
    Damaged(&'static str),
    #[error("the database uses an unknown compression")]
    Compression,
}

type Result<T, E = Error> = std::result::Result<T, E>;

/// Splits bytes off the front. Every read is bounds-checked.
#[derive(Clone, Copy)]
pub(super) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    pub fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub fn varint(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    pub fn length(&mut self) -> Option<usize> {
        self.varint()?.try_into().ok()
    }

    fn slice(&mut self) -> Option<&'a [u8]> {
        let len = self.length()?;
        self.take(len)
    }
}

/// The newest value of every key accepted by `wanted`.
pub(super) fn read(
    dir: &Path,
    wanted: impl Fn(&[u8]) -> bool,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    // The application may replace files while we read. Start over with the new list then.
    let mut files = BUDGET;
    let mut blocks = BUDGET;
    let mut attempts = 0;
    loop {
        match read_once(dir, &wanted, &mut files, &mut blocks) {
            Err(Error::Io(err)) if err.kind() == io::ErrorKind::NotFound && attempts < 5 => {
                attempts += 1;
            }
            result => return result,
        }
    }
}

type Entries = HashMap<Vec<u8>, (u64, Option<Vec<u8>>)>;

fn charge(left: &mut usize, size: usize) -> Result<()> {
    *left = left.checked_sub(size).ok_or(Error::Damaged("size limit"))?;
    Ok(())
}

fn read_file(path: PathBuf, left: &mut usize) -> Result<Vec<u8>> {
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err(Error::Damaged("file type"));
    }
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > *left as u64 {
        return Err(Error::Damaged("file"));
    }
    let mut bytes = Vec::new();
    file.take(*left as u64 + 1).read_to_end(&mut bytes)?;
    charge(left, bytes.len())?;
    Ok(bytes)
}

fn read_once(
    dir: &Path,
    wanted: &impl Fn(&[u8]) -> bool,
    files: &mut usize,
    blocks: &mut usize,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut read = |path| read_file(path, files);
    let current = read(dir.join("CURRENT"))?;
    let current = std::str::from_utf8(&current).map_err(|_| Error::Damaged("CURRENT"))?;
    let manifest = current.trim_end();
    if !manifest.starts_with("MANIFEST-") || manifest.contains(['/', '\\']) {
        return Err(Error::Damaged("CURRENT"));
    }
    let version = Version::parse(&read(dir.join(manifest))?)?;

    let mut entries = Entries::new();
    let mut add = |key: &[u8], sequence: u64, value: Option<&[u8]>| {
        if wanted(key)
            && entries
                .get(key)
                .is_none_or(|(newest, _)| sequence >= *newest)
        {
            entries.insert(key.to_vec(), (sequence, value.map(<[u8]>::to_vec)));
        }
    };

    for number in &version.tables {
        let table = match read(dir.join(format!("{number:06}.ldb"))) {
            Err(Error::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
                read(dir.join(format!("{number:06}.sst")))?
            }
            other => other?,
        };
        read_table(&table, blocks, &mut add)?;
    }
    for file in fs::read_dir(dir)? {
        let name = file?.file_name();
        let number = name
            .to_str()
            .and_then(|n| n.strip_suffix(".log"))
            .and_then(|n| n.parse::<u64>().ok());
        if let Some(number) = number
            && (number >= version.log || number == version.previous_log)
        {
            for batch in log_records(&read(dir.join(&name))?) {
                read_batch(&batch, &mut add).ok_or(Error::Damaged("log"))?;
            }
        }
    }

    Ok(entries
        .into_iter()
        .filter_map(|(key, (_, value))| Some((key, value?)))
        .collect())
}

/// Which files belong to the current state of the database.
#[derive(Default)]
struct Version {
    tables: BTreeSet<u64>,
    log: u64,
    previous_log: u64,
}

impl Version {
    fn parse(manifest: &[u8]) -> Result<Self> {
        let mut version = Self::default();
        for edit in log_records(manifest) {
            version.apply(&edit).ok_or(Error::Damaged("manifest"))?;
        }
        Ok(version)
    }

    fn apply(&mut self, edit: &[u8]) -> Option<()> {
        let mut r = Reader(edit);
        let mut deleted = Vec::new();
        let mut added = Vec::new();
        while !r.0.is_empty() {
            match r.varint()? {
                1 => drop(r.slice()?),
                2 => self.log = r.varint()?,
                3 | 4 => drop(r.varint()?),
                5 => {
                    r.varint()?;
                    r.slice()?;
                }
                6 => {
                    r.varint()?;
                    deleted.push(r.varint()?);
                }
                7 => {
                    r.varint()?;
                    added.push(r.varint()?);
                    r.varint()?;
                    r.slice()?;
                    r.slice()?;
                }
                9 => self.previous_log = r.varint()?,
                _ => return None,
            }
        }
        // A table moved to another level is deleted and added in the same edit.
        for number in deleted {
            self.tables.remove(&number);
        }
        self.tables.extend(added);
        Some(())
    }
}

/// The complete records of a log file. Stops at the first incomplete or damaged one, as
/// LevelDB does: the application may be writing it right now.
fn log_records(log: &[u8]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    let mut partial: Option<Vec<u8>> = None;
    for block in log.chunks(LOG_BLOCK) {
        let mut r = Reader(block);
        while r.0.len() >= 7 {
            let header = r;
            let (Some(crc), Some(len), Some(kind)) = (r.array(), r.array(), r.byte()) else {
                return records;
            };
            let len = u16::from_le_bytes(len) as usize;
            if kind == 0 && len == 0 {
                break;
            }
            let Some(data) = r.take(len) else {
                return records;
            };
            if unmask(u32::from_le_bytes(crc)) != crc32c(&header.0[6..7 + len]) {
                return records;
            }
            match (kind, partial.take()) {
                (1, _) => records.push(data.to_vec()),
                (2, _) => partial = Some(data.to_vec()),
                (3, Some(mut record)) => {
                    record.extend_from_slice(data);
                    partial = Some(record);
                }
                (4, Some(mut record)) => {
                    record.extend_from_slice(data);
                    records.push(record);
                }
                _ => return records,
            }
        }
    }
    records
}

fn read_batch(batch: &[u8], add: &mut impl FnMut(&[u8], u64, Option<&[u8]>)) -> Option<()> {
    let mut r = Reader(batch);
    let sequence = u64::from_le_bytes(r.array()?);
    let count = u32::from_le_bytes(r.array()?);
    for i in 0..u64::from(count) {
        let deleted = r.byte()? == 0;
        let key = r.slice()?;
        let value = if deleted { None } else { Some(r.slice()?) };
        add(key, sequence.checked_add(i)?, value);
    }
    Some(())
}

fn read_table(
    table: &[u8],
    left: &mut usize,
    add: &mut impl FnMut(&[u8], u64, Option<&[u8]>),
) -> Result<()> {
    const BAD: Error = Error::Damaged("table");
    let footer = table.len().checked_sub(48).ok_or(BAD)?;
    let mut footer = Reader(&table[footer..]);
    let magic = footer.0[40..].try_into().map_err(|_| BAD)?;
    if u64::from_le_bytes(magic) != TABLE_MAGIC {
        return Err(BAD);
    }
    let handle = |r: &mut Reader<'_>| Some((r.length()?, r.length()?));
    handle(&mut footer).ok_or(BAD)?;
    let index = handle(&mut footer).ok_or(BAD)?;

    let mut blocks = Vec::new();
    for_entries(&read_block(table, index, left)?, left, |_, value| {
        blocks.push(handle(&mut Reader(value))?);
        Some(())
    })
    .ok_or(BAD)?;
    for block in blocks {
        for_entries(&read_block(table, block, left)?, left, |key, value| {
            let (key, trailer) = key.split_last_chunk::<8>()?;
            let trailer = u64::from_le_bytes(*trailer);
            let deleted = trailer & 0xff == 0;
            add(key, trailer >> 8, (!deleted).then_some(value));
            Some(())
        })
        .ok_or(BAD)?;
    }
    Ok(())
}

fn read_block(table: &[u8], (offset, size): (usize, usize), left: &mut usize) -> Result<Vec<u8>> {
    const BAD: Error = Error::Damaged("block");
    let mut r = Reader(table.get(offset..).ok_or(BAD)?);
    let checked = r.0;
    let data = r.take(size).ok_or(BAD)?;
    let compression = r.byte().ok_or(BAD)?;
    let crc = u32::from_le_bytes(r.array().ok_or(BAD)?);
    if unmask(crc) != crc32c(&checked[..=size]) {
        return Err(BAD);
    }
    match compression {
        0 => {
            charge(left, data.len())?;
            Ok(data.to_vec())
        }
        1 => {
            let len = snap::raw::decompress_len(data).map_err(|_| BAD)?;
            charge(left, len)?;
            if len > MAX_BLOCK {
                return Err(BAD);
            }
            snap::raw::Decoder::new()
                .decompress_vec(data)
                .map_err(|_| BAD)
        }
        _ => Err(Error::Compression),
    }
}

/// Walks a block, whose keys are stored as differences to the previous key.
fn for_entries(
    block: &[u8],
    left: &mut usize,
    mut each: impl FnMut(&[u8], &[u8]) -> Option<()>,
) -> Option<()> {
    let (rest, restarts) = block.split_last_chunk::<4>()?;
    let restarts = (u32::from_le_bytes(*restarts) as usize).checked_mul(4)?;
    let mut r = Reader(rest.get(..rest.len().checked_sub(restarts)?)?);
    let mut key = Vec::new();
    while !r.0.is_empty() {
        let (shared, unshared, value) = (r.length()?, r.length()?, r.length()?);
        if shared > key.len() {
            return None;
        }
        // Prefix compression can repeat a large key for just a few bytes.
        *left = left.checked_sub(shared)?;
        key.truncate(shared);
        key.extend_from_slice(r.take(unshared)?);
        each(&key, r.take(value)?)?;
    }
    Some(())
}

fn unmask(crc: u32) -> u32 {
    crc.wrapping_sub(0xa282_ead8).rotate_left(15)
}

fn crc32c(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < 256 {
            let mut crc = i as u32;
            let mut bit = 0;
            while bit < 8 {
                crc = (crc >> 1) ^ (0x82f6_3b78 * (crc & 1));
                bit += 1;
            }
            table[i] = crc;
            i += 1;
        }
        table
    };
    !bytes.iter().fold(!0, |crc, b| {
        TABLE[((crc ^ u32::from(*b)) & 0xff) as usize] ^ (crc >> 8)
    })
}

/// Writes databases for tests.
#[cfg(test)]
pub(super) mod testing {
    use super::*;

    pub fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while value >= 0x80 {
            out.push(value as u8 | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
        out
    }

    fn slice(bytes: &[u8]) -> Vec<u8> {
        [varint(bytes.len() as u64), bytes.to_vec()].concat()
    }

    fn mask(crc: u32) -> u32 {
        crc.rotate_right(15).wrapping_add(0xa282_ead8)
    }

    pub fn log(records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for record in records {
            let mut rest = record.as_slice();
            let mut first = true;
            loop {
                let mut space = LOG_BLOCK - out.len() % LOG_BLOCK;
                if space < 7 {
                    out.resize(out.len() + space, 0);
                    space = LOG_BLOCK;
                }
                let (now, later) = rest.split_at(rest.len().min(space - 7));
                let kind = match (first, later.is_empty()) {
                    (true, true) => 1,
                    (true, false) => 2,
                    (false, false) => 3,
                    (false, true) => 4,
                };
                let checked = [&[kind], now].concat();
                out.extend(mask(crc32c(&checked)).to_le_bytes());
                out.extend((now.len() as u16).to_le_bytes());
                out.extend(checked);
                rest = later;
                first = false;
                if rest.is_empty() {
                    break;
                }
            }
        }
        out
    }

    pub fn batch(sequence: u64, entries: &[(&[u8], Option<&[u8]>)]) -> Vec<u8> {
        let mut out = sequence.to_le_bytes().to_vec();
        out.extend((entries.len() as u32).to_le_bytes());
        for (key, value) in entries {
            out.push(value.is_some() as u8);
            out.extend(slice(key));
            out.extend(value.map(slice).unwrap_or_default());
        }
        out
    }

    fn block(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut previous: &[u8] = &[];
        for (key, value) in entries {
            let shared = key.iter().zip(previous).take_while(|(a, b)| a == b).count();
            for n in [shared, key.len() - shared, value.len()] {
                out.extend(varint(n as u64));
            }
            out.extend(&key[shared..]);
            out.extend(value);
            previous = key;
        }
        out.extend([0; 4]);
        out.extend(1u32.to_le_bytes());
        out
    }

    /// Key, sequence number and value, which is missing for deletions.
    type Entry<'a> = (&'a [u8], u64, Option<&'a [u8]>);

    /// `entries` must be sorted by key.
    pub fn table(entries: &[Entry<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut store = |content: &[u8], compress: bool| {
            let offset = out.len();
            let mut data = if compress {
                snap::raw::Encoder::new()
                    .compress_vec(content)
                    .expect("compressed")
            } else {
                content.to_vec()
            };
            let size = data.len();
            data.push(compress as u8);
            let crc = mask(crc32c(&data));
            out.extend(data);
            out.extend(crc.to_le_bytes());
            [varint(offset as u64), varint(size as u64)].concat()
        };
        let entries: Vec<_> = entries
            .iter()
            .map(|(key, sequence, value)| {
                let trailer = sequence << 8 | value.is_some() as u64;
                let key = [*key, &trailer.to_le_bytes()].concat();
                (key, value.unwrap_or_default().to_vec())
            })
            .collect();
        let data = store(&block(&entries), true);
        let index = store(&block(&[(vec![0xff], data.clone())]), false);
        let mut footer = [data, index].concat();
        footer.resize(40, 0);
        out.extend(footer);
        out.extend(TABLE_MAGIC.to_le_bytes());
        out
    }

    /// Creates a database from table 5 and log 6. Table 4 is on disk but no longer used.
    pub fn database(dir: &Path, table: &[u8], log_file: &[u8]) {
        let file = |number: u64| {
            let parts = [
                vec![7, 0],
                varint(number),
                varint(1),
                slice(b"a"),
                slice(b"z"),
            ];
            parts.concat()
        };
        let edits = [
            [vec![1], slice(b"idb_cmp1"), vec![2, 3], file(4)].concat(),
            [vec![6, 0, 4], file(5), vec![2, 6]].concat(),
        ];
        let write =
            |name: &str, content: &[u8]| fs::write(dir.join(name), content).expect("written");
        write("CURRENT", b"MANIFEST-000001\n");
        write("MANIFEST-000001", &log(&edits));
        write("000004.ldb", b"outdated");
        write("000003.log", b"outdated");
        write("000005.ldb", table);
        write("000006.log", log_file);
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn checksum_matches_the_reference() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    }

    #[test]
    fn newest_value_wins_across_files() {
        let dir = tempfile::tempdir().expect("dir");
        let long = vec![7u8; 100_000];
        let table = table(&[
            (b"alpha", 1, Some(b"old")),
            (b"alpine", 2, Some(b"kept")),
            (b"beta", 3, Some(b"removed later")),
            (b"skipped", 4, Some(b"x")),
        ]);
        let mut log = log(&[
            batch(5, &[(b"alpha", Some(b"new")), (b"beta", None)]),
            batch(7, &[(b"long", Some(&long))]),
        ]);
        // The application is in the middle of writing another record.
        log.extend([1, 2, 3, 4, 50, 0, 1, 9]);
        database(dir.path(), &table, &log);

        let entries = read(dir.path(), |key| key != b"skipped").expect("reads");
        let expected: [(&[u8], &[u8]); 3] =
            [(b"alpha", b"new"), (b"alpine", b"kept"), (b"long", &long)];
        assert!(entries.iter().map(|(k, v)| (&k[..], &v[..])).eq(expected));
    }

    #[test]
    fn file_and_block_budgets_are_cumulative() {
        let dir = tempfile::tempdir().expect("dir");
        let table = table(&[(b"a", 1, Some(&[7; 4096]))]);
        database(dir.path(), &table, &[]);
        let current = dir.path().join("CURRENT");
        let mut left = 20;
        read_file(current.clone(), &mut left).expect("first");
        assert!(read_file(current, &mut left).is_err());
        assert!(read_file(dir.path().to_owned(), &mut left).is_err());
        assert!(read_once(dir.path(), &|_| true, &mut 20, &mut 8192).is_err());
        assert!(read_once(dir.path(), &|_| true, &mut 8192, &mut 4096).is_err());
        assert!(read_once(dir.path(), &|_| true, &mut 8192, &mut 8192).is_ok());
    }

    #[test]
    fn shared_key_bytes_count_toward_the_block_budget() {
        let key = [1; 100];
        let table = table(&[(&key, 1, Some(b"a")), (&key, 2, Some(b"b"))]);
        let mut remaining = 200;
        assert!(read_table(&table, &mut remaining, &mut |_, _, _| {}).is_err());
    }

    #[test]
    fn damaged_tables_are_reported() {
        let dir = tempfile::tempdir().expect("dir");
        let mut table = table(&[(b"alpha", 1, Some(b"value"))]);
        table[3] ^= 1;
        database(dir.path(), &table, &[]);
        assert!(matches!(read(dir.path(), |_| true), Err(Error::Damaged(_))));
    }
}
