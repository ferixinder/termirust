use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::{MAX_BYTES, Submitted, printable, secret};

pub type HostId = [u8; 16];

const CAPACITY: usize = 5_000;

#[derive(Serialize, Deserialize)]
pub(crate) struct Entry {
    pub command: Zeroizing<String>,
    pub host: HostId,
    pub count: u32,
    pub last_used: u64,
}

impl Entry {
    /// Each doubling buys a day of recency, without making old favorites permanent.
    pub fn score(&self) -> u64 {
        self.last_used
            .saturating_add(u64::from(self.count.ilog2()) * 86_400)
    }
}

/// Serialize only into encrypted storage. There is deliberately no plaintext log.
#[derive(Default, Serialize)]
#[serde(transparent)]
pub struct History {
    pub(crate) entries: Vec<Entry>,
}

fn eligible(command: &str) -> bool {
    !command.is_empty()
        && command.len() <= MAX_BYTES
        && !command.starts_with(char::is_whitespace)
        && printable(command)
        && !secret::likely(command)
}

impl History {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record a confirmed Enter. Time is in Unix seconds, supplied by the caller.
    /// Returns false if the command was discarded for privacy.
    pub fn record(&mut self, submitted: Submitted, host: HostId, now: u64) -> bool {
        let command = submitted.0;
        if !eligible(&command) {
            return false;
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.host == host && e.command == command)
        {
            entry.count = entry.count.saturating_add(1);
            entry.last_used = entry.last_used.max(now);
            return true;
        }
        if self.len() == CAPACITY {
            let oldest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.score())
                .map_or(0, |(i, _)| i);
            self.entries.swap_remove(oldest);
        }
        self.entries.push(Entry {
            command,
            host,
            count: 1,
            last_used: now,
        });
        true
    }
}

impl<'de> Deserialize<'de> for History {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries;

        impl<'de> serde::de::Visitor<'de> for Entries {
            type Value = History;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a bounded command history")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<History, A::Error> {
                let mut history = History::default();
                while let Some(entry) = seq.next_element::<Entry>()? {
                    if history.len() == CAPACITY {
                        return Err(serde::de::Error::custom("history capacity exceeded"));
                    }
                    if entry.count > 0 && eligible(&entry.command) {
                        history.entries.push(entry);
                    }
                }
                Ok(history)
            }
        }

        deserializer.deserialize_seq(Entries)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Line;

    pub(crate) fn run(history: &mut History, command: &str, host: u8, now: u64) {
        let mut line = Line::default();
        line.input(command.as_bytes(), "", false);
        let submitted = line.input(b"\r", command, false).expect("echo");
        assert!(history.record(submitted, [host; 16], now));
    }

    #[test]
    fn counts_per_host_and_rechecks_imports() {
        let mut history = History::default();
        run(&mut history, "git status", 1, 10);
        run(&mut history, "git status", 1, 15);
        run(&mut history, "git status", 2, 11);
        assert_eq!(history.len(), 2);
        let json = serde_json::to_string(&history).expect("serialize");
        let copy: History = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(copy.entries[0].count, 2);
        assert_eq!(copy.entries[0].last_used, 15);
        assert_eq!(copy.entries[1].host, [2; 16]);
        let old = json.replace("git status", "export TOKEN=abc");
        assert!(
            serde_json::from_str::<History>(&old)
                .expect("old history")
                .is_empty()
        );
    }

    #[test]
    fn rejects_private_and_oversized_entries() {
        let mut history = History::default();
        for s in [
            " private",
            "a\nb",
            "a\rb",
            "a\tb",
            "a\u{2028}b",
            "tool --password foo",
            "",
            &"a".repeat(1025),
        ] {
            assert!(!history.record(Submitted(Zeroizing::new(s.to_owned())), [1; 16], 1));
        }
        assert!(history.is_empty());
        run(&mut history, &"a".repeat(1024), 1, 1);
    }

    #[test]
    fn eviction_protects_frequent_commands() {
        let mut history = History::default();
        run(&mut history, "ls", 1, 0);
        run(&mut history, "ls", 1, 1);
        for n in 1..=CAPACITY {
            run(&mut history, &format!("echo {n}"), 1, n as u64);
        }
        assert_eq!(history.len(), CAPACITY);
        assert!(history.entries.iter().any(|e| e.command.as_str() == "ls"));
        assert!(
            !history
                .entries
                .iter()
                .any(|e| e.command.as_str() == "echo 1")
        );
    }
}
