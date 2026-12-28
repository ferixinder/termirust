use zeroize::Zeroize;

use crate::{History, HostId, MAX_BYTES, catalog, printable, recipes, secret, shell};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    English,
    Turkish,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    History,
    Snippet,
    Command,
    Subcommand,
    Option,
}

pub struct Snippet<'a> {
    pub label: &'a str,
    pub script: &'a str,
}

pub struct Context<'a> {
    pub history: &'a History,
    pub host: HostId,
    pub snippets: &'a [Snippet<'a>],
    pub language: Language,
    pub limit: usize,
}

/// Delete this many Unicode scalar values before the cursor, then insert the
/// text verbatim. The description is for display only.
pub struct Suggestion {
    pub delete: usize,
    pub insert: String,
    pub kind: Kind,
    pub description: String,
}

impl Drop for Suggestion {
    fn drop(&mut self) {
        self.insert.zeroize();
        self.description.zeroize();
    }
}

type Rank = (u8, bool, u64);

struct Candidate<'a> {
    rank: Rank,
    delete: usize,
    insert: &'a str,
    kind: Kind,
    description: &'a str,
}

struct Best<'a> {
    items: Vec<Candidate<'a>>,
    limit: usize,
}

impl<'a> Best<'a> {
    // Allocate command strings only for winners. The menu is usually 5–10 rows.
    fn offer(&mut self, item: Candidate<'a>) {
        if item.insert.is_empty()
            || (self.items.len() == self.limit
                && self.items.last().is_some_and(|last| last.rank >= item.rank))
        {
            return;
        }
        if let Some(i) = self
            .items
            .iter()
            .position(|old| old.insert == item.insert && old.delete == item.delete)
        {
            if self.items[i].rank >= item.rank {
                return;
            }
            self.items.remove(i);
        }
        let i = self.items.partition_point(|old| old.rank >= item.rank);
        self.items.insert(i, item);
        self.items.truncate(self.limit);
    }
}

/// Complete a confirmed line. The cursor is a UTF-8 byte offset, like that
/// returned by [crate::Line::confirmed]. No filesystem or network lookups.
pub fn suggest(line: &str, cursor: usize, context: &Context<'_>) -> Vec<Suggestion> {
    if context.limit == 0
        || cursor == 0
        || line.len() > MAX_BYTES
        || !printable(line)
        || line.trim().is_empty()
        || secret::likely(line)
    {
        return Vec::new();
    }
    let Some(at) = shell::parse(line, cursor) else {
        return Vec::new();
    };
    let mut best = Best {
        items: Vec::new(),
        limit: context.limit,
    };
    let localized = |en, tr| match context.language {
        Language::English => en,
        Language::Turkish => tr,
    };

    if cursor == line.len() && !line.starts_with(' ') {
        let query: Vec<_> = line.split_ascii_whitespace().collect();
        let delete = line.chars().count();
        for entry in &context.history.entries {
            let command = entry.command.as_str();
            let (tier, delete, insert) = if let Some(suffix) = command.strip_prefix(line) {
                (4, 0, suffix)
            } else if at.simple && !line.ends_with(' ') && word_match(command, &query) {
                (1, delete, command)
            } else {
                continue;
            };
            best.offer(Candidate {
                rank: (tier, entry.host == context.host, entry.score()),
                delete,
                insert,
                kind: Kind::History,
                description: localized("History", "Geçmiş"),
            });
        }

        for snippet in context.snippets {
            let script = snippet.script;
            if script.len() > MAX_BYTES
                || script.trim().is_empty()
                || !printable(script)
                || !printable(snippet.label)
                || secret::likely(script)
            {
                continue;
            }
            let (delete, insert) = if let Some(suffix) = script.strip_prefix(line) {
                (0, suffix)
            } else if at.simple && snippet.label.starts_with(line) {
                (delete, script)
            } else {
                continue;
            };
            best.offer(Candidate {
                rank: (3, false, 0),
                delete,
                insert,
                kind: Kind::Snippet,
                description: snippet.label,
            });
        }
    }

    for (word, en, tr) in catalog::matches(&at) {
        let kind = if at.words.is_empty() {
            Kind::Command
        } else if word.starts_with('-') {
            Kind::Option
        } else {
            Kind::Subcommand
        };
        best.offer(Candidate {
            rank: (2, false, 0),
            delete: 0,
            insert: &word[at.prefix.len()..],
            kind,
            description: localized(en, tr),
        });
    }
    if cursor == line.len() {
        // After a pipe, going on with the recipe beats a list of all commands.
        let goes_on = at.words.is_empty() && line.contains(['|', '&']);
        for (insert, (_, en, tr)) in recipes::matches(line) {
            best.offer(Candidate {
                rank: (2, goes_on, 0),
                delete: 0,
                insert,
                kind: Kind::Command,
                description: localized(en, tr),
            });
        }
    }
    best.items
        .into_iter()
        .map(|c| Suggestion {
            insert: c.insert.to_owned(),
            delete: c.delete,
            kind: c.kind,
            description: c.description.to_owned(),
        })
        .collect()
}

fn word_match(command: &str, query: &[&str]) -> bool {
    let mut words = command.split_ascii_whitespace();
    query
        .iter()
        .all(|prefix| words.any(|word| word.starts_with(prefix)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::tests::run;

    fn context(history: &History) -> Context<'_> {
        Context {
            history,
            host: [1; 16],
            snippets: &[],
            language: Language::English,
            limit: 10,
        }
    }

    #[test]
    fn rank_prefix_then_host_frequency_and_recency() {
        let mut history = History::default();
        run(&mut history, "tool show abc", 1, 99);
        run(&mut history, "tool show abc", 1, 100);
        run(&mut history, "tool show xyz", 1, 105);
        run(&mut history, "tool show old", 1, 10);
        run(&mut history, "tool show remote", 2, 150);
        run(&mut history, "tool show abc", 2, 500);
        run(&mut history, "tool local show", 1, 600);
        let mut ctx = context(&history);
        let items = suggest("tool sh", 7, &ctx);
        let inserts: Vec<_> = items.iter().map(|s| s.insert.as_str()).collect();
        assert_eq!(
            inserts,
            ["ow abc", "ow xyz", "ow old", "ow remote", "tool local show"]
        );
        assert_eq!(items[0].delete, 0);
        assert_eq!(items[4].delete, 7);
        ctx.limit = 2;
        assert_eq!(suggest("tool sh", 7, &ctx).len(), 2);
        ctx.limit = 0;
        assert!(suggest("tool sh", 7, &ctx).is_empty());
    }

    #[test]
    fn snippet_replacement_counts_scalars_and_filters_controls() {
        let history = History::default();
        let mut ctx = context(&history);
        ctx.snippets = &[
            Snippet {
                label: "ölç",
                script: "du -h",
            },
            Snippet {
                label: "ölç",
                script: "du\nls",
            },
            Snippet {
                label: "ölç",
                script: "du\x1b[2J",
            },
            Snippet {
                label: "ölç",
                script: "du\u{85}",
            },
            Snippet {
                label: "ölç\t",
                script: "du -a",
            },
        ];
        let items = suggest("öl", 3, &ctx);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind, Kind::Snippet);
        assert_eq!(items[0].delete, 2);
        assert_eq!(items[0].insert, "du -h");
        assert_eq!(suggest("du -", 4, &ctx)[0].insert, "h");
        assert!(suggest("öl", 1, &ctx).is_empty());
    }

    #[test]
    fn recipes_complete_whole_commands() {
        let history = History::default();
        let mut ctx = context(&history);
        let found = |line: &str, insert: &str, ctx: &Context<'_>| {
            suggest(line, line.len(), ctx)
                .iter()
                .any(|s| s.insert == insert && s.delete == 0)
        };
        assert!(found("du", " -sh ./* | sort -h", &ctx));
        assert!(found("sudo du -s", "h ./* | sort -h", &ctx));
        assert!(found("du -sh ./* |", " sort -h", &ctx));
        assert!(!found("du -sh ./* | sort -h", "", &ctx));
        assert!(found("kubectl get po", "ds", &ctx));
        assert!(found("docker sys", "tem", &ctx));
        assert!(found("docker system d", "f", &ctx));
        // The one typed so far comes before the commands around it.
        ctx.limit = 1;
        assert_eq!(suggest("git st", 6, &ctx)[0].insert, "atus");
        for (command, en, tr) in recipes::RECIPES {
            assert!(printable(command) && !secret::likely(command), "{command}");
            assert!(shell::parse(command, command.len()).is_some(), "{command}");
            assert!(!en.is_empty() && !tr.is_empty());
        }
    }

    #[test]
    fn catalog_uses_active_command_and_language() {
        let history = History::default();
        let mut ctx = context(&history);
        ctx.language = Language::Turkish;
        for (line, suffix, kind) in [
            ("sudo env X=y time gi", "t", Kind::Command),
            ("echo 'foo; bar' | git st", "atus", Kind::Subcommand),
            ("true && docker compose u", "p", Kind::Subcommand),
            ("echo ok; docker compose up --d", "etach", Kind::Option),
            ("grep \"a && b\" --i", "gnore-case", Kind::Option),
        ] {
            let items = suggest(line, line.len(), &ctx);
            assert_eq!(items[0].insert, suffix);
            assert_eq!(items[0].kind, kind);
        }
        assert_eq!(
            suggest("git st", 6, &ctx)[0].description,
            "Çalışma dizinindeki değişiklikleri göster"
        );
        assert_eq!(suggest("git st file", 6, &ctx)[0].insert, "atus");
        for line in [
            "git 'st",
            "git --force",
            "git -- st",
            "git --password abc",
            "sudo -u ",
            "git\nst",
            "",
        ] {
            assert!(suggest(line, line.len(), &ctx).is_empty(), "{line}");
        }
    }
}
