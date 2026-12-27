//! Reads an OpenSSH client config with its included files.

use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::Error;
use crate::common::{MAX_NAME, read_file, wildcard};

/// The same limit as in OpenSSH.
const MAX_DEPTH: usize = 16;
const MAX_FILES: usize = 256;
/// Of all files together.
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_LINE: usize = 16 * 1024;
const MAX_PATTERNS: usize = 50_000;
/// Directory entries visited by all Include patterns together.
const MAX_GLOB: usize = 10_000;
pub(super) const MAX_HOSTS: usize = 10_000;

const KEYWORDS: [&str; 14] = [
    "canonicalizehostname",
    "certificatefile",
    "dynamicforward",
    "forwardagent",
    "hostname",
    "identityfile",
    "localforward",
    "port",
    "proxycommand",
    "proxyjump",
    "remoteforward",
    "serveraliveinterval",
    "setenv",
    "user",
];

/// The part of a file below a `Host` line, or everything before the first one.
struct Block {
    /// The block with the `Include` line. It has to match as well.
    parent: Option<usize>,
    /// Empty for blocks that never match.
    patterns: Vec<String>,
    /// Conditional Match blocks only contribute possible proxies.
    conditional: bool,
    check_address: bool,
}

pub(super) struct Directive {
    block: usize,
    /// Position among all directives.
    pub index: usize,
    /// In lower case.
    pub keyword: &'static str,
    /// Never empty. The first one is only empty for a proxy that could not be read.
    pub args: Vec<String>,
}

#[derive(Default)]
pub(super) struct Config {
    blocks: Vec<Block>,
    directives: Vec<Directive>,
    /// The hosts that are listed by name.
    pub names: Vec<String>,
    pub match_blocks: usize,
    pub unreadable: usize,
}

impl Config {
    /// Returns `None` if there is no file at `path`.
    pub fn read(path: &Path, home: &Path) -> Result<Option<Self>, Error> {
        let mut reader = Reader {
            home,
            config: Self::default(),
            names: Vec::new(),
            open: Vec::new(),
            files: 0,
            bytes: 0,
            patterns: 0,
            visited: 0,
        };
        reader.config.blocks.push(Block {
            parent: None,
            conditional: false,
            check_address: false,
            patterns: vec!["*".into()],
        });
        if !reader.file(path, 0)? {
            return Ok(None);
        }
        let mut config = reader.config;
        let mut seen = HashSet::new();
        for (name, block) in reader.names {
            if config.applies(block, &name) && seen.insert(name.clone()) {
                config.names.push(name);
            }
        }
        if config.names.len() > MAX_HOSTS {
            return Err(Error::TooLarge);
        }
        Ok(Some(config))
    }

    fn applies(&self, block: usize, name: &str) -> bool {
        let mut next = Some(block);
        while let Some(block) = next {
            if self.blocks[block].conditional || !self.blocks[block].matches(name) {
                return false;
            }
            next = self.blocks[block].parent;
        }
        true
    }

    /// Whether a proxy may apply that comes before the first certain one.
    pub fn uncertain_proxy(&self, name: &str, address: &str, first: Option<&Directive>) -> bool {
        // OpenSSH may read everything again with the full name, such as `web.example.org`.
        let canonical = self
            .directives
            .iter()
            .any(|d| d.keyword == "canonicalizehostname" && !d.args[0].eq_ignore_ascii_case("no"));
        if self.match_blocks == 0 && !canonical {
            return false;
        }
        let other_address = canonical
            || self
                .directives
                .iter()
                .any(|d| d.keyword == "hostname" && self.is_conditional(d.block));
        let gets_domain = canonical && name.matches('.').count() < 2;
        let lower = name.to_ascii_lowercase();
        let address = address.to_ascii_lowercase();
        let mut active: Vec<bool> = Vec::with_capacity(self.blocks.len());
        for block in &self.blocks {
            let parent = block.parent.is_none_or(|i| active[i]);
            active.push(
                parent
                    && if block.conditional {
                        block.matches(&lower)
                            || (block.check_address && (other_address || block.matches(&address)))
                    } else {
                        block.matches(name)
                            || (gets_domain && block.patterns.iter().any(|p| p.starts_with("*.")))
                    },
            );
        }
        self.directives
            .iter()
            .take(first.map_or(self.directives.len(), |d| d.index))
            // A `none` that may not apply settles nothing.
            .any(|d| {
                matches!(d.keyword, "proxyjump" | "proxycommand")
                    && active[d.block]
                    && !d.args[0].eq_ignore_ascii_case("none")
            })
    }

    fn is_conditional(&self, block: usize) -> bool {
        let mut next = Some(block);
        while let Some(block) = next {
            if self.blocks[block].conditional {
                return true;
            }
            next = self.blocks[block].parent;
        }
        false
    }

    /// Everything that applies to a host, in the order of the files.
    pub fn directives(&self, name: &str) -> Vec<&Directive> {
        let mut active: Vec<bool> = Vec::with_capacity(self.blocks.len());
        for block in &self.blocks {
            // Parents come before their children.
            let parent = block.parent.is_none_or(|parent| active[parent]);
            active.push(parent && !block.conditional && block.matches(name));
        }
        let all = self.directives.iter();
        all.filter(|directive| active[directive.block]).collect()
    }
}

impl Block {
    fn matches(&self, name: &str) -> bool {
        let mut matches = false;
        for pattern in &self.patterns {
            match pattern.strip_prefix('!') {
                Some(pattern) if wildcard(pattern, name) => return false,
                None if wildcard(pattern, name) => matches = true,
                _ => {}
            }
        }
        matches
    }
}

struct Reader<'a> {
    home: &'a Path,
    config: Config,
    /// Listed hosts with the block that lists them.
    names: Vec<(String, usize)>,
    /// The files being read, to notice cycles.
    open: Vec<PathBuf>,
    files: usize,
    bytes: usize,
    patterns: usize,
    visited: usize,
}

impl Reader<'_> {
    /// Returns whether there was a file. `parent` is the block with the `Include` line.
    /// Calls itself for included files, at most [`MAX_DEPTH`] levels deep.
    fn file(&mut self, path: &Path, parent: usize) -> Result<bool, Error> {
        let real = match path.canonicalize() {
            Ok(real) => real,
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(false);
            }
            Err(err) => return Err(err.into()),
        };
        if self.open.contains(&real) {
            self.config.unreadable += 1;
            return Ok(true);
        }
        if self.files >= MAX_FILES || self.open.len() > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        let Some(bytes) = read_file(&real, MAX_BYTES - self.bytes)? else {
            return Ok(false);
        };
        self.files += 1;
        self.bytes += bytes.len();
        self.open.push(real);

        let text = String::from_utf8_lossy(&bytes);
        let mut block = parent;
        for line in text.trim_start_matches('\u{feff}').lines() {
            // Leaving out a `Host` line would apply the next ones to the wrong hosts.
            if line.len() > MAX_LINE {
                return Err(Error::TooLarge);
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let end = line.find(|c: char| c.is_ascii_whitespace() || c == '=');
            let (keyword, rest) = line.split_at(end.unwrap_or(line.len()));
            let rest = rest.trim_start();
            let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
            let keyword = keyword.to_ascii_lowercase();
            let args = match &*keyword {
                // A command is not split into words.
                "proxycommand" => Some(vec![rest.to_owned()]),
                _ => split_args(rest),
            };
            let args = args.filter(|args| args.first().is_some_and(|arg| !arg.is_empty()));
            match &*keyword {
                "host" => block = self.host(parent, args)?,
                "match" => block = self.match_block(parent, args.unwrap_or_default())?,
                "include" if self.config.blocks[block].patterns.is_empty() => {}
                "include" => match args {
                    Some(args) => self.include(&args, block)?,
                    None => self.config.unreadable += 1,
                },
                _ => {
                    let Some(&keyword) = KEYWORDS.iter().find(|k| **k == keyword) else {
                        continue;
                    };
                    // Without this line the host would be connected to directly.
                    let is_proxy = matches!(keyword, "proxycommand" | "proxyjump");
                    let args = args.or_else(|| is_proxy.then(|| vec![String::new()]));
                    let Some(args) = args else {
                        self.config.unreadable += 1;
                        continue;
                    };
                    if keyword == "hostname" && args[0].len() > MAX_NAME {
                        return Err(Error::TooLarge);
                    }
                    self.config.directives.push(Directive {
                        block,
                        index: self.config.directives.len(),
                        keyword,
                        args,
                    });
                }
            }
        }
        self.open.pop();
        Ok(true)
    }

    fn block(&mut self, parent: usize, patterns: Vec<String>) -> usize {
        self.config.blocks.push(Block {
            parent: Some(parent),
            conditional: false,
            check_address: false,
            patterns,
        });
        self.config.blocks.len() - 1
    }

    fn match_block(&mut self, parent: usize, args: Vec<String>) -> Result<usize, Error> {
        if args.len() == 1 && args[0].eq_ignore_ascii_case("all") {
            return self.host(parent, Some(vec!["*".into()]));
        }
        self.config.match_blocks += 1;
        let any = self.block(parent, vec!["*".into()]);
        self.check_patterns(&["*".into()])?;
        self.config.blocks[any].conditional = true;
        let mut block = any;
        let mut words = args.iter();
        while let Some(word) = words.next() {
            let keyword = word.to_ascii_lowercase();
            if matches!(
                keyword.trim_start_matches('!'),
                "all" | "canonical" | "final"
            ) {
                continue;
            }
            // Without understanding every word, such as `host=web`, the block may apply to all.
            let value = words.next().filter(|value| !value.starts_with('='));
            let Some(value) = value else { return Ok(any) };
            match keyword.trim_start_matches('!') {
                "host" | "originalhost" => {}
                "command" | "exec" | "localnetwork" | "localuser" | "sessiontype" | "tagged"
                | "user" | "version" => continue,
                _ => return Ok(any),
            }
            let patterns: Vec<_> = value.split(',').map(str::to_ascii_lowercase).collect();
            self.check_patterns(&patterns)?;
            if keyword.starts_with('!')
                || !patterns
                    .iter()
                    .any(|p| !p.is_empty() && !p.starts_with('!'))
            {
                continue;
            }
            block = self.block(block, patterns);
            self.config.blocks[block].conditional = true;
            self.config.blocks[block].check_address = keyword == "host";
        }
        Ok(block)
    }

    fn check_patterns(&mut self, patterns: &[String]) -> Result<(), Error> {
        // Blocks without any have to be checked for every host as well.
        self.patterns += patterns.len().max(1);
        if self.patterns > MAX_PATTERNS || patterns.iter().any(|p| p.len() > MAX_NAME) {
            return Err(Error::TooLarge);
        }
        Ok(())
    }

    fn host(&mut self, parent: usize, args: Option<Vec<String>>) -> Result<usize, Error> {
        if args.is_none() {
            self.config.unreadable += 1;
        }
        let patterns = args.unwrap_or_default();
        self.check_patterns(&patterns)?;
        let block = self.config.blocks.len();
        let names = patterns
            .iter()
            .filter(|name| !name.is_empty() && !name.starts_with('!') && !name.contains(['*', '?']))
            .map(|name| (name.clone(), block));
        self.names.extend(names);
        Ok(self.block(parent, patterns))
    }

    fn include(&mut self, args: &[String], block: usize) -> Result<(), Error> {
        for arg in args {
            // Relative to this folder wherever the including file is.
            let pattern = self.home.join(".ssh").join(expand_home(arg, self.home));
            for file in glob(&pattern, &mut self.visited)? {
                match self.file(&file, block) {
                    Err(Error::Io(_)) => self.config.unreadable += 1,
                    result => {
                        result?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Replaces a leading `~`. Other users' folders (`~name`) are not looked up.
pub(super) fn expand_home(path: &str, home: &Path) -> PathBuf {
    match path.strip_prefix('~') {
        Some("") => home.to_owned(),
        Some(rest) if rest.starts_with(std::path::is_separator) => {
            home.join(rest.trim_start_matches(std::path::is_separator))
        }
        _ => path.into(),
    }
}

/// The paths that fit a pattern with `*` and `?`, sorted. They do not have to exist where the
/// pattern has no wildcards.
fn glob(pattern: &Path, visited: &mut usize) -> Result<Vec<PathBuf>, Error> {
    let mut found = vec![PathBuf::new()];
    for part in pattern.components() {
        let name = part.as_os_str().to_string_lossy();
        if !matches!(part, Component::Normal(_)) || !name.contains(['*', '?']) {
            for path in &mut found {
                path.push(part);
            }
            continue;
        }
        let mut matches = Vec::new();
        let folders = found.iter().filter_map(|dir| std::fs::read_dir(dir).ok());
        for entry in folders.flatten() {
            *visited += 1;
            if *visited > MAX_GLOB {
                return Err(Error::TooLarge);
            }
            let Ok(entry) = entry else { continue };
            let file = entry.file_name();
            let file = file.to_string_lossy();
            // Like in a shell, hidden files have to be asked for.
            if (!file.starts_with('.') || name.starts_with('.')) && wildcard(&name, &file) {
                matches.push(entry.path());
            }
        }
        matches.sort();
        found = matches;
    }
    Ok(found)
}

/// Splits a line into words the way OpenSSH does. Returns `None` if a quote is not closed.
fn split_args(text: &str) -> Option<Vec<String>> {
    let is_space = |c: &char| c.is_ascii_whitespace();
    let mut args = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.next_if(is_space).is_some() {}
        if matches!(chars.peek(), None | Some('#')) {
            return Some(args);
        }
        let mut arg = String::new();
        let mut quote = None;
        loop {
            match chars.next() {
                None if quote.is_some() => return None,
                None => break,
                Some('\\') => {
                    // Other backslashes stay, as in Windows paths.
                    let escaped = chars.next_if(|&c| {
                        matches!(c, '"' | '\'' | '\\') || (c == ' ' && quote.is_none())
                    });
                    arg.push(escaped.unwrap_or('\\'));
                }
                Some(c) if quote == Some(c) => quote = None,
                Some(c @ ('"' | '\'')) if quote.is_none() => quote = Some(c),
                Some(c) if quote.is_none() && is_space(&c) => break,
                Some(c) => arg.push(c),
            }
        }
        args.push(arg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_counts_even_unmatched_entries_across_calls() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("other"), "").expect("file");
        let pattern = dir.path().join("*.conf");
        let mut visited = MAX_GLOB - 1;
        assert!(glob(&pattern, &mut visited).expect("glob").is_empty());
        assert!(matches!(glob(&pattern, &mut visited), Err(Error::TooLarge)));
    }

    #[test]
    fn words_are_split_like_openssh_does() {
        let split = |text| split_args(text).expect("words");
        assert_eq!(split(r#"a "b c" d\ e # x"#), ["a", "b c", "d e"]);
        assert_eq!(split(r"C:\Users\x 'a\'b'"), [r"C:\Users\x", "a'b"]);
        assert_eq!(split(r#"a#b A="x y""#), ["a#b", "A=x y"]);
        assert!(split_args(r#"a "b"#).is_none());
        assert!(split("  ").is_empty());
    }
}
