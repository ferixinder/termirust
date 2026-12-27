//! Only identify the active command and word. Never expand or execute shell text.

pub(crate) struct Position<'a> {
    pub words: Vec<&'a str>,
    pub prefix: &'a str,
    pub simple: bool,
}

pub(crate) fn parse(line: &str, cursor: usize) -> Option<Position<'_>> {
    let before = line.get(..cursor)?;
    if !line[cursor..].is_empty() && !line[cursor..].starts_with(' ') {
        return None;
    }
    let mut words = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut simple = true;
    let mut chars = before.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' if quote != Some('\'') => {
                chars.next()?;
                simple = false;
            }
            c if quote == Some(c) => quote = None,
            _ if quote == Some('\'') => {}
            '$' if matches!(chars.peek(), Some((_, '(' | '{'))) => return None,
            '\x60' => return None,
            _ if quote.is_some() => {}
            '\'' | '"' => {
                quote = Some(c);
                simple = false;
            }
            ' ' => {
                if start < i {
                    words.push(&before[start..i]);
                }
                start = i + 1;
            }
            '|' | ';' | '&' => {
                let doubled =
                    c == '&' || (c == '|' && chars.peek().is_some_and(|&(_, next)| next == '|'));
                if doubled && chars.next()?.1 != c {
                    return None;
                }
                start = i + 1 + usize::from(doubled);
                words.clear();
                simple = false;
            }
            '#' if i == start => return None,
            '<' | '>' | '(' | ')' => return None,
            _ => {}
        }
    }
    let prefix = &before[start..];
    if quote.is_some() || prefix.contains(['\'', '"', '\\', '$']) {
        return None;
    }
    let mut rest = words.as_slice();
    while let Some((&first, tail)) = rest.split_first() {
        if assignment(first) {
            rest = tail;
            continue;
        }
        let wrapper = basename(first);
        if !matches!(wrapper, "sudo" | "env" | "time") {
            break;
        }
        rest = tail;
        while let Some((&flag, tail)) = rest.split_first() {
            if !flag.starts_with('-') {
                break;
            }
            rest = tail;
            match (wrapper, flag) {
                (_, "--") => break,
                ("sudo", "-u" | "-g" | "--user" | "--group")
                | ("env", "-u" | "--unset" | "-C" | "--chdir")
                | ("time", "-f" | "-o") => rest = rest.get(1..)?,
                ("sudo", "-E" | "-H" | "-n" | "-S")
                | ("env", "-i" | "--ignore-environment")
                | ("time", "-p") => {}
                ("sudo", f) if f.starts_with("--user=") || f.starts_with("--group=") => {}
                _ => return None,
            }
        }
    }
    let skip = words.len() - rest.len();
    words.drain(..skip);
    if let Some(first) = words.first_mut() {
        *first = basename(first);
    }
    Some(Position {
        words,
        prefix,
        simple: simple && skip == 0,
    })
}

fn assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.as_bytes()[0].is_ascii_digit()
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    })
}

fn basename(word: &str) -> &str {
    let unquoted = word
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| word.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(word);
    unquoted.rsplit('/').next().unwrap_or(unquoted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_command_after_operators_and_wrappers() {
        for (input, expected) in [
            (
                "echo 'a && b' | sudo -u user env VAR='x y' time git st",
                "git",
            ),
            ("true && sudo /usr/bin/docker co", "docker"),
            ("echo a\\;b; X=1 'ls' -", "ls"),
            ("echo x || grep \"a | b\" --i", "grep"),
            ("git log --format='a;b' --", "git"),
        ] {
            assert_eq!(
                parse(input, input.len()).expect("position").words[0],
                expected
            );
        }
    }

    #[test]
    fn skips_ambiguous_constructs() {
        for input in [
            "git 'st",
            "echo $(git st",
            "git # foo",
            "git > st",
            "sudo -u ro",
            "echo a & gi",
            "git st\\",
        ] {
            assert!(parse(input, input.len()).is_none(), "{input}");
        }
    }
}
