use super::*;
use alacritty_terminal::index::Line;
use alacritty_terminal::term::cell::Flags;

const MAX: usize = 2048;
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Link {
    pub url: String,
    pub osc: bool,
    pub start: (i32, usize),
    pub end: (i32, usize),
}

pub(crate) fn target(raw: &str) -> Option<String> {
    if raw.len() > MAX
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return None;
    }
    let host = rest.split(['/', '?', '#']).next()?;
    if host.is_empty() || host.contains('@') {
        return None;
    }
    let url = url::Url::parse(raw).ok()?;
    (url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.as_str().len() <= MAX)
        .then(|| url.into())
}

impl Session {
    pub fn link_at(&self, line: usize, column: usize) -> Option<Link> {
        let t = self.term.lock();
        let cols = t.columns();
        if line >= t.screen_lines() || column >= cols {
            return None;
        }
        let grid = t.grid();
        let point = clamp_point(&t, line, column);
        let link = grid[point].hyperlink();
        let index = point.line.0 * cols as i32 + column as i32;
        let pos = |i: i32| {
            (
                i.div_euclid(cols as i32),
                i.rem_euclid(cols as i32) as usize,
            )
        };
        let cell = |i| {
            let (y, x) = pos(i);
            &grid[Line(y)][Column(x)]
        };
        let same = |i| {
            let c = cell(i);
            c.hyperlink() == link
                && (link.is_some()
                    || !(c.c.is_whitespace() || matches!(c.c, '<' | '>' | '"' | '\'' | '`')))
        };
        if !same(index) {
            return None;
        }
        let joins = |i| pos(i).1 != 0 || cell(i - 1).flags.contains(Flags::WRAPLINE);
        let mut a = index;
        let mut b = index;
        while a > t.topmost_line().0 * cols as i32
            && joins(a)
            && same(a - 1)
            && index - a < MAX as i32
        {
            a -= 1;
        }
        while b + 1 < t.screen_lines() as i32 * cols as i32
            && joins(b + 1)
            && same(b + 1)
            && b - index < MAX as i32
        {
            b += 1;
        }
        let osc = link.is_some();
        let url = if let Some(link) = link {
            target(link.uri())?
        } else {
            if b - a >= MAX as i32 {
                return None;
            }
            while a <= b && cell(a).c == '(' {
                a += 1;
            }
            if index < a {
                return None;
            }
            let mut depth = 0;
            for i in a..=b {
                match cell(i).c {
                    '(' => depth += 1,
                    ')' if depth == 0 => {
                        b = i - 1;
                        break;
                    }
                    ')' => depth -= 1,
                    _ => {}
                }
            }
            while b >= a && matches!(cell(b).c, '.' | ',' | ';' | '!') {
                b -= 1;
            }
            if index > b {
                return None;
            }
            let mut raw = String::new();
            for i in a..=b {
                let c = cell(i);
                if !c
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    raw.push(c.c);
                    raw.extend(c.zerowidth().unwrap_or_default());
                }
            }
            target(&raw)?
        };
        Some(Link {
            url,
            osc,
            start: pos(a),
            end: pos(b),
        })
    }
}

#[test]
fn reject_untrusted_links() {
    for raw in [
        "file:///tmp",
        "javascript:alert(1)",
        "https://bank.com@evil.example",
        "https://@evil.example",
        "https://x\\@evil",
        "https://x\nz",
        "https://x\u{80}",
        "https:///evil",
        "https://x:bad",
        &format!("https://x/{}", "x".repeat(MAX)),
    ] {
        assert!(target(raw).is_none());
    }
    assert_eq!(
        target("https://example.org/a").as_deref(),
        Some("https://example.org/a")
    );
}
