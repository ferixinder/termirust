use super::*;
use alacritty_terminal::index::Line;
use alacritty_terminal::term::cell::Flags;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub start: (i32, usize),
    pub end: (i32, usize),
}

const LIMIT: usize = 4096;

#[derive(Default)]
struct Text {
    value: String,
    positions: Vec<(i32, usize)>,
}
impl Text {
    fn push(&mut self, c: char, pos: (i32, usize)) {
        self.value.extend(c.to_lowercase());
        self.positions.resize(self.value.len(), pos);
    }
    fn matches(&self, query: &str, hits: &mut Vec<Hit>) -> usize {
        let mut consumed = 0;
        for (i, _) in self.value.match_indices(query).take(LIMIT - hits.len()) {
            consumed = i + query.len();
            hits.push(Hit {
                start: self.positions[i],
                end: self.positions[i + query.len() - 1],
            });
        }
        consumed
    }
}
impl Session {
    pub fn offset(&self) -> i32 {
        self.term.lock().grid().display_offset() as i32
    }
    pub fn reveal(&self, hit: Hit) {
        let mut term = self.term.lock();
        let y = hit.start.0 + term.grid().display_offset() as i32;
        if y < 0 || y >= term.screen_lines() as i32 {
            let delta = term.screen_lines() as i32 / 2 - y;
            term.scroll_display(GridScroll::Delta(delta));
        }
    }
    /// Only hold the emulator lock while copying one row. Matching runs on the caller's worker.
    pub fn search(&self, query: String) -> impl FnOnce() -> Vec<Hit> + Send + use<> {
        let term = self.term.clone();
        move || {
            let mut hits = Vec::new();
            if query.is_empty() {
                return hits;
            }
            let query = query.to_lowercase();
            let (top, bottom) = {
                let t = term.lock();
                (t.topmost_line().0, t.bottommost_line().0)
            };
            let mut text = Text::default();
            for y in top..=bottom {
                let t = term.lock();
                if y < t.topmost_line().0 || y > t.bottommost_line().0 {
                    continue;
                }
                let row = &t.grid()[Line(y)];
                let wrapped = row[Column(t.columns() - 1)].flags.contains(Flags::WRAPLINE);
                for x in 0..t.columns() {
                    let cell = &row[Column(x)];
                    if cell
                        .flags
                        .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                    {
                        continue;
                    }
                    text.push(cell.c, (y, x));
                    for &c in cell.zerowidth().unwrap_or_default() {
                        text.push(c, (y, x));
                    }
                }
                drop(t);
                // A program can wrap a single logical line through the entire history.
                let more = wrapped && y != bottom;
                if !more || text.value.len() >= query.len().saturating_mul(2).max(8192) {
                    let consumed = text.matches(&query, &mut hits);
                    if hits.len() == LIMIT {
                        break;
                    }
                    if more {
                        let cut = text
                            .value
                            .ceil_char_boundary((text.value.len() + 1 - query.len()).max(consumed));
                        text.value.drain(..cut);
                        text.positions.drain(..cut);
                    } else {
                        text.value.clear();
                        text.positions.clear();
                    }
                }
            }
            hits
        }
    }
}
#[test]
fn literal_matches() {
    let mut text = Text::default();
    for (x, c) in "Ä.*ä.*".chars().enumerate() {
        text.push(c, (0, x));
    }
    let mut hits = vec![];
    text.matches("ä.*", &mut hits);
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[1].start, (0, 3));
    for _ in 0..LIMIT {
        text.matches("ä", &mut hits);
    }
    assert_eq!(hits.len(), LIMIT);
}
