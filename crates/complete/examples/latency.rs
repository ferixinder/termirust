//! Run with cargo run --release -p termirust-complete --example latency.

use std::hint::black_box;
use std::time::Instant;
use termirust_complete::{Context, History, Language, Line, suggest};

fn main() {
    let mut history = History::default();
    let mut line = Line::default();
    for n in 0..5000 {
        let command = format!("git log --oneline --max-count={n} src/lib.rs");
        line.input(command.as_bytes(), "", false);
        let submission = line.input(b"\r", &command, false).expect("echoed command");
        assert!(history.record(submission, [1; 16], n));
    }
    assert_eq!(history.len(), 5000);
    let ctx = Context {
        history: &history,
        host: [1; 16],
        snippets: &[],
        language: Language::English,
        limit: 8,
    };
    for query in ["git", "git src", "no-match"] {
        let start = Instant::now();
        for _ in 0..1000 {
            black_box(suggest(black_box(query), query.len(), &ctx));
        }
        println!("{query:?} average {:?}", start.elapsed() / 1000);
    }
}
