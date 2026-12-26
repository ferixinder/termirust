//! Tests with a released server on this computer. Set `MOSH_SERVER` to its path and run
//! `cargo test -p termirust-mosh -- --ignored`.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use termirust_terminal::{Palette, Session, TermSize};

use super::Random;
use crate::{End, Exit, Key, Link, Phase, ServerOptions, connect, parse, server_command};

const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;

fn start_server(command: &[&str]) -> (u16, Key) {
    let options = ServerOptions {
        program: std::env::var("MOSH_SERVER").expect("MOSH_SERVER"),
        locale: "C.UTF-8".into(),
        same_address: false,
        command: command.iter().map(|&word| word.into()).collect(),
        ..ServerOptions::default()
    };
    // Like SSH without a terminal.
    let output = Command::new("sh")
        .args(["-c", &server_command(&options)])
        .stdin(Stdio::null())
        .env_remove("LANG")
        .env_remove("LC_ALL")
        .output()
        .expect("sh");
    parse(&output.stdout).expect("answer")
}

/// The network between client and server.
#[derive(Default)]
struct Network {
    /// In percent, for each direction.
    loss: AtomicU64,
    /// In milliseconds, for each direction.
    delay: AtomicU64,
    offline: AtomicBool,
    /// Gives the client another address, as seen by the server.
    roam: AtomicBool,
}

impl Network {
    fn start(server: u16) -> (Arc<Self>, u16) {
        let bind = || {
            let socket = UdpSocket::bind((LOCALHOST, 0)).expect("bind");
            socket.set_nonblocking(true).expect("nonblocking");
            socket
        };
        let network = Arc::new(Self::default());
        let weak = Arc::downgrade(&network);
        let near = bind();
        let port = near.local_addr().expect("address").port();
        thread::spawn(move || {
            let mut far = bind();
            let mut random = Random(4);
            let mut client: Option<SocketAddr> = None;
            let mut flying: Vec<(Instant, bool, Vec<u8>)> = Vec::new();
            let mut buffer = [0; 4096];
            while let Some(network) = weak.upgrade() {
                if network.roam.swap(false, Ordering::Relaxed) {
                    far = bind();
                }
                for to_server in [true, false] {
                    let socket = if to_server { &near } else { &far };
                    while let Ok((n, from)) = socket.recv_from(&mut buffer) {
                        if to_server {
                            client = Some(from);
                        }
                        let lost = random.chance(network.loss.load(Ordering::Relaxed));
                        if !lost && !network.offline.load(Ordering::Relaxed) {
                            let delay = network.delay.load(Ordering::Relaxed);
                            let delay = delay + random.below(delay / 2 + 1);
                            let at = Instant::now() + Duration::from_millis(delay);
                            flying.push((at, to_server, buffer[..n].to_vec()));
                        }
                    }
                }
                let now = Instant::now();
                for (_, to_server, bytes) in flying.extract_if(.., |f| f.0 <= now) {
                    let _ = match (to_server, client) {
                        (true, _) => far.send_to(&bytes, (LOCALHOST, server)),
                        (false, Some(client)) => near.send_to(&bytes, client),
                        (false, None) => continue,
                    };
                }
                thread::sleep(Duration::from_millis(1));
            }
        });
        (network, port)
    }
}

struct Terminal {
    session: Session,
    link: Link,
    exit: Exit,
}

impl Terminal {
    fn new(port: u16, key: Key, size: TermSize) -> Self {
        let link = Link::default();
        let (backend, exit) =
            connect(LOCALHOST.into(), port, key, size, link.clone()).expect("connect");
        let (session, _) = Session::new(backend, size, Palette::DARK, 1000).expect("session");
        Self {
            session,
            link,
            exit,
        }
    }

    fn lines(&self) -> Vec<String> {
        let frame = self.session.frame();
        let mut lines = vec![String::new(); frame.lines];
        for run in frame.runs {
            let line = &mut lines[run.line];
            let width: usize = line.chars().count();
            line.push_str(&" ".repeat(run.column.saturating_sub(width)));
            line.push_str(&run.text);
        }
        lines.iter().map(|line| line.trim_end().into()).collect()
    }

    fn wait(&self, what: &str, mut done: impl FnMut(&[String]) -> bool) {
        let start = Instant::now();
        while !done(&self.lines()) {
            if start.elapsed() > Duration::from_secs(20) {
                panic!(
                    "{what}: {:?}\n{}",
                    self.link.status(),
                    self.lines().join("\n")
                );
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for(&self, text: &str) {
        self.wait(text, |lines| lines.iter().any(|line| line == text));
    }
}

fn size(columns: u16, lines: u16) -> TermSize {
    TermSize {
        columns,
        lines,
        ..TermSize::default()
    }
}

#[test]
#[ignore = "needs mosh-server"]
fn a_shell() {
    let (port, key) = start_server(&["sh"]);
    let terminal = Terminal::new(port, key, size(80, 24));
    terminal
        .session
        .input("echo $((40+2)) çığ漢; tput colors; stty size\r");
    terminal.wait_for("42 çığ漢");
    terminal.wait_for("256");
    terminal.wait_for("24 80");
    let status = terminal.link.status();
    assert_eq!(status.phase, Phase::Connected);
    assert!(status.rtt.expect("measured") < Duration::from_millis(200));
    terminal.session.resize(size(100, 30));
    terminal.session.input("stty size\r");
    terminal.wait_for("30 100");
    terminal.session.input("echo bye; exit\r");
    terminal.exit.recv_blocking().expect("exit");
    assert_eq!(terminal.link.status().phase, Phase::Closed(End::Remote));
}

#[test]
#[ignore = "needs mosh-server"]
fn the_screen_is_right_after_every_resize() {
    let (port, key) = start_server(&["sh", "-c", "seq 1 30; printf 'end\\n'; sleep 100"]);
    let terminal = Terminal::new(port, key, size(80, 24));
    terminal.wait_for("end");
    let screen = |first: usize, rows: usize| {
        let mut lines: Vec<_> = (first..=30).map(|n| n.to_string()).collect();
        lines.push("end".into());
        lines.resize(rows, String::new());
        lines
    };
    assert_eq!(terminal.lines(), screen(9, 24));
    // The local terminal moves lines to and from its history. The server never does.
    for (columns, lines) in [(3, 40), (80, 24), (81, 24), (80, 24), (80, 30)] {
        terminal.session.resize(size(columns, lines));
    }
    terminal.wait("large", |lines| lines == screen(9, 30));
    // Back to the size that the server knows, before it could see another one.
    terminal.session.resize(size(80, 26));
    terminal.session.resize(size(80, 30));
    thread::sleep(Duration::from_secs(1));
    assert_eq!(terminal.lines(), screen(9, 30));
}

#[test]
#[ignore = "needs mosh-server"]
fn cursor_keys_follow_the_mode_of_the_program() {
    for (mode, kind) in [("l", "["), ("h", "O")] {
        let script = format!(
            "stty raw -echo; printf '\\033[?1{mode}ready'; head -c 12 | od -An -c; sleep 100"
        );
        let (port, key) = start_server(&["sh", "-c", &script]);
        let terminal = Terminal::new(port, key, size(80, 24));
        terminal.wait_for("ready");
        for key in ["up", "down", "right", "left"] {
            assert!(terminal.session.key(key, Default::default()));
        }
        let keys = ["A", "B", "C", "D"].map(|key| format!("033 {kind} {key}"));
        let expected = format!("ready {}", keys.join(" "));
        terminal.wait(&expected, |lines| {
            let line = lines.join(" ");
            line.split_whitespace().eq(expected.split(' '))
        });
    }
}

#[test]
#[ignore = "needs mosh-server"]
fn a_bad_network() {
    let (server, key) = start_server(&["sh"]);
    let (network, port) = Network::start(server);
    network.loss.store(20, Ordering::Relaxed);
    network.delay.store(40, Ordering::Relaxed);
    let terminal = Terminal::new(port, key, size(80, 24));
    terminal.session.input("PS1=; stty -echo; clear\r");
    for round in 0..10 {
        network.roam.store(true, Ordering::Relaxed);
        for word in ["echo ", "round", "$((", &round.to_string(), "))", "\r"] {
            terminal.session.input(word);
            thread::sleep(Duration::from_millis(30));
        }
        terminal.wait_for(&format!("round{round}"));
        terminal.session.input("clear; seq 1 5000; echo -n end\r");
        terminal.wait("numbers", |lines| lines[23] == "end");
        let expected: Vec<_> = (4978..=5000).map(|n| n.to_string()).collect();
        assert_eq!(terminal.lines()[..23], expected);
        terminal.session.input("clear\r");
    }

    // Longer than it takes to open a new local port.
    network.offline.store(true, Ordering::Relaxed);
    terminal.session.input("echo back\r");
    thread::sleep(Duration::from_secs(12));
    let status = terminal.link.status();
    assert_eq!(status.phase, Phase::Connected);
    assert!(status.last_contact.expect("contact") > Duration::from_secs(11));
    network.offline.store(false, Ordering::Relaxed);
    network.roam.store(true, Ordering::Relaxed);
    terminal.wait_for("back");
    assert!(terminal.link.status().last_contact.expect("contact") < Duration::from_secs(4));
}

#[test]
#[ignore = "needs mosh-server"]
fn endless_output_can_be_interrupted() {
    let (server, key) = start_server(&["sh"]);
    let (network, port) = Network::start(server);
    network.delay.store(50, Ordering::Relaxed);
    let terminal = Terminal::new(port, key, size(80, 24));
    terminal.session.input("yes\r");
    terminal.wait("flood", |lines| lines[..23].iter().all(|line| line == "y"));
    thread::sleep(Duration::from_secs(2));
    let start = Instant::now();
    terminal.session.input("\u{3}");
    terminal.session.input("echo stopped\r");
    let stopped = |line: &String| line.ends_with("# stopped") || line.ends_with("$ stopped");
    terminal.wait("stopped", |lines| lines.iter().any(stopped));
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
#[ignore = "needs mosh-server"]
fn closing_ends_the_real_server() {
    let (port, key) = start_server(&["sh"]);
    assert!(UdpSocket::bind(("0.0.0.0", port)).is_err());
    let terminal = Terminal::new(port, key, size(80, 24));
    terminal.session.input("echo $((40+2))\r");
    terminal.wait_for("42");
    let start = Instant::now();
    drop(terminal.session);
    terminal.exit.recv_blocking().expect("exit");
    assert_eq!(terminal.link.status().phase, Phase::Closed(End::Local));
    assert!(start.elapsed() < Duration::from_secs(1));
    thread::sleep(Duration::from_millis(500));
    UdpSocket::bind(("0.0.0.0", port)).expect("the server is gone");
}
