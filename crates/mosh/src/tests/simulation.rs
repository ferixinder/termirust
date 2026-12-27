use std::time::{Duration, Instant};

use super::{Random, Screen, Server, key, screen_diff};
use crate::End;
use crate::client::{Client, FINAL_STATE};
use crate::wire::{Event, Instruction};

/// A network with virtual time.
struct World {
    now: Instant,
    client: Client,
    server: Server,
    screen: Screen,
    random: Random,
    /// Arrival time, whether it goes to the server, content.
    flying: Vec<(Instant, bool, Vec<u8>)>,
    loss: u64,
    copies: u64,
    delay: u64,
    jitter: u64,
    offline: bool,
    to_server: usize,
}

impl World {
    fn new(seed: u64) -> Self {
        let now = Instant::now();
        Self {
            now,
            client: Client::new(&key(), 80, 24, now),
            server: Server::new(seed, now),
            screen: Screen::default(),
            random: Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1),
            flying: Vec::new(),
            loss: 0,
            copies: 0,
            delay: 20,
            jitter: 0,
            offline: false,
            to_server: 0,
        }
    }

    fn bad(seed: u64) -> Self {
        Self {
            loss: 25,
            copies: 10,
            jitter: 150,
            ..Self::new(seed)
        }
    }

    fn send(&mut self, to_server: bool, datagrams: Vec<Vec<u8>>) {
        for datagram in datagrams {
            assert!(datagram.len() <= 1200);
            self.to_server += usize::from(to_server);
            let copies = 1 + usize::from(self.random.chance(self.copies));
            for _ in 0..copies {
                if self.offline || self.random.chance(self.loss) {
                    continue;
                }
                let delay = self.delay + self.random.below(self.jitter + 1);
                let at = self.now + Duration::from_millis(delay);
                self.flying.push((at, to_server, datagram.clone()));
            }
        }
    }

    fn step(&mut self) {
        self.now += Duration::from_millis(5);
        let now = self.now;
        let arrived: Vec<_> = self.flying.extract_if(.., |f| f.0 <= now).collect();
        for (_, to_server, datagram) in arrived {
            if to_server {
                self.server.receive(&datagram, now);
            } else {
                self.client.receive(&datagram, now);
            }
        }
        let output = self.client.take_output(now);
        self.screen.show(&output);
        let datagrams = self.client.poll(now);
        // The worker sleeps until then, so anything else would be a busy loop.
        assert!(self.client.end().is_some() || self.client.deadline() > now);
        self.send(true, datagrams);
        let datagrams = self.server.poll(now);
        self.send(false, datagrams);
    }

    fn run(&mut self, millis: u64) {
        for _ in 0..millis / 5 {
            self.step();
        }
    }

    fn settle(&mut self, typed: &[u8]) {
        for _ in 0..12_000 {
            if self.screen.now == self.server.screen && self.server.typed() == typed {
                return;
            }
            self.step();
        }
        panic!(
            "screen {} of {}, typed {} of {}",
            self.screen.now,
            self.server.screen,
            self.server.typed().len(),
            typed.len()
        );
    }
}

#[test]
fn both_sides_agree_on_a_bad_network() {
    for seed in 1..=60 {
        let mut world = World::bad(seed);
        world.server.padding = if seed % 3 == 0 { 3000 } else { 0 };
        let mut typed = Vec::new();
        for _ in 0..400 {
            if world.random.chance(30) {
                let byte = world.random.next() as u8;
                typed.push(byte);
                world.client.input(vec![byte], world.now);
            }
            if world.random.chance(30) {
                world.server.screen += 1;
            }
            world.run(25);
        }
        world.settle(&typed);
        assert!(world.screen.changes > 10, "{}", world.screen.changes);
    }
}

#[test]
fn updates_arrive_quickly_on_a_good_network() {
    let mut world = World::new(5);
    world.run(1000);
    for _ in 0..50 {
        world.server.screen += 1;
        let (goal, start) = (world.server.screen, world.now);
        while world.screen.now != goal {
            world.step();
        }
        assert!(world.now - start <= Duration::from_millis(60));
        world.client.input(vec![b'x'], world.now);
        world.run(200);
    }
    assert_eq!(world.server.typed().len(), 50);
    let rtt = world.client.rtt().expect("measured").as_millis();
    assert!((40..=60).contains(&rtt), "{rtt}");
}

#[test]
fn survives_a_long_break() {
    let mut world = World::new(9);
    world.run(1000);
    world.offline = true;
    world.run(100);
    let contact = world.client.contact();
    world.client.input(b"typed offline".to_vec(), world.now);
    let sent = world.to_server;
    for _ in 0..1000 {
        world.server.screen += 1;
        world.run(1000);
    }
    assert_eq!(world.client.end(), None);
    assert_eq!(world.client.contact(), contact);
    assert!(world.to_server - sent < 1000, "{}", world.to_server - sent);
    world.offline = false;
    let back = world.now;
    world.settle(b"typed offline");
    assert!(world.now - back < Duration::from_secs(7));
}

#[test]
fn sleep_does_not_cause_a_burst() {
    let mut world = World::new(3);
    world.run(1000);
    world.now += Duration::from_secs(100_000);
    let datagrams = world.client.poll(world.now);
    assert_eq!(datagrams.len(), 1);
    assert!(world.client.poll(world.now).is_empty());
    world.server.receive(&datagrams[0], world.now);
    world.server.screen = 7;
    world.settle(b"");
    // The break is not a round trip.
    assert!(world.client.rtt().expect("measured") < Duration::from_millis(100));
}

#[test]
fn an_idle_session_only_sends_heartbeats() {
    let mut world = World::new(4);
    world.run(5000);
    let sent = world.to_server;
    world.run(60_000);
    let sent = world.to_server - sent;
    assert!((19..=21).contains(&sent), "{sent}");
}

#[test]
fn large_input_is_bounded_and_complete() {
    let mut world = World::bad(8);
    world.loss = 10;
    let text: Vec<u8> = (0..100_000).map(|_| world.random.next() as u8).collect();
    let mut chunks = text.chunks(4096).peekable();
    for _ in 0..200_000 {
        if world.client.wants_input() {
            let Some(chunk) = chunks.next() else { break };
            world.client.input(chunk.to_vec(), world.now);
        }
        world.step();
    }
    assert!(chunks.peek().is_none());
    world.settle(&text);
}

#[test]
fn cursor_keys_are_sent_as_in_application_mode() {
    let mut world = World::new(1);
    let keys = b"a\x1b[A\x1b[H\x1bOB[A\x1b[1;5C\x1b[3~\x1b[".to_vec();
    world.client.input(keys, world.now);
    world.settle(b"a\x1bOA\x1bOH\x1bOB[A\x1b[1;5C\x1b[3~\x1b[");
}

#[test]
fn every_size_is_seen_by_the_server() {
    let mut world = World::new(2);
    world.run(500);
    let size = |columns, lines| Event::Resize { columns, lines };
    // Away and back, before the first one can arrive.
    world.client.resize(100, 30, world.now);
    world.client.resize(90, 30, world.now);
    world.client.resize(80, 24, world.now);
    world.run(50);
    assert_eq!(world.server.events(), [size(80, 24), size(100, 30)]);
    // The next one waits for a screen that includes the last one.
    world.run(3500);
    let sizes = [size(80, 24), size(100, 30), size(80, 24)];
    assert_eq!(world.server.events(), sizes);
    world.run(3500);
    // The same size again still needs a repaint.
    world.client.resize(80, 24, world.now);
    world.run(3500);
    assert_eq!(world.server.events()[3..], [size(80, 23), size(80, 24)]);
}

#[test]
fn closing_ends_the_server() {
    for seed in 1..=20 {
        let mut world = World::bad(seed);
        world.loss = 10;
        world.run(2000);
        world.client.input(b"exit".to_vec(), world.now);
        world.client.close(world.now);
        world.run(4500);
        assert_eq!(world.client.end(), Some(End::Local));
        assert!(world.client.finished() && world.server.client_closed);
        assert_eq!(world.server.typed(), b"exit");
    }
}

#[test]
fn closing_does_not_wait_for_a_missing_server() {
    let mut world = World::new(1);
    world.run(500);
    world.offline = true;
    world.client.close(world.now);
    world.run(3900);
    assert!(!world.client.finished());
    world.run(200);
    assert_eq!(world.client.end(), Some(End::Local));
}

#[test]
fn the_server_can_end_the_session() {
    for seed in 1..=20 {
        let mut world = World::bad(seed);
        world.loss = 10;
        world.run(2000);
        world.server.screen = 77;
        world.server.closing = true;
        world.run(5000);
        assert_eq!(world.client.end(), Some(End::Remote));
        assert!(world.client.finished() && world.server.confirmed_close);
        // The last output is not lost.
        assert_eq!(world.screen.now, 77);
    }
}

#[test]
fn gives_up_when_nobody_ever_answers() {
    let mut world = World::new(1);
    world.offline = true;
    world.run(14_900);
    assert!(!world.client.finished());
    world.run(200);
    assert_eq!(world.client.end(), Some(End::NoReply));
    assert!(world.to_server < 12, "{}", world.to_server);
}

/// Sends hand-made instructions to a client.
struct Direct {
    client: Client,
    server: Server,
    now: Instant,
}

impl Direct {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            client: Client::new(&key(), 80, 24, now),
            server: Server::new(1, now),
            now,
        }
    }

    fn give(&mut self, old: u64, new: u64, diff: Vec<u8>) {
        let instruction = Instruction {
            old,
            new,
            diff,
            ..Instruction::default()
        };
        for datagram in self.server.seal(&instruction.encode(b""), self.now) {
            self.client.receive(&datagram, self.now);
        }
    }

    fn output(&mut self) -> String {
        String::from_utf8(self.client.take_output(self.now)).expect("text")
    }
}

#[test]
fn changes_are_only_applied_to_their_base() {
    let mut direct = Direct::new();
    let text = |text: &str| screen_diff(text.as_bytes());
    direct.give(1, 2, text("b"));
    direct.give(2, 3, text("c"));
    assert_eq!(direct.output(), "");
    direct.give(0, 1, text("a"));
    assert_eq!(direct.output(), "abc");
    // Repeated, older, and from a screen that is not shown any more.
    direct.give(2, 3, text("no"));
    direct.give(0, 2, text("no"));
    direct.give(1, 4, text("no"));
    direct.give(5, 4, text("no"));
    assert_eq!(direct.output(), "");
    // Three states with the same content are all a valid base.
    direct.give(3, 5, Vec::new());
    direct.give(5, 6, Vec::new());
    direct.give(3, 7, text("d"));
    assert_eq!(direct.output(), "d");
    direct.give(6, 8, text("no"));
    direct.give(7, 8, text("e"));
    assert_eq!(direct.output(), "e");
    direct.give(8, FINAL_STATE, text("f"));
    assert_eq!(direct.output(), "f");
    assert_eq!(direct.client.end(), Some(End::Remote));
}

#[test]
fn a_slow_terminal_bounds_the_output() {
    let mut direct = Direct::new();
    let part = vec![b'x'; 200_000];
    for state in 0..200 {
        direct.give(state, state + 1, screen_diff(&part));
    }
    let mut total = 0;
    loop {
        let length = direct.output().len();
        if length == 0 {
            break;
        }
        assert!(length <= 256 * 1024 + part.len());
        total += length;
    }
    assert!(total <= 12 * part.len(), "{total}");
    assert_eq!(direct.client.end(), None);
}

#[test]
fn random_instructions_do_not_panic() {
    let mut random = Random(77);
    let mut ends = [0; 2];
    for _ in 0..3000 {
        let mut direct = Direct::new();
        for _ in 0..8 {
            let state = |random: &mut Random| match random.below(8) {
                0 => FINAL_STATE,
                1 => FINAL_STATE - 1,
                n => n,
            };
            let mut diff = screen_diff(b"some text");
            if random.chance(20) {
                let index = random.below(diff.len() as u64) as usize;
                diff[index] = random.next() as u8;
            }
            let instruction = Instruction {
                old: state(&mut random),
                new: state(&mut random),
                ack: state(&mut random),
                throwaway: state(&mut random),
                diff,
            };
            let mut bytes = instruction.encode(b"chaff");
            if random.chance(5) {
                let index = random.below(bytes.len() as u64) as usize;
                bytes[index] = random.next() as u8;
            }
            for datagram in direct.server.seal(&bytes, direct.now) {
                direct.client.receive(&datagram, direct.now);
            }
            direct.now += Duration::from_millis(random.below(500));
            direct.client.take_output(direct.now);
            direct.client.poll(direct.now);
        }
        ends[usize::from(direct.client.end() == Some(End::Protocol))] += 1;
    }
    assert!(ends[0] > 100 && ends[1] > 100, "{ends:?}");
}

#[test]
fn a_foreign_packet_changes_nothing() {
    let mut direct = Direct::new();
    let mut random = Random(5);
    for length in 0..200 {
        let mut datagram: Vec<_> = (0..length).map(|_| random.next() as u8).collect();
        if let Some(first) = datagram.first_mut() {
            *first |= 0x80;
        }
        direct.client.receive(&datagram, direct.now);
    }
    assert_eq!(direct.client.contact(), None);
    assert_eq!(direct.client.end(), None);
    // Too short, but from the server.
    let datagram = direct.server.crypt.seal(b"short").expect("key");
    direct.client.receive(&datagram, direct.now);
    assert_eq!(direct.client.end(), Some(End::Protocol));
}

#[test]
fn ends_when_the_sequence_numbers_are_used_up() {
    let mut direct = Direct::new();
    direct.client.crypt.next = (1 << 63) - 1;
    assert_eq!(direct.client.poll(direct.now).len(), 1);
    direct.now += Duration::from_secs(5);
    assert!(direct.client.poll(direct.now).is_empty());
    assert_eq!(direct.client.end(), Some(End::KeyExhausted));
}
