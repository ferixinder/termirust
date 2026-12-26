mod backend;
mod real;
mod simulation;
mod wire;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::Key;
use crate::client::FINAL_STATE;
use crate::wire::{
    Assembler, Crypt, Event, Fields, Instruction, NO_TIMESTAMP, Packet, Side, Value, put_bytes,
    split,
};

fn key() -> Key {
    Key(Zeroizing::new(*b"0123456789abcdef"))
}

/// Repeatable random numbers.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

fn screen_diff(text: &[u8]) -> Vec<u8> {
    let (mut output, mut message, mut diff) = (Vec::new(), Vec::new(), Vec::new());
    put_bytes(&mut output, 4, text);
    put_bytes(&mut message, 2, &output);
    put_bytes(&mut diff, 1, &message);
    diff
}

fn decode_events(diff: &[u8]) -> Vec<Event> {
    let mut events = Vec::new();
    let mut messages = Fields(diff);
    while let Some((1, Value::Bytes(message))) = messages.next().expect("message") {
        match Fields(message).next().expect("event") {
            Some((2, Value::Bytes(keys))) => match Fields(keys).next() {
                Ok(Some((4, Value::Bytes(keys)))) => events.push(Event::Keys(keys.to_vec())),
                other => panic!("{other:?}"),
            },
            Some((3, Value::Bytes(size))) => {
                let mut fields = Fields(size);
                let mut number = |expected| match fields.next() {
                    Ok(Some((field, Value::Number(n)))) if field == expected => n as u16,
                    other => panic!("{other:?}"),
                };
                let (columns, lines) = (number(5), number(6));
                events.push(Event::Resize { columns, lines });
            }
            other => panic!("{other:?}"),
        }
    }
    events
}

/// A small server. Its screen is a number, and a change of the screen is the text
/// `<old>new;`, so that a test can see when a change was applied to the wrong screen.
struct Server {
    crypt: Crypt,
    random: Random,
    assembler: Assembler,
    start: Instant,
    /// The user's actions in each state received.
    received: BTreeMap<u64, Vec<Event>>,
    /// The screens sent, the confirmed one first.
    sent: Vec<(u64, u64, Instant)>,
    next_state: u64,
    next_fragment: u64,
    screen: u64,
    /// Bytes added to each change of the screen.
    padding: usize,
    needs_ack: bool,
    last_send: Instant,
    timestamp: Option<(u16, Instant)>,
    /// Ends the session.
    closing: bool,
    confirmed_close: bool,
    client_closed: bool,
}

impl Server {
    fn new(seed: u64, now: Instant) -> Self {
        Self {
            crypt: Crypt::new(&key(), Side::Server),
            random: Random(seed),
            assembler: Assembler::default(),
            start: now,
            received: BTreeMap::from([(0, Vec::new())]),
            sent: vec![(0, 0, now)],
            next_state: 1,
            next_fragment: 0,
            screen: 0,
            padding: 0,
            needs_ack: false,
            last_send: now,
            timestamp: None,
            closing: false,
            confirmed_close: false,
            client_closed: false,
        }
    }

    fn events(&self) -> &[Event] {
        self.received.values().next_back().expect("state")
    }

    fn typed(&self) -> Vec<u8> {
        let keys = |event: &Event| match event {
            Event::Keys(keys) => keys.clone(),
            Event::Resize { .. } => Vec::new(),
        };
        self.events().iter().flat_map(keys).collect()
    }

    fn receive(&mut self, datagram: &[u8], now: Instant) {
        let Some(opened) = self.crypt.open(datagram).expect("key") else {
            return;
        };
        let packet = Packet::decode(&opened.plain).expect("packet");
        if opened.newest {
            self.timestamp = Some((packet.timestamp, now));
        }
        let Some(instruction) = self.assembler.add(&packet) else {
            return;
        };
        let instruction = Instruction::decode(&instruction).expect("instruction");
        assert!(instruction.throwaway <= instruction.old);
        self.confirmed_close |= instruction.ack == FINAL_STATE;
        if let Some(index) = self.sent.iter().position(|s| s.0 == instruction.ack) {
            self.sent.drain(..index);
        }
        self.needs_ack |= !instruction.diff.is_empty();
        self.client_closed |= instruction.new == FINAL_STATE;
        if self.received.contains_key(&instruction.new) {
            return;
        }
        let Some(mut events) = self.received.get(&instruction.old).cloned() else {
            return;
        };
        events.extend(decode_events(&instruction.diff));
        self.received.retain(|&s, _| s >= instruction.throwaway);
        self.received.insert(instruction.new, events);
    }

    fn poll(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let waited = now - self.last_send;
        let changed = self.sent.last().expect("state").1 != self.screen;
        let unconfirmed = self.sent[0].1 != self.screen;
        let due = self.needs_ack
            || waited >= Duration::from_secs(3)
            || (self.closing || self.client_closed || changed)
                && waited >= Duration::from_millis(20)
            || unconfirmed && waited >= Duration::from_millis(300);
        if !due || self.confirmed_close {
            return Vec::new();
        }
        self.send(now)
    }

    fn send(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let newest = *self.sent.last().expect("state");
        let recent = now - newest.2 < Duration::from_millis(300);
        // Sometimes the server has less trust that something arrived.
        let base = if recent && self.random.chance(70) {
            newest
        } else {
            self.sent[0]
        };
        let mut diff = Vec::new();
        if base.1 != self.screen {
            let mut text = format!("<{}>{};", base.1, self.screen).into_bytes();
            let random = &mut self.random;
            text.extend((0..self.padding).map(|_| b'a' + random.below(26) as u8));
            diff = screen_diff(&text);
        }
        let new = if self.closing {
            FINAL_STATE
        } else {
            self.sent.push((self.next_state, self.screen, now));
            self.next_state += 1;
            self.next_state - 1
        };
        if self.sent.len() > 32 {
            self.sent.remove(1);
        }
        self.needs_ack = false;
        self.last_send = now;
        let instruction = Instruction {
            old: base.0,
            new,
            ack: *self.received.keys().next_back().expect("state"),
            throwaway: self.sent[0].0,
            diff,
        };
        self.seal(&instruction.encode(b""), now)
    }

    fn seal(&mut self, instruction: &[u8], now: Instant) -> Vec<Vec<u8>> {
        let reply = self.timestamp.map_or(NO_TIMESTAMP, |(timestamp, at)| {
            timestamp.wrapping_add((now - at).as_millis() as u16)
        });
        let id = self.next_fragment;
        self.next_fragment += 1;
        split(instruction)
            .map(|(index, last, body)| {
                let packet = Packet {
                    timestamp: (now - self.start).as_millis() as u16,
                    reply,
                    id,
                    index,
                    last,
                    body,
                };
                self.crypt.seal(&packet.encode()).expect("key")
            })
            .collect()
    }
}

/// Follows the output of [`Server`] and fails when a change does not fit to the screen.
#[derive(Default)]
struct Screen {
    now: u64,
    changes: usize,
}

impl Screen {
    fn show(&mut self, output: &[u8]) {
        let output = std::str::from_utf8(output).expect("text");
        for change in output.split('<').skip(1) {
            let (old, new) = change.split_once('>').expect("change");
            let (new, _) = new.split_once(';').expect("change");
            assert_eq!(old.parse(), Ok(self.now), "wrong base");
            self.now = new.parse().expect("number");
            self.changes += 1;
        }
    }
}
