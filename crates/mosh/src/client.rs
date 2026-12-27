//! State synchronization, without sockets, threads or a clock of its own.
//!
//! Both sides number the states of what they send: the history of the user's actions here,
//! the screen on the server. An instruction leads from an older state to a newer one and
//! can get lost, repeated or reordered.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use crate::wire::{
    Assembler, Crypt, Event, Instruction, KeyExhausted, Malformed, NO_TIMESTAMP, Packet, Side,
    decode_screen, encode_events, split,
};
use crate::{End, Key};

/// The number of the last state, after which the session is over.
pub const FINAL_STATE: u64 = u64::MAX;

const HEARTBEAT: Duration = Duration::from_secs(3);
/// How long an acknowledgement can wait for something else to send.
const ACK_DELAY: Duration = Duration::from_millis(100);
/// How long input is collected before it is sent.
const COLLECT: Duration = Duration::from_millis(8);
const TIMESTAMP_AGE: Duration = Duration::from_secs(1);
const NO_REPLY: Duration = Duration::from_secs(15);
const CLOSE: Duration = Duration::from_secs(4);
/// How long to repeat the last acknowledgement after the server ended the session.
const LINGER: Duration = Duration::from_secs(1);

const MAX_SENT: usize = 32;
/// Input that the server has not confirmed. More waits in the writer. It is repeated as a
/// whole, so with a high value a bad network would never let all of it through.
const MAX_UNCONFIRMED: usize = 8 * 1024;
const MAX_EVENTS: usize = 1024;
/// Output that the terminal has not taken yet, above which the screen is not updated.
const MAX_OUTPUT: usize = 256 * 1024;
const MAX_WAITING: usize = 8;
const MAX_WAITING_BYTES: usize = 16 * 1024 * 1024;
const MAX_SHOWN: usize = 64;

/// A state that the server may have.
struct Sent {
    state: u64,
    /// How many events it includes.
    events: u64,
}

/// A change of the screen that cannot be shown yet.
struct Waiting {
    old: u64,
    throwaway: u64,
    diff: Vec<u8>,
}

struct Closing {
    until: Instant,
    next: Instant,
}

pub struct Client {
    pub crypt: Crypt,
    start: Instant,
    contact: Option<Instant>,
    /// The timestamp of the newest packet and when it arrived.
    timestamp: Option<(u16, Instant)>,
    /// Smoothed round trip time and its variation.
    rtt: Option<(Duration, Duration)>,
    assembler: Assembler,
    next_fragment: u64,

    /// The newest state that the server confirmed.
    confirmed: Sent,
    /// The states after it.
    sent: VecDeque<Sent>,
    /// The events after the confirmed state.
    events: VecDeque<Event>,
    unconfirmed: usize,
    collecting_since: Option<Instant>,
    last_send: Option<Instant>,
    last_events: Option<Instant>,
    /// When events were sent without any confirmation since then.
    unanswered_since: Option<Instant>,

    size: (u16, u16),
    wanted_size: Option<(u16, u16)>,
    /// The number of events up to a resize that the server has not shown yet.
    resizing: Option<u64>,

    /// States whose content is on the screen, the newest one last. There are several when
    /// the server numbered a state without changing the screen.
    shown: Vec<u64>,
    waiting: BTreeMap<u64, Waiting>,
    output: Vec<u8>,
    ack_at: Option<Instant>,

    closing: Option<Closing>,
    remote_closed: Option<Instant>,
    end: Option<End>,
}

impl Client {
    pub fn new(key: &Key, columns: u16, lines: u16, now: Instant) -> Self {
        let mut client = Self {
            crypt: Crypt::new(key, Side::Client),
            start: now,
            contact: None,
            timestamp: None,
            rtt: None,
            assembler: Assembler::default(),
            next_fragment: 0,
            confirmed: Sent {
                state: 0,
                events: 0,
            },
            sent: VecDeque::new(),
            events: VecDeque::new(),
            unconfirmed: 0,
            collecting_since: None,
            last_send: None,
            last_events: None,
            unanswered_since: None,
            size: (0, 0),
            wanted_size: Some((columns, lines)),
            resizing: None,
            shown: vec![0],
            waiting: BTreeMap::new(),
            output: Vec::new(),
            ack_at: None,
            closing: None,
            remote_closed: None,
            end: None,
        };
        client.send_size(now);
        client
    }

    /// When the server was last heard.
    pub fn contact(&self) -> Option<Instant> {
        self.contact
    }

    pub fn rtt(&self) -> Option<Duration> {
        self.rtt.map(|(smoothed, _)| smoothed)
    }

    /// Why the session is over. After [`End::Remote`], keep going until [`Self::finished`].
    pub fn end(&self) -> Option<End> {
        self.end.or(self.remote_closed.map(|_| End::Remote))
    }

    pub fn finished(&self) -> bool {
        self.end.is_some()
    }

    pub fn wants_input(&self) -> bool {
        self.unconfirmed < MAX_UNCONFIRMED && self.events.len() < MAX_EVENTS
    }

    /// The server does not tell which cursor keys the program wants. It expects those of the
    /// application mode (`ESC O A`) and changes the arrows to `ESC [ A` when needed.
    pub fn input(&mut self, mut keys: Vec<u8>, now: Instant) {
        for i in 2..keys.len() {
            if matches!(keys[i - 2..=i], [0x1b, b'[', b'A'..=b'D' | b'H' | b'F']) {
                keys[i - 1] = b'O';
            }
        }
        self.unconfirmed += keys.len();
        self.push(Event::Keys(keys), now);
    }

    pub fn resize(&mut self, columns: u16, lines: u16, now: Instant) {
        self.wanted_size = Some((columns, lines));
        self.send_size(now);
    }

    pub fn close(&mut self, now: Instant) {
        if self.closing.is_none() {
            self.closing = Some(Closing {
                until: now + CLOSE,
                next: now,
            });
        }
    }

    pub fn has_output(&self) -> bool {
        !self.output.is_empty()
    }

    pub fn take_output(&mut self, now: Instant) -> Vec<u8> {
        let output = std::mem::take(&mut self.output);
        self.show(now);
        output
    }

    fn push(&mut self, event: Event, now: Instant) {
        self.events.push_back(event);
        self.collecting_since.get_or_insert(now);
    }

    /// The local terminal moves its content when its size changes, and only a full repaint
    /// makes it equal to the server's screen again. The server repaints when it sees a new
    /// size, so it has to see each one, and never the same one twice in a row.
    fn send_size(&mut self, now: Instant) {
        if self.resizing.is_some() {
            return;
        }
        let Some((columns, mut lines)) = self.wanted_size.take() else {
            return;
        };
        if self.size == (columns, lines) {
            self.wanted_size = Some(self.size);
            lines = if lines > 1 { lines - 1 } else { 2 };
        }
        self.size = (columns, lines);
        self.push(Event::Resize { columns, lines }, now);
        self.resizing = Some(self.event_count());
    }

    /// All events since the start.
    fn event_count(&self) -> u64 {
        self.confirmed.events + self.events.len() as u64
    }

    fn newest_sent(&self) -> &Sent {
        self.sent.back().unwrap_or(&self.confirmed)
    }

    fn rto(&self) -> Duration {
        let (smoothed, variation) = self.rtt.unwrap_or((Duration::from_secs(1), Duration::ZERO));
        (smoothed + 4 * variation).clamp(Duration::from_millis(50), Duration::from_secs(5))
    }

    /// How long an answer can take, after which a packet counts as lost.
    fn patience(&self) -> Duration {
        self.rto() + ACK_DELAY
    }

    fn frame_interval(&self) -> Duration {
        let slowest = Duration::from_millis(250);
        self.rtt().map_or(slowest, |rtt| {
            (rtt / 2).clamp(Duration::from_millis(20), slowest)
        })
    }

    /// Input is repeated less and less often while the server is out of reach.
    fn repeat_interval(&self, last: Instant) -> Duration {
        let silence = last.saturating_duration_since(self.contact.unwrap_or(self.start));
        self.patience().max((silence / 4).min(HEARTBEAT))
    }

    fn send_at(&self) -> Instant {
        let mut at = self.last_send.map_or(self.start, |last| last + HEARTBEAT);
        at = self.ack_at.map_or(at, |ack| ack.min(at));
        if self.event_count() > self.newest_sent().events {
            let collected = self.collecting_since.unwrap_or(self.start) + COLLECT;
            let frame = self.last_events.map(|last| last + self.frame_interval());
            at = at.min(frame.map_or(collected, |frame| frame.max(collected)));
        } else if let Some(last) = self.last_events
            && !self.events.is_empty()
        {
            at = at.min(last + self.repeat_interval(last));
        }
        at
    }

    /// When [`Self::poll`] has something to do, unless something else happens first.
    pub fn deadline(&self) -> Instant {
        if let Some(until) = self.remote_closed {
            return self.ack_at.map_or(until, |ack| ack.min(until));
        }
        if let Some(closing) = &self.closing {
            return closing.next.min(closing.until);
        }
        let at = self.send_at();
        if self.contact.is_none() {
            at.min(self.start + NO_REPLY)
        } else {
            at
        }
    }

    /// Returns the datagrams that are due.
    pub fn poll(&mut self, now: Instant) -> Vec<Vec<u8>> {
        if self.end.is_some() {
            return Vec::new();
        }
        let over = if let Some(until) = self.remote_closed {
            (now >= until).then_some(End::Remote)
        } else if let Some(closing) = &self.closing {
            (now >= closing.until).then_some(End::Local)
        } else {
            (self.contact.is_none() && now >= self.start + NO_REPLY).then_some(End::NoReply)
        };
        if over.is_some() {
            self.end = over;
            return Vec::new();
        }
        if now < self.deadline() {
            return Vec::new();
        }
        let mut state = self.newest_sent().state + 1;
        let next_close = now + self.patience().min(Duration::from_millis(500));
        if self.remote_closed.is_none()
            && let Some(closing) = &mut self.closing
        {
            closing.next = next_close;
            state = FINAL_STATE;
        }
        self.send(state, now).unwrap_or_else(|KeyExhausted| {
            self.end = Some(End::KeyExhausted);
            Vec::new()
        })
    }

    fn send(&mut self, state: u64, now: Instant) -> Result<Vec<Vec<u8>>, KeyExhausted> {
        let patience = self.patience();
        let confirmed = &self.confirmed;
        let newest = self.newest_sent().events;
        // Events sent a moment ago have probably arrived. If not, the server ignores this
        // instruction, and once the answer is late, everything is sent again. The first
        // state with these events is the one that most likely arrived.
        let trusted = state != FINAL_STATE
            && self
                .unanswered_since
                .is_some_and(|since| now < since + patience);
        let base = if trusted && newest > confirmed.events {
            let mut sent = self.sent.iter();
            sent.find(|sent| sent.events == newest).unwrap_or(confirmed)
        } else {
            confirmed
        };
        let skip = base.events - confirmed.events;
        let instruction = Instruction {
            old: base.state,
            new: state,
            ack: self.shown_state(),
            throwaway: confirmed.state,
            diff: encode_events(self.events.iter().skip(skip as usize)),
        };
        if !instruction.diff.is_empty() {
            self.last_events = Some(now);
            self.unanswered_since.get_or_insert(now);
        }
        if state != FINAL_STATE {
            self.sent.push_back(Sent {
                state,
                events: self.event_count(),
            });
            if self.sent.len() > MAX_SENT {
                // The first ones are confirmed next, the last ones after a long break.
                self.sent.remove(MAX_SENT / 2);
            }
        }
        self.collecting_since = None;
        self.ack_at = None;
        self.last_send = Some(now);

        let mut random = [0; 17];
        // Without random numbers the length is visible, which does little harm.
        let _ = getrandom::fill(&mut random);
        let chaff = &random[1..][..usize::from(random[0] % 17)];
        let id = self.next_fragment;
        self.next_fragment += 1;
        let timestamp = self.clock(now);
        let reply = self
            .timestamp
            .filter(|(_, at)| now < *at + TIMESTAMP_AGE)
            .map_or(NO_TIMESTAMP, |(timestamp, at)| {
                timestamp.wrapping_add((now - at).as_millis() as u16)
            });
        split(&instruction.encode(chaff))
            .map(|(index, last, body)| {
                let packet = Packet {
                    timestamp,
                    reply,
                    id,
                    index,
                    last,
                    body,
                };
                self.crypt.seal(&packet.encode())
            })
            .collect()
    }

    fn clock(&self, now: Instant) -> u16 {
        now.saturating_duration_since(self.start).as_millis() as u16
    }

    fn shown_state(&self) -> u64 {
        self.shown.last().copied().unwrap_or(0)
    }

    /// Ignores everything that does not come from the server.
    pub fn receive(&mut self, datagram: &[u8], now: Instant) {
        if self.end.is_some() {
            return;
        }
        let opened = match self.crypt.open(datagram) {
            Ok(Some(opened)) => opened,
            Ok(None) => return,
            Err(KeyExhausted) => {
                self.end = Some(End::KeyExhausted);
                return;
            }
        };
        let Some(packet) = Packet::decode(&opened.plain) else {
            self.end = Some(End::Protocol);
            return;
        };
        self.contact = Some(now);
        if opened.newest {
            self.timestamp = Some((packet.timestamp, now));
            if packet.reply != NO_TIMESTAMP {
                self.measure(self.clock(now).wrapping_sub(packet.reply));
            }
        }
        if let Some(instruction) = self.assembler.add(&packet)
            && let Err(Malformed) = self.follow(&instruction, now)
        {
            self.end = Some(End::Protocol);
        }
    }

    /// Estimates the round trip time as in RFC 6298.
    fn measure(&mut self, millis: u16) {
        // The clock starts again after 65 seconds, so a high value may as well be negative.
        if millis > 30_000 {
            return;
        }
        let sample = Duration::from_millis(millis.into());
        self.rtt = Some(match self.rtt {
            None => (sample, sample / 2),
            Some((smoothed, variation)) => (
                (7 * smoothed + sample) / 8,
                (3 * variation + smoothed.abs_diff(sample)) / 4,
            ),
        });
    }

    fn follow(&mut self, instruction: &[u8], now: Instant) -> Result<(), Malformed> {
        let Instruction {
            old,
            new,
            ack,
            throwaway,
            diff,
        } = Instruction::decode(instruction)?;
        if ack == FINAL_STATE && self.closing.is_some() {
            self.end = Some(End::Local);
            return Ok(());
        }
        self.confirm(ack);
        if self.remote_closed.is_some() {
            self.ack_at = Some(now);
            return Ok(());
        }
        let before = self.shown_state();
        let changes = !diff.is_empty();
        if new > before {
            // Checked here, so that `show` only sees valid ones.
            decode_screen(&diff)?;
            let size: usize = self.waiting.values().map(|w| w.diff.len()).sum();
            if self.waiting.len() >= MAX_WAITING || size + diff.len() > MAX_WAITING_BYTES {
                // The server starts again from a confirmed state.
                self.waiting.clear();
            }
            let waiting = Waiting {
                old,
                throwaway,
                diff,
            };
            self.waiting.insert(new, waiting);
            self.show(now);
        }
        // When the screen stays the same, the server needs to know what is on it. Not
        // answering empty changes keeps both sides from confirming each other forever.
        if changes || self.shown_state() == before {
            self.ack_soon(now);
        }
        Ok(())
    }

    fn ack_soon(&mut self, now: Instant) {
        let at = now + ACK_DELAY;
        self.ack_at = Some(self.ack_at.map_or(at, |ack| ack.min(at)));
    }

    /// The server has this state.
    fn confirm(&mut self, state: u64) {
        let Some(index) = self.sent.iter().position(|sent| sent.state == state) else {
            return;
        };
        let Some(sent) = self.sent.drain(..=index).next_back() else {
            return;
        };
        let events = sent.events - self.confirmed.events;
        for event in self.events.drain(..events as usize) {
            if let Event::Keys(keys) = event {
                self.unconfirmed -= keys.len();
            }
        }
        if events > 0 {
            // Never later than the last send. Otherwise the repeat would be due while the
            // events still count as on their way, and empty packets would follow nonstop.
            self.unanswered_since = self
                .last_events
                .filter(|_| self.newest_sent().events > sent.events);
        }
        self.confirmed = sent;
    }

    /// Shows the waiting changes that start from what is on the screen now.
    fn show(&mut self, now: Instant) {
        while self.output.len() < MAX_OUTPUT && self.remote_closed.is_none() {
            let mut newest_first = self.waiting.iter().rev();
            let next = newest_first.find(|(_, waiting)| self.shown.contains(&waiting.old));
            let Some(state) = next.map(|(&state, _)| state) else {
                return;
            };
            let Some(waiting) = self.waiting.remove(&state) else {
                return;
            };
            let Ok(screen) = decode_screen(&waiting.diff) else {
                return;
            };
            if screen == Default::default() {
                self.shown.retain(|&shown| shown >= waiting.throwaway);
                if self.shown.len() >= MAX_SHOWN {
                    self.shown.remove(0);
                }
            } else {
                self.shown.clear();
                self.output.extend(screen.output);
                self.ack_soon(now);
            }
            self.shown.push(state);
            self.waiting.retain(|&new, _| new > state);
            if self
                .resizing
                .is_some_and(|events| self.confirmed.events >= events)
            {
                self.resizing = None;
                self.send_size(now);
            }
            if state == FINAL_STATE {
                self.remote_closed = Some(now + LINGER);
                self.ack_at = Some(now);
            }
        }
    }
}
