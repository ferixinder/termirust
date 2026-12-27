use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, Ipv6Addr},
    time::Duration,
};

use termirust_sync_protocol::{Hash, Id};

use crate::{Error, Result};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Key {
    Enroll(IpAddr),
    ChallengeIp(IpAddr),
    ChallengeAccount(Id),
    LoginIp(IpAddr),
    LoginAccount(Id),
    PairIp(IpAddr),
    PairAccount(Id),
    Anonymous(IpAddr),
    Read(IpAddr),
    Session(Hash),
    Write(Id, Option<Id>),
    SignInIp(IpAddr),
    SignInName(Hash),
    Register(Id),
    File(IpAddr),
}

impl Key {
    fn cap(self) -> usize {
        use Key::*;
        match self {
            Enroll(_) | SignInIp(_) | Register(_) => 5,
            ChallengeIp(_) | ChallengeAccount(_) | LoginIp(_) | LoginAccount(_) => 20,
            PairIp(_) | PairAccount(_) | SignInName(_) => 10,
            Anonymous(_) | Write(..) => 60,
            Read(_) | Session(_) | File(_) => 120,
        }
    }
}

pub(super) fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(addr) => Ipv6Addr::from_bits(addr.to_bits() & (u128::MAX << 64)).into(),
        v4 => v4,
    }
}

// Never evict live counters to make room for an attacker. Each key contributes
// at most its own cap to the expiry queue, even if requests keep getting denied.
const MAX_KEYS: usize = 4096;

#[derive(Default)]
pub(super) struct Limits {
    counts: BTreeMap<Key, usize>,
    events: VecDeque<(Duration, Key)>,
}

impl Limits {
    pub(super) fn charge(&mut self, now: Duration, key: Key) -> Result<()> {
        let now = self.events.back().map_or(now, |&(time, _)| time.max(now));
        while let Some((_, old)) = self
            .events
            .pop_front_if(|(time, _)| now.saturating_sub(*time).as_secs() >= 60)
        {
            if let Some(n) = self.counts.get_mut(&old) {
                *n -= 1;
                if *n == 0 {
                    self.counts.remove(&old);
                }
            }
        }
        if self.counts.len() >= MAX_KEYS && !self.counts.contains_key(&key) {
            return Err(Error::Throttled);
        }
        let n = self.counts.entry(key).or_default();
        if *n >= key.cap() {
            return Err(Error::Throttled);
        }
        *n += 1;
        self.events.push_back((now, key));
        Ok(())
    }
}
