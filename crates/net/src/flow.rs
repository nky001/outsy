//! Bounded flow table: remembers which return packets are legitimate.
//! Entries expire on a monotonic clock; the table never grows past its cap.

use outsy_model::Proto;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tuple {
    pub proto: Proto,
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
    pub dport: u16,
}

impl Tuple {
    pub fn reversed(&self) -> Tuple {
        Tuple {
            proto: self.proto,
            src: self.dst,
            sport: self.dport,
            dst: self.src,
            dport: self.sport,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    pub tcp: Duration,
    pub udp: Duration,
    pub icmp: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            tcp: Duration::from_secs(900),
            udp: Duration::from_secs(60),
            icmp: Duration::from_secs(30),
        }
    }
}

#[derive(Debug)]
pub struct FlowTable {
    map: HashMap<Tuple, Instant>,
    cap: usize,
    to: Timeouts,
    pub evicted_expired: u64,
}

impl FlowTable {
    pub fn new(cap: usize, to: Timeouts) -> Self {
        Self {
            map: HashMap::with_capacity(cap.min(4096)),
            cap,
            to,
            evicted_expired: 0,
        }
    }

    fn ttl(&self, p: Proto) -> Duration {
        match p {
            Proto::Tcp => self.to.tcp,
            Proto::Udp => self.to.udp,
            Proto::Icmp => self.to.icmp,
        }
    }

    /// Expect `t` (the *reply* tuple) to arrive. Returns false if the table is
    /// full of live entries: new flows are refused, existing ones survive.
    pub fn expect(&mut self, t: Tuple, now: Instant) -> bool {
        let exp = now + self.ttl(t.proto);
        if let Some(e) = self.map.get_mut(&t) {
            *e = exp;
            return true;
        }
        if self.map.len() >= self.cap {
            let before = self.map.len();
            self.map.retain(|_, e| *e > now);
            self.evicted_expired += (before - self.map.len()) as u64;
            if self.map.len() >= self.cap {
                return false;
            }
        }
        self.map.insert(t, exp);
        true
    }

    /// Is `t` an expected reply? A hit refreshes the entry.
    pub fn hit(&mut self, t: &Tuple, now: Instant) -> bool {
        let ttl = self.ttl(t.proto);
        match self.map.get_mut(t) {
            Some(e) if *e > now => {
                *e = now + ttl;
                true
            }
            Some(_) => {
                self.map.remove(t);
                false
            }
            None => false,
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn clear(&mut self) {
        self.map.clear();
    }
}
