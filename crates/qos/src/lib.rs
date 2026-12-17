//! A latency-first scheduler for datagram flows.
//!
//! The sender hands every packet to the scheduler instead of the socket and
//! pulls packets out only as fast as the network accepts them, so the queue
//! that builds up during congestion is this one, where it is bounded, ordered
//! and measured, and not a large first-in-first-out buffer further down.
//!
//! * Three classes. `Interactive` (input, commands) goes first, then
//!   `Realtime` (media), then `Bulk`. Priority is enforced here: each class may
//!   carry a byte budget, and traffic above its budget falls behind `Bulk`
//!   instead of starving it, whatever a client claims about itself.
//! * Flows in a class share it fairly by bytes (deficit round robin).
//! * A flow may set a deadline. A packet that is too late to be useful is
//!   dropped, not sent.
//! * A flow may keep only the latest packet (pointer position, sensor state).
//! * `Bulk` flows run CoDel, so a sender that slows down when packets are
//!   dropped sees a waiting time near 5 ms. A hard deadline covers the rest.
//!
//! There is no clock and no I/O in this crate: the caller passes the time, so
//! behaviour is exactly reproducible in tests.

mod codel;

use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub use codel::{INTERVAL as CODEL_INTERVAL, TARGET as CODEL_TARGET};

/// Bytes a flow may send per round before the next flow gets a turn.
const QUANTUM: i64 = 1500;
/// Upper bound on flows, so a hostile peer cannot grow state without limit.
pub const MAX_FLOWS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Class {
    /// Small, urgent messages: input events, commands.
    Interactive = 0,
    /// Media and anything with a deadline.
    Realtime = 1,
    /// Everything that can wait.
    Bulk = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowId(pub u32);

/// What happens to a flow's queue when it is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overflow {
    /// Drop the oldest packet: media and state, where new data beats old.
    DropOldest,
    /// Refuse the new packet and tell the sender, which can slow down.
    Reject,
}

#[derive(Clone, Debug)]
pub struct FlowConfig {
    pub class: Class,
    /// Most packets waiting at once.
    pub max_packets: usize,
    /// Most bytes waiting at once.
    pub max_bytes: usize,
    /// Largest single packet.
    pub max_packet: usize,
    /// A packet that has waited longer than this is dropped when it reaches
    /// the front.
    pub deadline: Option<Duration>,
    /// Keep only the newest packet: a new one replaces any that is waiting.
    pub latest_only: bool,
    pub overflow: Overflow,
    /// Run CoDel on this flow.
    pub codel: bool,
}

impl FlowConfig {
    pub fn interactive() -> Self {
        Self {
            class: Class::Interactive,
            max_packets: 256,
            max_bytes: 64 << 10,
            max_packet: 1500,
            deadline: Some(Duration::from_millis(100)),
            latest_only: false,
            overflow: Overflow::DropOldest,
            codel: false,
        }
    }

    pub fn realtime(deadline: Duration) -> Self {
        Self {
            class: Class::Realtime,
            max_packets: 512,
            max_bytes: 512 << 10,
            max_packet: 1500,
            deadline: Some(deadline),
            latest_only: false,
            overflow: Overflow::DropOldest,
            codel: false,
        }
    }

    pub fn bulk() -> Self {
        Self {
            class: Class::Bulk,
            max_packets: 4096,
            max_bytes: 4 << 20,
            max_packet: 1500,
            // CoDel steers senders that slow down when packets are dropped. This
            // cap bounds the wait of those that do not.
            deadline: Some(Duration::from_secs(2)),
            latest_only: false,
            overflow: Overflow::Reject,
            codel: true,
        }
    }
}

/// Why a packet was not accepted.
#[derive(Debug, PartialEq, Eq)]
pub enum Reject<T> {
    UnknownFlow(T),
    TooLarge(T),
    Full(T),
}

impl<T> Reject<T> {
    pub fn into_inner(self) -> T {
        match self {
            Reject::UnknownFlow(t) | Reject::TooLarge(t) | Reject::Full(t) => t,
        }
    }
}

/// Byte budget for a class, as a token bucket.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub bytes_per_sec: u64,
    pub burst: u64,
}

#[derive(Debug)]
struct Bucket {
    rate: f64,
    cap: f64,
    tokens: f64,
    at: Option<Instant>,
}

impl Bucket {
    fn new(b: Budget) -> Self {
        Self {
            rate: b.bytes_per_sec as f64,
            cap: b.burst as f64,
            tokens: b.burst as f64,
            at: None,
        }
    }

    fn refill(&mut self, now: Instant) {
        if let Some(prev) = self.at {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            self.tokens = (self.tokens + dt * self.rate).min(self.cap);
        }
        self.at = Some(now);
    }

    fn within(&self) -> bool {
        self.tokens > 0.0
    }

    fn charge(&mut self, len: usize) {
        self.tokens = (self.tokens - len as f64).max(-self.cap);
    }
}

#[derive(Debug)]
struct Entry<T> {
    item: T,
    len: usize,
    at: Instant,
}

struct Flow<T> {
    cfg: FlowConfig,
    q: VecDeque<Entry<T>>,
    bytes: usize,
    deficit: i64,
    in_ring: bool,
    codel: codel::Codel,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassStats {
    pub accepted: u64,
    pub sent: u64,
    pub sent_bytes: u64,
    /// Dropped because the deadline passed.
    pub expired: u64,
    /// Dropped because the flow's queue was full.
    pub overflowed: u64,
    /// Replaced by a newer packet on a `latest_only` flow.
    pub coalesced: u64,
    /// Dropped by CoDel to keep the wait short.
    pub codel_dropped: u64,
    /// Refused with `Reject`.
    pub rejected: u64,
    pub queued: u64,
    pub queued_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub class: [ClassStats; 3],
    /// How long the packet most recently sent had waited.
    pub last_sojourn: Duration,
    /// The longest wait seen by any packet sent.
    pub max_sojourn: Duration,
}

impl Stats {
    pub fn of(&self, c: Class) -> &ClassStats {
        &self.class[c as usize]
    }
}

/// A packet taken out for sending.
#[derive(Debug)]
pub struct Sent<T> {
    pub flow: FlowId,
    pub class: Class,
    pub item: T,
    pub len: usize,
    pub waited: Duration,
}

pub struct Scheduler<T> {
    flows: Vec<Option<Flow<T>>>,
    free: Vec<u32>,
    ring: [VecDeque<u32>; 3],
    bucket: [Option<Bucket>; 3],
    stats: Stats,
}

impl<T> Default for Scheduler<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Scheduler<T> {
    pub fn new() -> Self {
        Self {
            flows: Vec::new(),
            free: Vec::new(),
            ring: Default::default(),
            bucket: Default::default(),
            stats: Stats::default(),
        }
    }

    /// Limit how much of the link a class may take ahead of `Bulk`.
    pub fn set_budget(&mut self, class: Class, budget: Option<Budget>) {
        self.bucket[class as usize] = budget.map(Bucket::new);
    }

    pub fn add_flow(&mut self, cfg: FlowConfig) -> Option<FlowId> {
        let flow = Flow {
            cfg,
            q: VecDeque::new(),
            bytes: 0,
            deficit: 0,
            in_ring: false,
            codel: codel::Codel::default(),
        };
        if let Some(i) = self.free.pop() {
            self.flows[i as usize] = Some(flow);
            return Some(FlowId(i));
        }
        if self.flows.len() >= MAX_FLOWS {
            return None;
        }
        self.flows.push(Some(flow));
        Some(FlowId((self.flows.len() - 1) as u32))
    }

    /// Remove a flow. Anything still queued on it is discarded.
    pub fn remove_flow(&mut self, id: FlowId) {
        let Some(slot) = self.flows.get_mut(id.0 as usize) else {
            return;
        };
        if let Some(f) = slot.take() {
            let c = f.cfg.class as usize;
            self.stats.class[c].queued -= f.q.len() as u64;
            self.stats.class[c].queued_bytes -= f.bytes as u64;
            self.ring[c].retain(|&i| i != id.0);
            self.free.push(id.0);
        }
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn is_empty(&self) -> bool {
        self.ring.iter().all(VecDeque::is_empty)
    }

    /// Queue a packet of `len` bytes at time `now`.
    pub fn enqueue(
        &mut self,
        now: Instant,
        flow: FlowId,
        item: T,
        len: usize,
    ) -> Result<(), Reject<T>> {
        let Some(Some(f)) = self.flows.get_mut(flow.0 as usize) else {
            return Err(Reject::UnknownFlow(item));
        };
        let c = f.cfg.class as usize;
        let st = &mut self.stats.class[c];
        if len > f.cfg.max_packet {
            st.rejected += 1;
            return Err(Reject::TooLarge(item));
        }
        if f.cfg.latest_only {
            let n = f.q.len() as u64;
            st.coalesced += n;
            st.queued -= n;
            st.queued_bytes -= f.bytes as u64;
            f.q.clear();
            f.bytes = 0;
        }
        while f.q.len() >= f.cfg.max_packets || f.bytes + len > f.cfg.max_bytes {
            match f.cfg.overflow {
                Overflow::Reject => {
                    st.rejected += 1;
                    return Err(Reject::Full(item));
                }
                Overflow::DropOldest => match f.q.pop_front() {
                    Some(old) => {
                        f.bytes -= old.len;
                        st.overflowed += 1;
                        st.queued -= 1;
                        st.queued_bytes -= old.len as u64;
                    }
                    // Empty and still too big: the packet alone exceeds the byte bound.
                    None => {
                        st.rejected += 1;
                        return Err(Reject::TooLarge(item));
                    }
                },
            }
        }
        f.q.push_back(Entry { item, len, at: now });
        f.bytes += len;
        st.accepted += 1;
        st.queued += 1;
        st.queued_bytes += len as u64;
        if !f.in_ring {
            f.in_ring = true;
            self.ring[c].push_back(flow.0);
        }
        Ok(())
    }

    /// Take the next packet to send, or `None` when nothing is waiting.
    pub fn dequeue(&mut self, now: Instant) -> Option<Sent<T>> {
        for b in self.bucket.iter_mut().flatten() {
            b.refill(now);
        }
        // In-budget classes first, then Bulk, then classes over budget: unused
        // capacity is never wasted, but an over-budget class cannot starve Bulk.
        for (class, in_budget) in [
            (Class::Interactive, true),
            (Class::Realtime, true),
            (Class::Bulk, true),
            (Class::Interactive, false),
            (Class::Realtime, false),
        ] {
            let within = self.bucket[class as usize]
                .as_ref()
                .is_none_or(Bucket::within);
            if within != in_budget {
                continue;
            }
            if let Some(s) = self.take(class, now) {
                return Some(s);
            }
        }
        None
    }

    fn take(&mut self, class: Class, now: Instant) -> Option<Sent<T>> {
        let c = class as usize;
        let mut guard = self.ring[c].len() * 64 + 8;
        while guard > 0 {
            guard -= 1;
            let id = *self.ring[c].front()?;
            let Some(Some(f)) = self.flows.get_mut(id as usize) else {
                self.ring[c].pop_front();
                continue;
            };
            let st = &mut self.stats.class[c];
            // Drop what is too late or what CoDel says to drop.
            while let Some(head) = f.q.front() {
                let waited = now.saturating_duration_since(head.at);
                let late = f.cfg.deadline.is_some_and(|d| waited > d);
                let shed = !late
                    && f.cfg.codel
                    && f.codel
                        .should_drop(waited, now, f.bytes <= f.cfg.max_packet);
                if !(late || shed) {
                    break;
                }
                let gone = f.q.pop_front()?;
                f.bytes -= gone.len;
                st.queued -= 1;
                st.queued_bytes -= gone.len as u64;
                if late {
                    st.expired += 1;
                } else {
                    st.codel_dropped += 1;
                }
            }
            let Some(head) = f.q.front() else {
                f.in_ring = false;
                f.deficit = 0;
                self.ring[c].pop_front();
                continue;
            };
            if f.deficit < head.len as i64 {
                f.deficit += QUANTUM;
                let id = self.ring[c].pop_front()?;
                self.ring[c].push_back(id);
                continue;
            }
            let e = f.q.pop_front()?;
            f.deficit -= e.len as i64;
            f.bytes -= e.len;
            if f.q.is_empty() {
                f.in_ring = false;
                f.deficit = 0;
                self.ring[c].pop_front();
            }
            let waited = now.saturating_duration_since(e.at);
            st.sent += 1;
            st.sent_bytes += e.len as u64;
            st.queued -= 1;
            st.queued_bytes -= e.len as u64;
            self.stats.last_sojourn = waited;
            self.stats.max_sojourn = self.stats.max_sojourn.max(waited);
            if let Some(b) = self.bucket[c].as_mut() {
                b.charge(e.len);
            }
            return Some(Sent {
                flow: FlowId(id),
                class,
                item: e.item,
                len: e.len,
                waited,
            });
        }
        None
    }
}

#[cfg(test)]
mod tests;
