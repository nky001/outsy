//! Puts frames back together from packets that arrive late, twice, out of
//! order, or not at all, and rebuilds one missing packet per parity group.

use crate::wire::{frag_len, xor_into, Frame, Header};
use bytes::Bytes;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// Frames being assembled at once. A sender that opens more is evicting its own oldest.
const MAX_PENDING: usize = 64;
const REMEMBER_DONE: usize = 512;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub frames: u64,
    /// Frames that needed a parity packet to complete.
    pub recovered: u64,
    pub lost: u64,
    pub duplicates: u64,
    /// Packets that failed validation or contradicted their own frame.
    pub rejected: u64,
    pub bytes: u64,
}

struct Partial {
    first: Instant,
    head: Header,
    parts: Vec<Option<Bytes>>,
    have: usize,
    parity: Vec<Option<Bytes>>,
    used_parity: bool,
}

pub struct Reassembler {
    pending: BTreeMap<u32, Partial>,
    done: BTreeSet<u32>,
    pub stats: Stats,
    highest: Option<u32>,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Reassembler {
    pub fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            done: BTreeSet::new(),
            stats: Stats::default(),
            highest: None,
        }
    }

    pub fn highest_seq(&self) -> Option<u32> {
        self.highest
    }

    /// Feed one datagram. Returns the frame it completed, if any.
    pub fn push(&mut self, packet: &[u8], now: Instant) -> Option<Frame> {
        let Some((h, payload)) = Header::decode(packet) else {
            self.stats.rejected += 1;
            return None;
        };
        if self.done.contains(&h.seq) {
            self.stats.duplicates += 1;
            return None;
        }
        if !self.pending.contains_key(&h.seq) {
            if self.pending.len() >= MAX_PENDING {
                self.evict_oldest();
            }
            let groups = if h.group == 0 {
                0
            } else {
                usize::from(h.count).div_ceil(usize::from(h.group))
            };
            self.pending.insert(
                h.seq,
                Partial {
                    first: now,
                    head: h,
                    parts: vec![None; usize::from(h.count)],
                    have: 0,
                    parity: vec![None; groups],
                    used_parity: false,
                },
            );
        }
        let p = self.pending.get_mut(&h.seq)?;
        let same = p.head.total == h.total
            && p.head.count == h.count
            && p.head.chunk == h.chunk
            && p.head.group == h.group
            && p.head.kind == h.kind;
        if !same {
            self.stats.rejected += 1;
            return None;
        }
        if h.parity {
            let slot = &mut p.parity[usize::from(h.index)];
            if slot.is_some() {
                self.stats.duplicates += 1;
                return None;
            }
            *slot = Some(Bytes::copy_from_slice(payload));
        } else {
            let slot = &mut p.parts[usize::from(h.index)];
            if slot.is_some() {
                self.stats.duplicates += 1;
                return None;
            }
            *slot = Some(Bytes::copy_from_slice(payload));
            p.have += 1;
            p.head.key |= h.key;
        }
        if h.group > 0 {
            let g = if h.parity {
                usize::from(h.index)
            } else {
                usize::from(h.index) / usize::from(h.group)
            };
            Self::repair(p, g);
        }
        if p.have == usize::from(p.head.count) {
            let p = self.pending.remove(&h.seq)?;
            return Some(self.finish(p, h.seq));
        }
        None
    }

    /// If exactly one packet of group `g` is missing and its parity is here, rebuild it.
    fn repair(p: &mut Partial, g: usize) {
        let k = usize::from(p.head.group);
        let (count, chunk, total) = (
            usize::from(p.head.count),
            usize::from(p.head.chunk),
            p.head.total as usize,
        );
        let range = g * k..((g + 1) * k).min(count);
        let Some(parity) = p.parity[g].as_ref() else {
            return;
        };
        let mut missing = None;
        for i in range.clone() {
            if p.parts[i].is_none() {
                if missing.is_some() {
                    return;
                }
                missing = Some(i);
            }
        }
        let Some(m) = missing else { return };
        let mut acc = parity.to_vec();
        for i in range {
            if let Some(part) = &p.parts[i] {
                xor_into(&mut acc, part);
            }
        }
        acc.truncate(frag_len(total, chunk, count, m));
        p.parts[m] = Some(Bytes::from(acc));
        p.have += 1;
        p.used_parity = true;
    }

    fn finish(&mut self, p: Partial, seq: u32) -> Frame {
        let mut data = Vec::with_capacity(p.head.total as usize);
        for part in p.parts.iter().flatten() {
            data.extend_from_slice(part);
        }
        self.remember(seq);
        self.stats.frames += 1;
        self.stats.bytes += data.len() as u64;
        if p.used_parity {
            self.stats.recovered += 1;
        }
        Frame {
            kind: p.head.kind,
            seq,
            pts_us: p.head.pts_us,
            key: p.head.key,
            data: Bytes::from(data),
        }
    }

    fn remember(&mut self, seq: u32) {
        self.done.insert(seq);
        if self.highest.is_none_or(|h| seq.wrapping_sub(h) < (1 << 31)) {
            self.highest = Some(seq);
        }
        while self.done.len() > REMEMBER_DONE {
            self.done.pop_first();
        }
    }

    fn evict_oldest(&mut self) {
        if let Some((&seq, _)) = self.pending.iter().next() {
            self.pending.remove(&seq);
            self.stats.lost += 1;
            self.remember(seq);
        }
    }

    /// Give up on frames that have been incomplete for longer than `age`.
    /// Returns how many were abandoned.
    pub fn expire(&mut self, now: Instant, age: Duration) -> usize {
        let stale: Vec<u32> = self
            .pending
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.first) > age)
            .map(|(&s, _)| s)
            .collect();
        for s in &stale {
            self.pending.remove(s);
            self.stats.lost += 1;
            self.remember(*s);
        }
        stale.len()
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }
}
