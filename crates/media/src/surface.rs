//! A screen kept in step tile by tile, for what has to be readable now.
//!
//! A video stream builds each frame on the one before, so one lost packet
//! stops the picture until a new key frame arrives. Here the screen is a grid
//! of tiles that each stand alone. What is synchronised is the newest content
//! of each tile, not a history of changes:
//!
//! * a lost tile is sent again by itself; everything else keeps flowing;
//! * a tile that changed again meanwhile is never resent in its old form;
//! * an older tile can never overwrite a newer one;
//! * tiles near the focus (the pointer, the text cursor) go first, and twice
//!   while the path is losing packets;
//! * only about what the path can deliver soon is in flight, so that the rest
//!   waits here, where it can still be reordered and replaced.
//!
//! The content of a tile is the application's: any encoding that needs no
//! other tile. These are state machines with no I/O; [`crate::MediaPeer`]
//! drives them.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// Columns and rows are numbered below this.
pub const MAX_GRID: u16 = 512;
/// Tiles either side will keep state for.
const MAX_TILES: usize = 16 * 1024;
const MAX_FRAGMENTS: u16 = 256;
/// Payload per packet; fits any path.
const CHUNK: usize = 1000;
const HEADER: usize = 13;
const VERSION: u8 = 1;
/// The largest tile that can be sent.
pub const MAX_TILE: usize = CHUNK * MAX_FRAGMENTS as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TileId {
    pub col: u16,
    pub row: u16,
}

impl TileId {
    pub(crate) fn valid(self) -> bool {
        self.col < MAX_GRID && self.row < MAX_GRID
    }

    fn distance(self, o: TileId) -> u16 {
        self.col.abs_diff(o.col).max(self.row.abs_diff(o.row))
    }
}

/// A tile as the receiver got it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tile {
    pub id: TileId,
    /// Goes up each time the content changes. A click on this tile carries it
    /// back, so the sender can tell whether the user saw what is there now.
    pub version: u32,
    pub data: Bytes,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SurfaceError {
    #[error("tile is outside the grid, or too many tiles are in use")]
    BadTile,
    #[error("tile of {0} bytes is larger than the limit")]
    TooLarge(usize),
}

struct Flight {
    sent: Instant,
    bytes: usize,
    /// Sent more than once: its acknowledgement cannot be timed.
    resent: bool,
}

/// After this a copy on the wire is taken for lost and stops counting.
const FORGET: Duration = Duration::from_millis(500);

struct Sending {
    version: u32,
    data: Bytes,
    acked: bool,
    changed: Instant,
    sent: Option<Instant>,
    tries: u32,
}

/// Bytes unacknowledged at once: where it starts, and its bounds.
const WINDOW_START: usize = 16 * 1024;
const WINDOW_MIN: usize = 4 * 1024;
const WINDOW_MAX: usize = 8 << 20;
/// Waiting beyond the fastest acknowledgement seen that means a queue.
const QUEUEING: Duration = Duration::from_millis(30);

pub struct SurfaceSender {
    window: usize,
    fastest: Option<Duration>,
    shrunk: Option<Instant>,
    /// What is on the wire, by tile and version. Kept apart from the tiles: a
    /// tile that changes again does not take its old copy off the wire.
    flight: BTreeMap<(TileId, u32), Flight>,
    /// Smoothed time from sending a tile to its acknowledgement.
    typical: Option<Duration>,
    tiles: BTreeMap<TileId, Sending>,
    waiting: BTreeSet<TileId>,
    focus: Option<TileId>,
    last_loss: Option<Instant>,
}

impl Default for SurfaceSender {
    fn default() -> Self {
        Self {
            window: WINDOW_START,
            fastest: None,
            shrunk: None,
            flight: BTreeMap::new(),
            typical: None,
            tiles: BTreeMap::new(),
            waiting: BTreeSet::new(),
            focus: None,
            last_loss: None,
        }
    }
}

/// How long after a resend the path still counts as losing packets.
const LOSSY_FOR: Duration = Duration::from_secs(2);

impl SurfaceSender {
    pub fn new() -> Self {
        Self::default()
    }

    /// The content of a tile is now `data`. The same bytes again change nothing.
    pub fn update(&mut self, id: TileId, data: Bytes, now: Instant) -> Result<(), SurfaceError> {
        if data.len() > MAX_TILE {
            return Err(SurfaceError::TooLarge(data.len()));
        }
        if !id.valid() || (self.tiles.len() >= MAX_TILES && !self.tiles.contains_key(&id)) {
            return Err(SurfaceError::BadTile);
        }
        let version = match self.tiles.get(&id) {
            Some(t) if t.data == data => return Ok(()),
            Some(t) => t.version.saturating_add(1),
            None => 1,
        };
        self.tiles.insert(
            id,
            Sending {
                version,
                data,
                acked: false,
                changed: now,
                sent: None,
                tries: 0,
            },
        );
        self.waiting.insert(id);
        Ok(())
    }

    /// Where the user is working. Changes nearby are sent first.
    pub fn focus(&mut self, id: TileId) {
        self.focus = Some(id);
    }

    /// Whether `seen` is what tile `id` holds now: false means the user acted
    /// on something that has since changed.
    pub fn is_current(&self, id: TileId, seen: u32) -> bool {
        self.tiles.get(&id).is_some_and(|t| t.version == seen)
    }

    fn resend_after(rtt: Duration, tries: u32) -> Duration {
        let base = rtt + rtt / 4 + Duration::from_millis(15);
        base * (1 << tries.saturating_sub(4).min(3))
    }

    /// When `poll` next has something, if anything is unacknowledged.
    pub fn deadline(&self, now: Instant, rtt: Duration) -> Option<Instant> {
        // Unsent tiles can go when the window has room; otherwise it is an
        // acknowledgement or a timeout that comes next.
        let room = self.in_flight(now) < self.window;
        let rtt = self.round_trip(rtt);
        self.waiting
            .iter()
            .filter_map(|id| self.tiles.get(id))
            .filter_map(|t| match t.sent {
                Some(s) => Some(s + Self::resend_after(rtt, t.tries)),
                None => room.then_some(now),
            })
            .min()
    }

    /// How long a copy sent once is expected to take to be acknowledged.
    fn round_trip(&self, rtt: Duration) -> Duration {
        self.typical.map_or(rtt, |t| t.max(rtt))
    }

    fn in_flight(&self, now: Instant) -> usize {
        self.flight
            .values()
            .filter(|f| now.saturating_duration_since(f.sent) < FORGET)
            .map(|f| f.bytes)
            .sum()
    }

    /// Packets to send now, about `budget` bytes of them. One tile is always
    /// allowed, however large, so that nothing can stay unsent.
    pub fn poll(&mut self, now: Instant, rtt: Duration, budget: usize) -> Vec<Bytes> {
        let focus = self.focus;
        self.flight
            .retain(|_, f| now.saturating_duration_since(f.sent) < FORGET);
        let rtt = self.round_trip(rtt);
        let mut due: Vec<(u16, Instant, TileId)> = self
            .waiting
            .iter()
            .filter_map(|&id| {
                let t = self.tiles.get(&id)?;
                let ready = t
                    .sent
                    .is_none_or(|s| now >= s + Self::resend_after(rtt, t.tries));
                let near = focus.map_or(0, |f| id.distance(f));
                ready.then_some((near, t.changed, id))
            })
            .collect();
        due.sort_unstable();

        let mut out = Vec::new();
        let mut used = 0;
        let mut flying = self.in_flight(now);
        for (near, _, id) in due {
            let Some(t) = self.tiles.get_mut(&id) else {
                continue;
            };
            if used > 0 && used + t.data.len() > budget {
                break;
            }
            // Where the user is working may go past the window.
            let close = focus.is_some() && near <= 1;
            let limit = if close { 2 * self.window } else { self.window };
            if flying > 0 && flying + t.data.len() > limit {
                continue;
            }
            flying += t.data.len();
            if t.sent.is_some() {
                self.last_loss = Some(now);
            }
            self.flight.insert(
                (id, t.version),
                Flight {
                    sent: now,
                    bytes: t.data.len(),
                    resent: t.tries > 0,
                },
            );
            t.sent = Some(now);
            t.tries = t.tries.saturating_add(1);
            let lossy = self
                .last_loss
                .is_some_and(|l| now.saturating_duration_since(l) < LOSSY_FOR);
            let copies = if lossy && focus.is_some() && near <= 1 {
                2
            } else {
                1
            };
            let count = t.data.len().div_ceil(CHUNK).max(1);
            for _ in 0..copies {
                for index in 0..count {
                    let end = ((index + 1) * CHUNK).min(t.data.len());
                    let part = &t.data[index * CHUNK..end];
                    let mut b = BytesMut::with_capacity(HEADER + part.len());
                    b.put_u8(VERSION);
                    b.put_u16(id.col);
                    b.put_u16(id.row);
                    b.put_u32(t.version);
                    b.put_u16(index as u16);
                    b.put_u16(count as u16);
                    b.put_slice(part);
                    used += b.len();
                    out.push(b.freeze());
                }
            }
        }
        out
    }

    pub fn on_ack(&mut self, packet: &[u8], now: Instant) {
        let mut p = packet;
        let (Ok(VERSION), Ok(col), Ok(row), Ok(version)) = (
            p.try_get_u8(),
            p.try_get_u16(),
            p.try_get_u16(),
            p.try_get_u32(),
        ) else {
            return;
        };
        let id = TileId { col, row };
        if let Some(t) = self.tiles.get_mut(&id) {
            if t.version == version && !t.acked {
                t.acked = true;
                self.waiting.remove(&id);
            }
        }
        if let Some(f) = self.flight.remove(&(id, version)) {
            if !f.resent {
                self.timed(now, now.saturating_duration_since(f.sent), f.bytes);
            }
        }
    }

    /// Grow the window while acknowledgements are prompt, shrink it when they
    /// start to wait in a queue.
    fn timed(&mut self, now: Instant, took: Duration, bytes: usize) {
        let fastest = self.fastest.map_or(took, |f| f.min(took));
        self.fastest = Some(fastest);
        self.typical = Some(self.typical.map_or(took, |t| (t * 7 + took) / 8));
        if took <= fastest + QUEUEING {
            self.window = (self.window + bytes).min(WINDOW_MAX);
        } else if self.shrunk.is_none_or(|s| now >= s + took) {
            self.shrunk = Some(now);
            self.window = (self.window * 3 / 4).max(WINDOW_MIN);
        }
    }
}

#[derive(Default)]
struct Receiving {
    /// Newest version handed to the application.
    have: u32,
    building: u32,
    parts: Vec<Option<Bytes>>,
}

#[derive(Default)]
pub struct SurfaceReceiver {
    tiles: BTreeMap<TileId, Receiving>,
}

fn ack(id: TileId, version: u32) -> Bytes {
    let mut b = BytesMut::with_capacity(9);
    b.put_u8(VERSION);
    b.put_u16(id.col);
    b.put_u16(id.row);
    b.put_u32(version);
    b.freeze()
}

impl SurfaceReceiver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one packet. Returns a tile if it completed one, and the
    /// acknowledgement to send back if one is due. With no `room` for a tile,
    /// it is left unacknowledged and comes again.
    pub fn on_packet(&mut self, packet: &[u8], room: bool) -> (Option<Tile>, Option<Bytes>) {
        let mut p = packet;
        let (Ok(VERSION), Ok(col), Ok(row), Ok(version), Ok(index), Ok(count)) = (
            p.try_get_u8(),
            p.try_get_u16(),
            p.try_get_u16(),
            p.try_get_u32(),
            p.try_get_u16(),
            p.try_get_u16(),
        ) else {
            return (None, None);
        };
        let id = TileId { col, row };
        if !id.valid() || version == 0 || index >= count || count > MAX_FRAGMENTS {
            return (None, None);
        }
        if p.len() > CHUNK || (self.tiles.len() >= MAX_TILES && !self.tiles.contains_key(&id)) {
            return (None, None);
        }
        let t = self.tiles.entry(id).or_default();
        if version <= t.have {
            // Our acknowledgement was lost, or this is a spare copy. Say what
            // we have, once per tile sent.
            let again = (version == t.have && index == 0).then(|| ack(id, version));
            return (None, again);
        }
        if version < t.building {
            return (None, None);
        }
        if version > t.building || t.parts.len() != usize::from(count) {
            t.building = version;
            t.parts = vec![None; usize::from(count)];
        }
        t.parts[usize::from(index)] = Some(Bytes::copy_from_slice(p));
        if !room || t.parts.iter().any(Option::is_none) {
            return (None, None);
        }
        let mut data = BytesMut::new();
        for part in std::mem::take(&mut t.parts).into_iter().flatten() {
            data.put_slice(&part);
        }
        t.have = version;
        let tile = Tile {
            id,
            version,
            data: data.freeze(),
        };
        (Some(tile), Some(ack(id, version)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(40);

    fn id(col: u16, row: u16) -> TileId {
        TileId { col, row }
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }
    }

    /// 20 ms each way with loss and reordering, tiles changing for a while.
    /// Every delivered version must be newer than the last, and both sides
    /// must end with the same content.
    #[test]
    fn both_sides_converge_and_never_go_backwards() {
        for seed in 0..10 {
            let mut rng = Rng(seed);
            let t0 = Instant::now();
            let (mut tx, mut rx) = (SurfaceSender::new(), SurfaceReceiver::new());
            let mut wire: Vec<(u64, bool, Bytes)> = Vec::new();
            let mut want = BTreeMap::new();
            let mut got: BTreeMap<TileId, (u32, Bytes)> = BTreeMap::new();
            tx.focus(id(1, 1));
            for ms in 0..8000u64 {
                let now = t0 + Duration::from_millis(ms);
                if ms < 3000 && ms.is_multiple_of(13) {
                    let t = id(rng.next() as u16 % 5, rng.next() as u16 % 5);
                    let len = rng.next() as usize % 3000;
                    let data = Bytes::from(vec![rng.next() as u8; len]);
                    want.insert(t, data.clone());
                    tx.update(t, data, now).unwrap();
                }
                for p in tx.poll(now, RTT, 4000) {
                    if rng.next() % 100 >= 20 {
                        wire.push((ms + 20 + rng.next() % 15, true, p));
                    }
                }
                let (due, later): (Vec<_>, Vec<_>) = wire.drain(..).partition(|w| w.0 <= ms);
                wire = later;
                for (_, forward, p) in due {
                    if !forward {
                        tx.on_ack(&p, now);
                        continue;
                    }
                    let (tile, ack) = rx.on_packet(&p, true);
                    if let Some(t) = tile {
                        let old = got.insert(t.id, (t.version, t.data));
                        assert!(old.is_none_or(|(v, _)| v < t.version), "seed {seed}");
                    }
                    if let Some(a) = ack.filter(|_| rng.next() % 100 >= 20) {
                        wire.push((ms + 20, false, a));
                    }
                }
            }
            let got: BTreeMap<_, _> = got.into_iter().map(|(k, v)| (k, v.1)).collect();
            assert_eq!(got, want, "seed {seed}");
            assert_eq!(tx.deadline(t0, RTT), None, "seed {seed}");
        }
    }

    #[test]
    fn a_lost_tile_holds_nothing_else_up_and_its_old_form_is_not_resent() {
        let t0 = Instant::now();
        let mut tx = SurfaceSender::new();
        let mut rx = SurfaceReceiver::new();
        tx.update(id(0, 0), Bytes::from_static(b"old"), t0).unwrap();
        let _lost = tx.poll(t0, RTT, 10_000);
        tx.update(id(1, 0), Bytes::from_static(b"other"), t0)
            .unwrap();
        let p = tx.poll(t0, RTT, 10_000);
        assert_eq!(p.len(), 1);
        assert!(rx.on_packet(&p[0], true).0.is_some());
        tx.update(id(0, 0), Bytes::from_static(b"new"), t0).unwrap();
        let p = tx.poll(t0, RTT, 10_000);
        assert_eq!(rx.on_packet(&p[0], true).0.unwrap().data, "new");
    }

    #[test]
    fn the_focus_goes_first_and_the_budget_holds_the_rest() {
        let t0 = Instant::now();
        let mut tx = SurfaceSender::new();
        for col in 0..10 {
            tx.update(id(col, 0), Bytes::from(vec![0; 500]), t0)
                .unwrap();
        }
        tx.focus(id(7, 0));
        let p = tx.poll(t0, RTT, 1200);
        assert_eq!(p.len(), 2);
        assert_eq!(u16::from_be_bytes([p[0][1], p[0][2]]), 7);
    }

    #[test]
    fn a_growing_queue_keeps_tiles_here_and_the_focus_still_gets_out() {
        let t0 = Instant::now();
        let mut tx = SurfaceSender::new();
        let mut rx = SurfaceReceiver::new();
        for col in 0..100 {
            tx.update(id(col, 0), Bytes::from(vec![0; 1000]), t0)
                .unwrap();
        }
        let first = tx.poll(t0, RTT, usize::MAX);
        assert_eq!(first.len(), WINDOW_START / 1000, "no more than the window");
        assert!(tx.poll(t0, RTT, usize::MAX).is_empty());
        // Changing what is queued does not free the wire.
        for col in 0..16 {
            tx.update(id(col, 0), Bytes::from(vec![1; 1000]), t0)
                .unwrap();
        }
        assert!(tx.poll(t0, RTT, usize::MAX).is_empty());
        // Acknowledgements that take longer and longer shrink it.
        for (i, p) in first.iter().enumerate() {
            let ack = rx.on_packet(p, true).1.unwrap();
            let late = if i == 0 { 40 } else { 40 + 100 * i as u64 };
            tx.on_ack(&ack, t0 + Duration::from_millis(late));
        }
        assert!(tx.window < WINDOW_START + 2000, "{}", tx.window);
        // A full window does not stop what the user is looking at.
        let later = t0 + Duration::from_secs(5);
        let _ = tx.poll(later, RTT, usize::MAX);
        tx.focus(id(0, 9));
        tx.update(id(0, 9), Bytes::from_static(b"typed"), later)
            .unwrap();
        let p = tx.poll(later, RTT, usize::MAX);
        assert!(p.iter().any(|p| p.ends_with(b"typed")));
    }

    #[test]
    fn only_what_is_on_screen_now_is_current() {
        let t0 = Instant::now();
        let mut tx = SurfaceSender::new();
        let t = id(2, 3);
        tx.update(t, Bytes::from_static(b"a"), t0).unwrap();
        assert!(tx.is_current(t, 1));
        // redrawn the same: still what the user saw
        tx.update(t, Bytes::from_static(b"a"), t0).unwrap();
        assert!(tx.is_current(t, 1));
        tx.update(t, Bytes::from_static(b"b"), t0).unwrap();
        assert!(!tx.is_current(t, 1));
        assert!(!tx.is_current(id(9, 9), 0));
    }

    #[test]
    fn hostile_packets_never_panic_and_stay_bounded() {
        let mut rng = Rng(5);
        let mut tx = SurfaceSender::new();
        let mut rx = SurfaceReceiver::new();
        for i in 0..40_000u32 {
            let mut p: Vec<u8> = (0..rng.next() % 30).map(|_| rng.next() as u8).collect();
            if i % 2 == 0 {
                p = vec![VERSION];
                p.extend_from_slice(&(rng.next() as u16 % MAX_GRID).to_be_bytes());
                p.extend_from_slice(&(rng.next() as u16 % MAX_GRID).to_be_bytes());
                p.extend_from_slice(&1u32.to_be_bytes());
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&2u16.to_be_bytes());
            }
            let _ = rx.on_packet(&p, true);
            tx.on_ack(&p, Instant::now());
        }
        assert!(rx.tiles.len() <= MAX_TILES);
    }
}
