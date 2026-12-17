//! Decides when each frame is played.
//!
//! Frames carry the sender's capture time. The receiver cannot compare two
//! clocks, but it can compare how long frames took: the fastest recent frame
//! shows the path with no queue, and every frame is scheduled at that
//! baseline plus a delay big enough to absorb the network's own variation.
//! The delay grows at once when the network gets rough and shrinks slowly
//! when it calms, so a stall costs one late frame and not a fixed lag.

use crate::wire::Frame;
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub struct JitterConfig {
    pub min_delay: Duration,
    pub max_delay: Duration,
    /// Delay in jitters: 4 covers nearly every frame.
    pub safety: f64,
}

impl JitterConfig {
    /// Calls and remote desktops: as little waiting as the network allows.
    pub fn interactive() -> Self {
        Self {
            min_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(250),
            safety: 4.0,
        }
    }

    /// Watching: more buffer, smoother picture.
    pub fn smooth() -> Self {
        Self {
            min_delay: Duration::from_millis(60),
            max_delay: Duration::from_millis(1000),
            safety: 6.0,
        }
    }
}

const BASELINE_WINDOW: usize = 128;
/// How fast the delay may fall, per frame.
const SHRINK: Duration = Duration::from_micros(500);

pub struct JitterBuffer {
    cfg: JitterConfig,
    t0: Instant,
    /// Recent arrival-minus-capture times in microseconds.
    transit: VecDeque<i64>,
    last_transit: Option<i64>,
    jitter_us: f64,
    delay: Duration,
    floor: Duration,
    queue: BTreeMap<u32, Frame>,
    last_released: Option<u32>,
    pub late: u64,
    pub released: u64,
}

impl JitterBuffer {
    pub fn new(cfg: JitterConfig, now: Instant) -> Self {
        Self {
            cfg,
            t0: now,
            transit: VecDeque::with_capacity(BASELINE_WINDOW),
            last_transit: None,
            jitter_us: 0.0,
            delay: cfg.min_delay,
            floor: Duration::ZERO,
            queue: BTreeMap::new(),
            last_released: None,
            late: 0,
            released: 0,
        }
    }

    /// The delay frames are held for, beyond the path baseline.
    pub fn delay(&self) -> Duration {
        self.delay.max(self.floor)
    }

    /// Smoothed variation in arrival time (RFC 3550).
    pub fn jitter(&self) -> Duration {
        Duration::from_micros(self.jitter_us as u64)
    }

    /// Never play with less delay than this. Used to keep audio and video together.
    pub fn set_floor(&mut self, floor: Duration) {
        self.floor = floor.min(self.cfg.max_delay);
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn push(&mut self, f: Frame, arrival: Instant) {
        if let Some(last) = self.last_released {
            if f.seq.wrapping_sub(last) >= (1 << 31) || f.seq == last {
                self.late += 1;
                return;
            }
        }
        let arrived = arrival.saturating_duration_since(self.t0).as_micros() as i64;
        let transit = arrived - f.pts_us as i64;
        if let Some(prev) = self.last_transit {
            let d = (transit - prev).unsigned_abs() as f64;
            self.jitter_us += (d - self.jitter_us) / 16.0;
        }
        self.last_transit = Some(transit);
        if self.transit.len() == BASELINE_WINDOW {
            self.transit.pop_front();
        }
        self.transit.push_back(transit);

        let want = Duration::from_micros((self.cfg.safety * self.jitter_us) as u64)
            .clamp(self.cfg.min_delay, self.cfg.max_delay);
        self.delay = if want > self.delay {
            want
        } else {
            self.delay.saturating_sub(SHRINK).max(want)
        };
        self.queue.insert(f.seq, f);
    }

    fn baseline(&self) -> i64 {
        self.transit.iter().copied().min().unwrap_or(0)
    }

    /// When frame `f` should be played.
    pub fn due(&self, f: &Frame) -> Instant {
        let at = self.baseline() + f.pts_us as i64 + self.delay().as_micros() as i64;
        self.t0 + Duration::from_micros(at.max(0) as u64)
    }

    /// Frames whose time has come, in order.
    pub fn pop_due(&mut self, now: Instant) -> Vec<Frame> {
        let mut out = Vec::new();
        while let Some((&seq, f)) = self.queue.iter().next() {
            if self.due(f) > now {
                break;
            }
            let f = self.queue.remove(&seq).expect("just seen");
            self.last_released = Some(seq);
            self.released += 1;
            out.push(f);
        }
        out
    }

    /// The earliest moment `pop_due` will have something, for a timer.
    pub fn next_due(&self) -> Option<Instant> {
        self.queue.values().next().map(|f| self.due(f))
    }
}

/// Make every buffer wait as long as the slowest, so audio and video that were
/// captured together are played together.
pub fn align(buffers: &mut [&mut JitterBuffer]) {
    let d = buffers.iter().map(|b| b.delay()).max().unwrap_or_default();
    for b in buffers.iter_mut() {
        b.set_floor(d);
    }
}
