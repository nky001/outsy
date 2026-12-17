//! How much the encoder may send.
//!
//! Loss tells a sender it is already too late; a queue growing is the earlier
//! sign. This controller watches the round-trip time against the lowest it has
//! seen, plus how long its own packets wait to be sent, and backs off while the
//! delay is still small. Between decreases it raises the rate gently, never
//! beyond what the transport estimates the path can carry plus a probe margin.

use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub struct RateConfig {
    pub min_bps: u64,
    pub max_bps: u64,
    pub start_bps: u64,
}

/// One reading of the path.
#[derive(Clone, Copy, Debug, Default)]
pub struct Signal {
    pub rtt: Duration,
    /// How long the last datagram waited in the sender before going out.
    pub send_queue_age: Duration,
    /// Cumulative counters; the controller works on the difference between calls.
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub capacity_bps: Option<u64>,
    /// What the receiver reported over the last period: frames lost / received.
    pub receiver_lost_frames: u32,
    pub receiver_frames: u32,
}

const PERIOD: Duration = Duration::from_millis(100);
const HOLD: Duration = Duration::from_millis(400);
const BASE_RTT_LIFE: Duration = Duration::from_secs(10);
/// A queue this long is acted on at once.
const QUEUE_PANIC: Duration = Duration::from_millis(250);
const CEILING_LIFE: Duration = Duration::from_secs(20);

pub struct RateController {
    cfg: RateConfig,
    rate: f64,
    last: Option<Instant>,
    hold_until: Option<Instant>,
    base_rtt: Option<(Duration, Instant)>,
    /// Where the last queue-driven cut happened, and when. Near it the rate
    /// climbs slowly: that is where the link was found to be full.
    ceiling: Option<(f64, Instant)>,
    loss_streak: u8,
    queue_streak: u8,
    prev_sent: u64,
    prev_lost: u64,
    pub decreases: u64,
    /// Why the last decrease happened, for diagnostics.
    pub cuts: Cuts,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cuts {
    pub heavy_loss: u64,
    pub queue: u64,
}

impl RateController {
    pub fn new(cfg: RateConfig) -> Self {
        let start = cfg.start_bps.clamp(cfg.min_bps, cfg.max_bps);
        Self {
            cfg,
            rate: start as f64,
            last: None,
            hold_until: None,
            base_rtt: None,
            ceiling: None,
            loss_streak: 0,
            queue_streak: 0,
            prev_sent: 0,
            prev_lost: 0,
            decreases: 0,
            cuts: Cuts::default(),
        }
    }

    pub fn target_bps(&self) -> u64 {
        self.rate as u64
    }

    /// Feed a reading; returns the new target. Cheap to call often: it acts at
    /// most every 100 ms.
    pub fn update(&mut self, now: Instant, s: &Signal) -> u64 {
        if self
            .last
            .is_some_and(|l| now.saturating_duration_since(l) < PERIOD)
        {
            return self.target_bps();
        }
        let dt = self
            .last
            .map(|l| now.saturating_duration_since(l).as_secs_f64())
            .unwrap_or(PERIOD.as_secs_f64());
        self.last = Some(now);

        if s.rtt > Duration::ZERO {
            match self.base_rtt {
                Some((b, at))
                    if s.rtt >= b && now.saturating_duration_since(at) < BASE_RTT_LIFE => {}
                _ => self.base_rtt = Some((s.rtt, now)),
            }
        }
        let base = self.base_rtt.map(|b| b.0).unwrap_or(s.rtt);
        let queuing = s.rtt.saturating_sub(base) + s.send_queue_age;
        let sent = s.sent_packets.saturating_sub(self.prev_sent);
        let lost = s.lost_packets.saturating_sub(self.prev_lost);
        self.prev_sent = s.sent_packets;
        self.prev_lost = s.lost_packets;
        let loss = if sent > 20 {
            lost as f64 / sent as f64
        } else {
            0.0
        };
        let queue_limit = Duration::from_millis(20).max(base / 4);
        let holding = self.hold_until.is_some_and(|h| now < h);
        // Random loss is not congestion (wireless, a long route): it asks for
        // more parity, which the caller does, not for a lower rate. Loss this
        // high for two readings in a row is a link that is dropping our
        // packets for being too many.
        self.loss_streak = if loss > 0.10 { self.loss_streak + 1 } else { 0 };
        // One reading over the limit is usually our own large frame draining
        // (a key frame is several times the average); a queue that is still
        // there a tenth of a second later is the network's.
        self.queue_streak = if queuing > queue_limit {
            self.queue_streak.saturating_add(1)
        } else {
            0
        };
        if self.loss_streak >= 2 {
            self.cuts.heavy_loss += 1;
            self.cut(now, 0.8);
        } else if self.queue_streak >= 2 || queuing > QUEUE_PANIC {
            if !holding {
                self.cuts.queue += 1;
                self.ceiling = Some((self.rate, now));
                self.cut(now, 0.85);
            }
        } else if !holding {
            let near = self.ceiling.is_some_and(|(c, at)| {
                now.saturating_duration_since(at) < CEILING_LIFE && self.rate > 0.85 * c
            });
            let gain = if near { 0.01 } else { 0.08 };
            let mut up = self.rate * gain * dt / 0.1;
            up = up.max(if near { 5_000.0 } else { 20_000.0 } * dt / 0.1);
            let mut next = self.rate + up;
            if let Some(c) = s.capacity_bps {
                let cap = (c as f64 * 1.25).max(self.cfg.min_bps as f64);
                next = next.min(cap.max(self.rate));
            }
            self.rate = next.clamp(self.cfg.min_bps as f64, self.cfg.max_bps as f64);
        }
        self.target_bps()
    }

    fn cut(&mut self, now: Instant, by: f64) {
        self.rate = (self.rate * by).max(self.cfg.min_bps as f64);
        self.hold_until = Some(now + HOLD);
        self.decreases += 1;
    }
}

/// Packets per parity packet for the loss being seen: more protection when the
/// path is lossy, none when it is clean (a clean path pays no overhead).
pub fn fec_group_for(loss: f64) -> u8 {
    match loss {
        l if l < 0.002 => 0,
        l if l < 0.01 => 12,
        l if l < 0.03 => 8,
        l if l < 0.08 => 5,
        _ => 3,
    }
}
