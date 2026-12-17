//! Congestion control for applications that care about waiting time.
//!
//! The tunnel controller (`cc`) is built so an inner TCP connection keeps its
//! own pace, and it tolerates a standing queue of about one round trip. That is
//! the wrong trade for a video call or a remote desktop, so sessions made with
//! the SDK use this one, which holds the queue to a few milliseconds:
//!
//! * The window follows the bandwidth-delay product: the best delivery rate of
//!   the last rounds times the *unloaded* path delay. Nothing sits in a queue
//!   unless the window exceeds that.
//! * Every eighth round the window is larger, to find out whether the path got
//!   faster, and the next round smaller, to drain what that built. The change
//!   is at most a quarter of the product and at most about 10 ms of data, so
//!   probing never costs more than that in waiting time. While probing keeps
//!   finding more, it repeats every round: a path that got ten times faster
//!   is found in a few round trips, not minutes.
//! * A filter remembers the smallest delay seen. When that has not been
//!   refreshed for ten seconds the window shrinks for a moment, so the queue
//!   empties and the true path delay is measured again. Without this a
//!   controller that always keeps a queue never learns how long the path is.
//! * A path that suddenly takes much longer is recognised and relearned,
//!   instead of being read as congestion.
//! * Random loss is not congestion; heavy loss (over one packet in ten) is.

use quinn::congestion::{Controller, ControllerFactory};
use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

const PKT: u64 = 1400;
/// Never below this, so a bad measurement cannot strand the connection.
const MIN_WINDOW: u64 = 6 * PKT;
const INITIAL: u64 = 32 * PKT;
const CEILING: u64 = 16 << 20;
const ROUNDS: usize = 10;
const MIN_ROUND: Duration = Duration::from_millis(5);
const DELAY_EXPIRY: Duration = Duration::from_secs(10);
const PROBE_RTT_FOR: Duration = Duration::from_millis(200);
const GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
/// Extra window on top of the product, for acknowledgements that arrive in bunches.
const SLACK: u64 = 2 * PKT;
/// Seconds of data kept above the product so the link never starves.
const HEADROOM: f64 = 0.004;
/// Longest queue a probe may add, in seconds of data.
const PROBE_QUEUE: f64 = 0.010;
/// Probing continues while a probe round beats the estimate by this factor.
const GROWING: f64 = 1.2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Doubling every round until the rate stops growing.
    Startup,
    /// One round at the product, to empty what startup built.
    Drain,
    Steady,
    /// Window held small to measure the unloaded delay.
    ProbeDelay {
        until: Instant,
    },
}

#[derive(Clone, Debug)]
pub struct LowLatencyController {
    window: u64,
    phase: Phase,
    gain_at: usize,
    rates: [f64; ROUNDS],
    next_rate: usize,
    round_start: Instant,
    acked: u64,
    lost: u64,
    full_rate: f64,
    flat_rounds: u8,
    min_rtt: Duration,
    min_rtt_at: Instant,
    round_min_rtt: Duration,
    slow_rounds: u8,
}

impl LowLatencyController {
    pub fn new(now: Instant) -> Self {
        Self {
            window: INITIAL,
            phase: Phase::Startup,
            gain_at: 0,
            rates: [0.0; ROUNDS],
            next_rate: 0,
            round_start: now,
            acked: 0,
            lost: 0,
            full_rate: 0.0,
            flat_rounds: 0,
            min_rtt: Duration::MAX,
            min_rtt_at: now,
            round_min_rtt: Duration::MAX,
            slow_rounds: 0,
        }
    }

    fn best_rate(&self) -> f64 {
        self.rates.iter().copied().fold(0.0, f64::max)
    }

    fn product(&self) -> f64 {
        if self.min_rtt == Duration::MAX {
            return INITIAL as f64;
        }
        self.best_rate() * self.min_rtt.as_secs_f64()
    }

    /// The window for the current step of the probing cycle.
    fn cycle_window(&self) -> f64 {
        let p = self.product();
        let g = GAINS[self.gain_at];
        if g == 1.0 {
            return p;
        }
        let extra = (0.25 * p).min((PROBE_QUEUE * self.best_rate()).max(2.0 * PKT as f64));
        if g > 1.0 {
            p + extra
        } else {
            p - extra
        }
    }

    fn set(&mut self, bytes: f64) {
        // A window of exactly the product ratchets the estimate down: the
        // measured rate is a little below the link whenever the round trip is a
        // little above the minimum, and each round then lowers the next window.
        // A few milliseconds of headroom keeps the link saturated, so the
        // measurement stays true. It is also the standing queue, so it is small.
        let headroom = (HEADROOM * self.best_rate()).min(0.125 * self.product());
        self.window = (bytes as u64 + SLACK + headroom as u64).clamp(MIN_WINDOW, CEILING);
    }

    fn observe(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool) {
        let rtt = now.saturating_duration_since(sent);
        if rtt < self.min_rtt {
            self.min_rtt = rtt;
            self.min_rtt_at = now;
        }
        self.round_min_rtt = self.round_min_rtt.min(rtt);
        self.acked += bytes;

        if let Phase::ProbeDelay { until } = self.phase {
            if now >= until {
                // Whatever the smallest delay was while the queue was empty is
                // the path delay now, even if it is larger than before.
                if self.round_min_rtt != Duration::MAX {
                    self.min_rtt = self.round_min_rtt;
                }
                self.min_rtt_at = now;
                self.phase = Phase::Steady;
                self.new_round(now);
                let p = self.product();
                self.set(p);
            }
            return;
        }
        let took = now.saturating_duration_since(self.round_start);
        let round_len = self.min_rtt.max(MIN_ROUND);
        if sent < self.round_start || took < round_len {
            return;
        }
        self.end_round(now, took.as_secs_f64(), app_limited);
        self.new_round(now);
    }

    fn new_round(&mut self, now: Instant) {
        self.round_start = now;
        self.acked = 0;
        self.lost = 0;
        self.round_min_rtt = Duration::MAX;
    }

    fn end_round(&mut self, now: Instant, secs: f64, app_limited: bool) {
        let rate = self.acked as f64 / secs;
        if self.lost * 10 > self.acked + self.lost {
            self.rates = [0.0; ROUNDS];
            self.rates[0] = rate;
            self.next_rate = 1;
            let p = self.product();
            self.set(0.9 * p);
            return;
        }
        let before = self.best_rate();
        // With nothing to send the rate says how busy we were, not how fast the
        // path is. It may raise the estimate, never lower it.
        if !app_limited || rate > self.best_rate() {
            self.rates[self.next_rate] = rate;
            self.next_rate = (self.next_rate + 1) % ROUNDS;
        }

        // A path that became much longer looks like a queue. A queue cannot be
        // there when the window is at the product, so if it persists, relearn.
        let steady = matches!(self.phase, Phase::Steady) && GAINS[self.gain_at] <= 1.0;
        if steady
            && self.round_min_rtt != Duration::MAX
            && self.round_min_rtt > self.min_rtt * 3 / 2 + Duration::from_millis(10)
        {
            self.slow_rounds += 1;
            if self.slow_rounds >= 3 {
                // A longer path and a slower link look the same while the
                // window stays put. Only a small window tells them apart: the
                // queue of a slow link drains, the delay of a long path stays.
                // Wait long enough for the queue we can see to leave.
                let seen = self.round_min_rtt;
                self.slow_rounds = 0;
                self.new_round(now);
                self.window = MIN_WINDOW;
                self.phase = Phase::ProbeDelay {
                    until: now + PROBE_RTT_FOR.max(2 * seen),
                };
                return;
            }
        } else if steady {
            self.slow_rounds = 0;
        }

        match self.phase {
            Phase::Startup => {
                let best = self.best_rate();
                if best >= self.full_rate * 1.25 {
                    self.full_rate = best;
                    self.flat_rounds = 0;
                } else {
                    self.flat_rounds += 1;
                }
                if self.flat_rounds >= 3 {
                    self.phase = Phase::Drain;
                    let p = self.product();
                    self.set(p);
                } else {
                    let p = 2.0 * self.product();
                    self.set(p.max(self.window as f64));
                }
            }
            Phase::Drain => {
                self.phase = Phase::Steady;
                self.gain_at = 2;
                let p = self.product();
                self.set(p);
            }
            Phase::Steady => {
                if now.saturating_duration_since(self.min_rtt_at) > DELAY_EXPIRY {
                    self.phase = Phase::ProbeDelay {
                        until: now + PROBE_RTT_FOR.max(self.min_rtt),
                    };
                    self.window = MIN_WINDOW;
                    return;
                }
                let was_probing = GAINS[self.gain_at] > 1.0;
                if !(was_probing && rate > before * GROWING) {
                    self.gain_at = (self.gain_at + 1) % GAINS.len();
                }
                let w = self.cycle_window();
                self.set(w);
            }
            Phase::ProbeDelay { .. } => {}
        }
    }
}

impl Controller for LowLatencyController {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        _rtt: &quinn_proto::RttEstimator,
    ) {
        self.observe(now, sent, bytes, app_limited);
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.lost += lost_bytes;
        if is_persistent_congestion {
            self.rates = [0.0; ROUNDS];
            self.window = MIN_WINDOW;
            self.phase = Phase::Startup;
            self.full_rate = 0.0;
            self.flat_rounds = 0;
        }
    }

    fn on_mtu_update(&mut self, _new_mtu: u16) {}

    fn window(&self) -> u64 {
        self.window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Debug, Default)]
pub struct LowLatencyConfig;

impl ControllerFactory for LowLatencyConfig {
    fn build(self: Arc<Self>, now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
        Box::new(LowLatencyController::new(now))
    }
}

#[cfg(test)]
mod tests;
