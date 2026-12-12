//! Congestion control for a tunnel.
//!
//! The packets we carry are mostly TCP, which already runs its own congestion
//! control. A second loss-driven controller underneath multiplies every loss,
//! and quinn's experimental BBR was measured to lock itself at a few hundred
//! kbit/s after a change of path delay. This controller therefore:
//!
//! * sizes the window from what the path actually delivers (twice the
//!   bandwidth-delay product), so it bounds what is in flight and the queue;
//! * never goes below a fixed floor, so a bad measurement cannot strand it;
//! * ignores ordinary random loss and leaves it to the inner connections;
//! * drops to the delivered rate when a round loses more than one packet in
//!   ten, so UDP without congestion control cannot overrun a link for long.

use quinn::congestion::{Controller, ControllerFactory};
use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

const FLOOR: u64 = 128 << 10;
const INITIAL: u64 = 256 << 10;
const CEILING: u64 = 16 << 20;
/// Rounds whose best delivery rate is remembered.
const ROUNDS: usize = 10;
/// Shortest round; below this the rate is mostly acknowledgement timing noise.
const MIN_ROUND: Duration = Duration::from_millis(10);
/// The smallest delay seen in this period (or the one before) counts as the
/// path delay. Old values are forgotten so a move to a longer path is learned.
const DELAY_PERIOD: Duration = Duration::from_secs(10);
/// Never keep more than this much sending time in flight, whatever the delay
/// looks like, so a slow link cannot build a queue that feeds on itself.
const MAX_IN_FLIGHT_SECS: f64 = 0.6;

#[derive(Clone, Debug)]
pub struct TunnelController {
    window: u64,
    rates: [f64; ROUNDS],
    next_rate: usize,
    round_start: Instant,
    acked: u64,
    lost: u64,
    delay: Duration,
    delay_prev: Duration,
    delay_since: Instant,
    round_delay: Duration,
}

impl TunnelController {
    pub fn new(now: Instant) -> Self {
        Self {
            window: INITIAL,
            rates: [0.0; ROUNDS],
            next_rate: 0,
            round_start: now,
            acked: 0,
            lost: 0,
            delay: Duration::MAX,
            delay_prev: Duration::MAX,
            delay_since: now,
            round_delay: Duration::MAX,
        }
    }

    fn best_rate(&self) -> f64 {
        self.rates.iter().copied().fold(0.0, f64::max)
    }

    fn path_delay(&self) -> Duration {
        self.delay.min(self.delay_prev)
    }

    fn observe(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool) {
        let rtt = now.saturating_duration_since(sent);
        if now.saturating_duration_since(self.delay_since) > DELAY_PERIOD {
            self.delay_prev = self.delay;
            self.delay = Duration::MAX;
            self.delay_since = now;
        }
        self.delay = self.delay.min(rtt);
        self.round_delay = self.round_delay.min(rtt);
        self.acked += bytes;

        // A round ends when a packet sent after it began is acknowledged.
        let took = now.saturating_duration_since(self.round_start);
        if sent < self.round_start || took < MIN_ROUND {
            return;
        }
        // At the floor we put too little in flight to have caused a much longer
        // delay ourselves: the path changed, so learn it now and not seconds later.
        if self.window == FLOOR && self.round_delay > self.path_delay() * 2 {
            self.delay = self.round_delay;
            self.delay_prev = Duration::MAX;
            self.delay_since = now;
        }
        self.end_round(took.as_secs_f64(), app_limited);
        self.round_start = now;
        self.acked = 0;
        self.lost = 0;
        self.round_delay = Duration::MAX;
    }

    fn end_round(&mut self, secs: f64, app_limited: bool) {
        let rate = self.acked as f64 / secs;
        let delay = self.path_delay().as_secs_f64();
        if self.lost * 10 > self.acked + self.lost {
            self.rates = [0.0; ROUNDS];
            self.set_window(0.9 * rate * delay);
            return;
        }
        // With nothing to send the rate says how busy we were, not how fast the
        // path is. It may still raise the estimate, never lower it.
        if !app_limited || rate > self.best_rate() {
            self.rates[self.next_rate] = rate;
            self.next_rate = (self.next_rate + 1) % ROUNDS;
        }
        self.set_window(self.best_rate() * (2.0 * delay).min(MAX_IN_FLIGHT_SECS));
    }

    fn set_window(&mut self, bytes: f64) {
        self.window = (bytes as u64).clamp(FLOOR, CEILING);
    }
}

impl Controller for TunnelController {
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
            self.window = FLOOR;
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
pub struct TunnelConfig;

impl ControllerFactory for TunnelConfig {
    fn build(self: Arc<Self>, now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
        Box::new(TunnelController::new(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PKT: u64 = 1400;

    /// Ideal path: delivers up to `rate` bytes/s with `rtt`, dropping `loss`
    /// of the packets. Returns the bytes delivered per second.
    fn run(
        c: &mut TunnelController,
        t: &mut Instant,
        rate: f64,
        rtt: Duration,
        loss: f64,
        secs: f64,
    ) -> f64 {
        let end = *t + Duration::from_secs_f64(secs);
        let (mut total, mut owed) = (0u64, 0.0);
        let begin = *t;
        while *t < end {
            // One round trip: send a window, limited by the link.
            let cap = (rate * rtt.as_secs_f64()) as u64;
            let n = (c.window().min(cap) / PKT).max(1);
            for i in 0..n {
                let sent = *t + rtt.mul_f64(i as f64 / n as f64);
                owed += loss;
                if owed >= 1.0 {
                    owed -= 1.0;
                    c.on_congestion_event(sent + rtt, sent, false, PKT);
                } else {
                    total += PKT;
                    c.observe(sent + rtt, sent, PKT, false);
                }
            }
            *t += rtt;
        }
        total as f64 / (*t - begin).as_secs_f64()
    }

    #[test]
    fn fills_a_long_path_and_bounds_the_queue() {
        let mut t = Instant::now();
        let mut c = TunnelController::new(t);
        let rtt = Duration::from_millis(50);
        let rate = 25e6; // 200 Mbit/s
        run(&mut c, &mut t, rate, rtt, 0.0, 2.0);
        let got = run(&mut c, &mut t, rate, rtt, 0.0, 2.0);
        assert!(got > 0.9 * rate, "{got}");
        let bdp = rate * rtt.as_secs_f64();
        assert!((c.window() as f64) < 2.5 * bdp, "{} vs {bdp}", c.window());
    }

    #[test]
    fn random_loss_does_not_shrink_the_window() {
        let mut t = Instant::now();
        let mut c = TunnelController::new(t);
        let rtt = Duration::from_millis(50);
        run(&mut c, &mut t, 25e6, rtt, 0.01, 3.0);
        assert!(run(&mut c, &mut t, 25e6, rtt, 0.01, 2.0) > 0.9 * 25e6);
    }

    #[test]
    fn heavy_loss_backs_off() {
        let mut t = Instant::now();
        let mut c = TunnelController::new(t);
        let rtt = Duration::from_millis(50);
        run(&mut c, &mut t, 25e6, rtt, 0.0, 2.0);
        let before = c.window();
        run(&mut c, &mut t, 25e6, rtt, 0.3, 1.0);
        assert!(c.window() < before / 2, "{} vs {before}", c.window());
    }

    #[test]
    fn recovers_when_the_path_changes_delay() {
        let mut t = Instant::now();
        let mut c = TunnelController::new(t);
        run(&mut c, &mut t, 25e6, Duration::from_millis(1), 0.0, 3.0);
        run(&mut c, &mut t, 25e6, Duration::from_millis(80), 0.0, 2.0);
        let got = run(&mut c, &mut t, 25e6, Duration::from_millis(80), 0.0, 2.0);
        assert!(got > 0.9 * 25e6, "{got}");
        run(&mut c, &mut t, 25e6, Duration::from_millis(1), 0.0, 1.0);
        assert!(c.window() >= FLOOR);
    }

    #[test]
    fn an_outage_never_goes_below_the_floor() {
        let now = Instant::now();
        let mut c = TunnelController::new(now);
        c.on_congestion_event(now, now, true, 1 << 20);
        assert_eq!(c.window(), FLOOR);
        c.observe(now + Duration::from_secs(20), now, 10, true);
        assert!(c.window() >= FLOOR);
    }
}
