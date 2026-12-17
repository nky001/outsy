use super::*;
use std::collections::VecDeque;

/// A bottleneck link in virtual time: packets leave one after another at `rate`
/// bytes per second, then take the rest of `base_rtt` to be acknowledged. The
/// queue is whatever the sender puts in flight beyond what the link carries.
struct Sim {
    t0: Instant,
    now: f64,
    free_at: f64,
    inflight: VecDeque<(f64, f64, u64)>,
    inflight_bytes: u64,
    /// (time acknowledged, round-trip time, bytes)
    acks: Vec<(f64, f64, u64)>,
    loss: f64,
    owed: f64,
}

impl Sim {
    fn new() -> Self {
        Self {
            t0: Instant::now(),
            now: 0.0,
            free_at: 0.0,
            inflight: VecDeque::new(),
            inflight_bytes: 0,
            acks: Vec::new(),
            loss: 0.0,
            owed: 0.0,
        }
    }

    fn at(&self, s: f64) -> Instant {
        self.t0 + Duration::from_secs_f64(s)
    }

    fn run(&mut self, c: &mut LowLatencyController, secs: f64, rate: f64, base_rtt: f64) {
        let end = self.now + secs;
        while self.now < end {
            while let Some(&(ack_t, sent_t, bytes)) = self.inflight.front() {
                if ack_t > self.now {
                    break;
                }
                self.inflight.pop_front();
                self.inflight_bytes -= bytes;
                self.owed += self.loss;
                if self.owed >= 1.0 {
                    self.owed -= 1.0;
                    c.on_congestion_event(self.at(ack_t), self.at(sent_t), false, bytes);
                } else {
                    c.observe(self.at(ack_t), self.at(sent_t), bytes, false);
                    self.acks.push((ack_t, ack_t - sent_t, bytes));
                }
            }
            while self.inflight_bytes + PKT <= c.window() {
                let dep = self.now.max(self.free_at) + PKT as f64 / rate;
                self.free_at = dep;
                self.inflight.push_back((dep + base_rtt, self.now, PKT));
                self.inflight_bytes += PKT;
            }
            self.now += 0.0005;
        }
    }

    /// Delivered bytes per second and the 95th percentile of queueing delay
    /// (round trip minus `base_rtt`) over the last `secs`.
    fn last(&self, secs: f64, base_rtt: f64) -> (f64, f64) {
        let from = self.now - secs;
        let mut bytes = 0u64;
        let mut q: Vec<f64> = Vec::new();
        for &(t, rtt, b) in &self.acks {
            if t >= from {
                bytes += b;
                q.push((rtt - base_rtt).max(0.0));
            }
        }
        q.sort_by(|a, b| a.total_cmp(b));
        let p95 = q.get(q.len() * 95 / 100).copied().unwrap_or(f64::NAN);
        (bytes as f64 / secs, p95)
    }
}

fn mbit(m: f64) -> f64 {
    m * 1e6 / 8.0
}

#[test]
fn holds_the_queue_short_at_every_speed() {
    // (link Mbit/s, base round trip ms)
    for (m, rtt_ms) in [
        (1.0, 200.0),
        (5.0, 100.0),
        (20.0, 40.0),
        (100.0, 20.0),
        (500.0, 10.0),
    ] {
        let rate = mbit(m);
        let base = rtt_ms / 1000.0;
        let mut s = Sim::new();
        let mut c = LowLatencyController::new(s.t0);
        s.run(&mut c, 30.0, rate, base);
        let (got, q95) = s.last(10.0, base);
        eprintln!(
            "{m:>5} Mbit/s {rtt_ms:>4} ms: {:.0}% of the link, queue p95 {:.1} ms",
            100.0 * got / rate,
            q95 * 1000.0
        );
        assert!(
            got > 0.85 * rate,
            "{m} Mbit/s: only {:.0}%",
            100.0 * got / rate
        );
        let allowed = (0.3 * base).max(0.025);
        assert!(
            q95 < allowed,
            "{m} Mbit/s: queue p95 {:.1} ms",
            q95 * 1000.0
        );
    }
}

#[test]
fn finds_a_faster_path() {
    let mut s = Sim::new();
    let mut c = LowLatencyController::new(s.t0);
    s.run(&mut c, 15.0, mbit(5.0), 0.05);
    s.run(&mut c, 15.0, mbit(40.0), 0.05);
    let (got, q95) = s.last(5.0, 0.05);
    assert!(
        got > 0.8 * mbit(40.0),
        "{:.0}% of the new rate",
        100.0 * got / mbit(40.0)
    );
    assert!(q95 < 0.03, "queue p95 {q95}");
}

#[test]
fn drains_the_queue_when_the_path_gets_slower() {
    let mut s = Sim::new();
    let mut c = LowLatencyController::new(s.t0);
    s.run(&mut c, 15.0, mbit(40.0), 0.05);
    s.run(&mut c, 20.0, mbit(5.0), 0.05);
    let (got, q95) = s.last(5.0, 0.05);
    assert!(got > 0.8 * mbit(5.0), "{:.0}%", 100.0 * got / mbit(5.0));
    assert!(q95 < 0.05, "queue p95 {q95}");
}

#[test]
fn a_much_longer_path_is_relearned_not_mistaken_for_congestion() {
    let mut s = Sim::new();
    let mut c = LowLatencyController::new(s.t0);
    s.run(&mut c, 15.0, mbit(20.0), 0.02);
    // The route changes: six times the delay, same link.
    s.run(&mut c, 30.0, mbit(20.0), 0.12);
    let (got, q95) = s.last(5.0, 0.12);
    assert!(
        got > 0.8 * mbit(20.0),
        "{:.0}% after the change",
        100.0 * got / mbit(20.0)
    );
    assert!(q95 < 0.05, "queue p95 {q95}");
}

#[test]
fn a_shorter_path_is_found_too() {
    let mut s = Sim::new();
    let mut c = LowLatencyController::new(s.t0);
    s.run(&mut c, 15.0, mbit(20.0), 0.12);
    s.run(&mut c, 25.0, mbit(20.0), 0.02);
    let (got, q95) = s.last(5.0, 0.02);
    assert!(got > 0.8 * mbit(20.0), "{:.0}%", 100.0 * got / mbit(20.0));
    assert!(q95 < 0.02, "queue p95 {q95}");
}

#[test]
fn ordinary_random_loss_is_not_congestion() {
    let mut s = Sim::new();
    s.loss = 0.01;
    let mut c = LowLatencyController::new(s.t0);
    s.run(&mut c, 30.0, mbit(20.0), 0.04);
    let (got, _) = s.last(10.0, 0.04);
    assert!(
        got > 0.8 * mbit(20.0) * 0.99,
        "{:.0}%",
        100.0 * got / mbit(20.0)
    );
}

#[test]
fn heavy_loss_backs_off() {
    let mut s = Sim::new();
    let mut c = LowLatencyController::new(s.t0);
    s.run(&mut c, 15.0, mbit(20.0), 0.04);
    let before = c.window();
    s.loss = 0.3;
    s.run(&mut c, 3.0, mbit(20.0), 0.04);
    assert!(c.window() < before, "{} vs {before}", c.window());
}

#[test]
fn an_outage_never_strands_the_connection() {
    let mut s = Sim::new();
    let mut c = LowLatencyController::new(s.t0);
    s.run(&mut c, 10.0, mbit(10.0), 0.04);
    c.on_congestion_event(s.at(s.now), s.at(s.now - 1.0), true, 1 << 20);
    assert_eq!(c.window(), MIN_WINDOW);
    s.run(&mut c, 20.0, mbit(10.0), 0.04);
    let (got, _) = s.last(5.0, 0.04);
    assert!(got > 0.8 * mbit(10.0), "{:.0}%", 100.0 * got / mbit(10.0));
}

#[test]
fn an_idle_sender_does_not_teach_it_a_slow_path() {
    let t = Instant::now();
    let mut c = LowLatencyController::new(t);
    let mut now = t;
    for _ in 0..200 {
        let sent = now;
        now += Duration::from_millis(20);
        c.observe(now, sent, 10 * PKT, false);
    }
    let busy = c.best_rate();
    for _ in 0..200 {
        let sent = now;
        now += Duration::from_millis(20);
        c.observe(now, sent, PKT, true);
    }
    assert!(c.best_rate() >= busy * 0.999, "{} vs {busy}", c.best_rate());
}
