//! Per-source-address token buckets, bounded in memory.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// Above this many tracked addresses the table is reset rather than grown.
const MAX_TRACKED: usize = 16_384;

pub struct Limiter {
    per_sec: f64,
    burst: f64,
    seen: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl Limiter {
    pub fn new(per_sec: f64, burst: f64) -> Self {
        Self {
            per_sec,
            burst,
            seen: Mutex::new(HashMap::new()),
        }
    }

    fn take(&self, ip: IpAddr, cost: f64, now: Instant) -> bool {
        let mut m = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= MAX_TRACKED && !m.contains_key(&ip) {
            m.clear();
        }
        let e = m.entry(ip).or_insert((self.burst, now));
        let idle = now.saturating_duration_since(e.1).as_secs_f64();
        e.0 = (e.0 + idle * self.per_sec).min(self.burst);
        e.1 = now;
        if e.0 >= 1.0 {
            e.0 -= cost;
            true
        } else {
            false
        }
    }

    /// Spend one token; false when the address has none left.
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.take(ip, 1.0, Instant::now())
    }

    /// Whether a token is left, without spending it.
    pub fn open(&self, ip: IpAddr) -> bool {
        self.take(ip, 0.0, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn one_address_runs_out_and_refills_while_others_are_unaffected() {
        let l = Limiter::new(1.0, 2.0);
        let (a, b): (IpAddr, IpAddr) = ([10, 0, 0, 1].into(), [10, 0, 0, 2].into());
        let t = Instant::now();
        assert!(l.take(a, 1.0, t));
        assert!(l.take(a, 1.0, t));
        assert!(!l.take(a, 1.0, t));
        assert!(l.take(b, 1.0, t));
        assert!(l.take(a, 1.0, t + Duration::from_secs(1)));
    }

    #[test]
    fn memory_is_bounded() {
        let l = Limiter::new(1.0, 1.0);
        for i in 0..(MAX_TRACKED as u32 * 2) {
            l.allow(std::net::Ipv4Addr::from(i).into());
        }
        assert!(l.seen.lock().unwrap().len() <= MAX_TRACKED);
    }
}
