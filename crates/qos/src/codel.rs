//! CoDel (RFC 8289) for one queue. It watches how long packets wait, not how
//! many there are, so it keeps a standing queue short at any link speed.

use std::time::{Duration, Instant};

/// Waiting time that is acceptable indefinitely.
pub const TARGET: Duration = Duration::from_millis(5);
/// How long the wait must stay above the target before dropping starts.
pub const INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Default)]
pub(crate) struct Codel {
    first_above: Option<Instant>,
    drop_next: Option<Instant>,
    count: u32,
    last_count: u32,
    dropping: bool,
}

impl Codel {
    fn control_law(t: Instant, count: u32) -> Instant {
        t + INTERVAL.div_f64(f64::from(count.max(1)).sqrt())
    }

    fn above_target(&mut self, sojourn: Duration, now: Instant, backlog_is_small: bool) -> bool {
        if sojourn < TARGET || backlog_is_small {
            self.first_above = None;
            return false;
        }
        match self.first_above {
            None => {
                self.first_above = Some(now + INTERVAL);
                false
            }
            Some(t) => now >= t,
        }
    }

    /// Decide whether the packet at the head, which has waited `sojourn`, is
    /// dropped. Called repeatedly while it returns true.
    pub(crate) fn should_drop(
        &mut self,
        sojourn: Duration,
        now: Instant,
        backlog_is_small: bool,
    ) -> bool {
        let ok_to_drop = self.above_target(sojourn, now, backlog_is_small);
        if self.dropping {
            if !ok_to_drop {
                self.dropping = false;
                return false;
            }
            if self.drop_next.is_some_and(|t| now >= t) {
                self.count += 1;
                self.drop_next = Some(Self::control_law(self.drop_next.unwrap_or(now), self.count));
                return true;
            }
            return false;
        }
        if ok_to_drop {
            self.dropping = true;
            // Resume near the previous drop rate if we were dropping recently.
            let recent = self
                .drop_next
                .is_some_and(|t| now.saturating_duration_since(t) < INTERVAL * 16);
            self.count = if recent && self.count > 2 && self.count - self.last_count > 1 {
                self.count - self.last_count
            } else {
                1
            };
            self.last_count = self.count;
            self.drop_next = Some(Self::control_law(now, self.count));
            return true;
        }
        false
    }
}
