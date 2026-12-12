//! Time sources. Wall time is used to *accept* a policy; once accepted the
//! lease is bounded by a boot-time clock (includes suspend) so a wall-clock
//! change cannot extend it.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn wall_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Seconds on CLOCK_BOOTTIME (monotonic, counts suspend).
#[cfg(target_os = "linux")]
pub fn boottime_secs() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    let r = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    if r == 0 {
        ts.tv_sec as u64
    } else {
        0
    }
}

/// Non-Linux fallback (offline tooling only; the enforcing daemon is Linux-only):
/// seconds since this process first asked.
#[cfg(not(target_os = "linux"))]
pub fn boottime_secs() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

/// An accepted lease: remaining validity measured on the boot-time clock.
#[derive(Debug, Clone, Copy)]
pub struct Lease {
    deadline_boot: u64,
}

impl Lease {
    /// Start a lease that ends `expires_at` (unix secs), judged at wall time `now`.
    pub fn new(expires_at: u64, now: u64) -> Self {
        Self {
            deadline_boot: boottime_secs() + expires_at.saturating_sub(now),
        }
    }

    pub fn remaining(&self) -> u64 {
        self.deadline_boot.saturating_sub(boottime_secs())
    }

    pub fn expired(&self) -> bool {
        self.remaining() == 0
    }

    /// Test hook: a lease with an explicit remaining time.
    pub fn with_remaining(secs: u64) -> Self {
        Self {
            deadline_boot: boottime_secs() + secs,
        }
    }
}
