//! Which picture to encode for the bitrate on offer.
//!
//! The rate controller says how many bits may be sent; this decides what to
//! spend them on. Screen sharing needs sharp text and tolerates few frames per
//! second; a camera or a game needs smooth motion and tolerates a softer
//! picture. Switching is deliberately sticky: moving down is immediate (the
//! network is already struggling), moving up waits until the headroom has
//! lasted, so the picture does not flicker between sizes.

use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tier {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    /// Lowest bitrate at which this tier looks acceptable.
    pub min_bps: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content {
    /// Text, slides, a desktop: keep it sharp, drop frames first.
    Detail,
    /// Camera, game, video: keep it moving, drop resolution first.
    Motion,
}

/// Tiers from the lowest to the highest quality.
pub fn tiers(content: Content) -> Vec<Tier> {
    let t = |width, height, fps, min_bps| Tier {
        width,
        height,
        fps,
        min_bps,
    };
    match content {
        Content::Detail => vec![
            t(1920, 1080, 5, 400_000),
            t(1920, 1080, 15, 1_200_000),
            t(1920, 1080, 30, 2_500_000),
            t(2560, 1440, 30, 5_000_000),
            t(2560, 1440, 60, 9_000_000),
        ],
        Content::Motion => vec![
            t(640, 360, 30, 250_000),
            t(960, 540, 30, 700_000),
            t(1280, 720, 30, 1_500_000),
            t(1280, 720, 60, 3_000_000),
            t(1920, 1080, 60, 6_000_000),
        ],
    }
}

/// Headroom required before moving up: the new tier's minimum plus this much.
const UP_MARGIN: f64 = 1.25;
/// How long the headroom must last.
const UP_AFTER: Duration = Duration::from_secs(3);

pub struct Ladder {
    tiers: Vec<Tier>,
    at: usize,
    above_since: Option<Instant>,
}

impl Ladder {
    pub fn new(content: Content) -> Self {
        Self::with_tiers(tiers(content))
    }

    /// `tiers` must be ordered from lowest to highest and not empty.
    pub fn with_tiers(tiers: Vec<Tier>) -> Self {
        assert!(!tiers.is_empty(), "a ladder needs at least one tier");
        assert!(
            tiers.windows(2).all(|w| w[0].min_bps < w[1].min_bps),
            "tiers must be ordered by bitrate"
        );
        Self {
            tiers,
            at: 0,
            above_since: None,
        }
    }

    pub fn current(&self) -> Tier {
        self.tiers[self.at]
    }

    /// Feed the controller's latest target; returns the tier to encode.
    pub fn update(&mut self, now: Instant, target_bps: u64) -> Tier {
        // Down: as far as needed, at once.
        while self.at > 0 && target_bps < self.tiers[self.at].min_bps {
            self.at -= 1;
            self.above_since = None;
        }
        // Up: one step, after the headroom has held.
        if let Some(next) = self.tiers.get(self.at + 1) {
            if target_bps as f64 >= next.min_bps as f64 * UP_MARGIN {
                let since = *self.above_since.get_or_insert(now);
                if now.saturating_duration_since(since) >= UP_AFTER {
                    self.at += 1;
                    self.above_since = None;
                }
            } else {
                self.above_since = None;
            }
        }
        self.current()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_drops_at_once_and_rises_slowly() {
        let t0 = Instant::now();
        let mut l = Ladder::new(Content::Motion);
        let mut now = t0;
        for _ in 0..200 {
            now += Duration::from_millis(100);
            l.update(now, 8_000_000);
        }
        assert_eq!(l.current(), *tiers(Content::Motion).last().unwrap());
        // the network collapses: straight to what fits
        let t = l.update(now, 800_000);
        assert_eq!(t.height, 540);
        // a brief recovery does not move it up
        now += Duration::from_secs(1);
        assert_eq!(l.update(now, 5_000_000).height, 540);
        now += Duration::from_secs(1);
        l.update(now, 300_000);
        now += Duration::from_secs(2);
        assert!(l.update(now, 300_000).height <= 540);
    }

    #[test]
    fn it_climbs_one_step_after_the_headroom_holds() {
        let t0 = Instant::now();
        let mut l = Ladder::new(Content::Motion);
        let before = l.current();
        assert_eq!(l.update(t0, 1_000_000), before);
        assert_eq!(l.update(t0 + Duration::from_secs(2), 1_000_000), before);
        let up = l.update(t0 + Duration::from_secs(4), 1_000_000);
        assert!(up.min_bps > before.min_bps);
        // only one step at a time, even with plenty of headroom
        assert_eq!(l.update(t0 + Duration::from_secs(4), 50_000_000), up);
    }

    #[test]
    fn screen_sharing_keeps_the_resolution_and_loses_frames_first() {
        let mut l = Ladder::new(Content::Detail);
        let t = l.update(Instant::now(), 500_000);
        assert_eq!((t.width, t.height), (1920, 1080));
        assert!(t.fps <= 5);
    }

    #[test]
    #[should_panic(expected = "ordered")]
    fn unordered_tiers_are_refused() {
        let t = |m| Tier {
            width: 1,
            height: 1,
            fps: 1,
            min_bps: m,
        };
        Ladder::with_tiers(vec![t(5), t(2)]);
    }
}
