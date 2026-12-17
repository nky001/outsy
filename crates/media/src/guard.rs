//! Refuse a click whose target changed while it was on the way.
//!
//! The user clicks what they see, which is the screen as it was one trip ago.
//! If a list has reordered or a dialog has appeared since, delivering the click
//! faithfully does the wrong thing. Each button event carries the number of the
//! video frame on screen when it was made; the desktop side records what has
//! changed, and asks before injecting a press.
//!
//! This compares regions, not meaning. Something that changed harmlessly under
//! the pointer (a highlight) also refuses the click, and something that changed
//! meaning without changing a pixel does not. Ask at the moment of injection,
//! on the same thread that records damage, or a change can slip in between.

use std::collections::VecDeque;

/// Frames of history: about four seconds at 60 per second.
const HISTORY: usize = 256;
/// Damaged regions kept per frame before they are merged into one.
const MAX_RECTS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    fn near(&self, x: i32, y: i32, margin: u32) -> bool {
        let (x, y, m) = (i64::from(x), i64::from(y), i64::from(margin));
        x >= i64::from(self.x) - m
            && x < i64::from(self.x) + i64::from(self.w) + m
            && y >= i64::from(self.y) - m
            && y < i64::from(self.y) + i64::from(self.h) + m
    }

    fn union(self, o: Rect) -> Rect {
        let x = self.x.min(o.x);
        let y = self.y.min(o.y);
        let far = |a: i32, al: u32, b: i32, bl: u32, start: i32| {
            let end = (i64::from(a) + i64::from(al)).max(i64::from(b) + i64::from(bl));
            u32::try_from(end - i64::from(start)).unwrap_or(u32::MAX)
        };
        Rect {
            x,
            y,
            w: far(self.x, self.w, o.x, o.w, x),
            h: far(self.y, self.h, o.y, o.h, y),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// What the user saw at that point is still there.
    Unchanged,
    /// It changed since the frame they were looking at.
    Changed,
    /// The frame is too old, or was never sent: nothing can be said. Treat a
    /// consequential action as changed.
    Unknown,
}

#[derive(Default)]
pub struct ScreenGuard {
    frames: VecDeque<(u32, Vec<Rect>)>,
    /// Changed, but not yet in any frame sent.
    pending: Vec<Rect>,
}

fn add(rects: &mut Vec<Rect>, r: Rect) {
    if rects.len() < MAX_RECTS {
        rects.push(r);
    } else if let Some(all) = rects.drain(..).reduce(Rect::union) {
        rects.push(all.union(r));
    }
}

impl ScreenGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// The screen changed here.
    pub fn damaged(&mut self, r: Rect) {
        add(&mut self.pending, r);
    }

    /// Frame `seq` (as returned by [`crate::MediaPeer::send`]) shows every
    /// change so far. Do not call this for a frame that failed to send.
    pub fn frame_sent(&mut self, seq: u32) {
        if self.frames.len() == HISTORY {
            self.frames.pop_front();
        }
        self.frames
            .push_back((seq, std::mem::take(&mut self.pending)));
    }

    /// Whether the point `x, y`, within `margin` pixels, is as it was in the
    /// frame the user saw.
    pub fn check(&self, seen: u32, x: i32, y: i32, margin: u32) -> Verdict {
        let Some(at) = self.frames.iter().position(|(s, _)| *s == seen) else {
            return Verdict::Unknown;
        };
        let changed = self
            .frames
            .iter()
            .skip(at + 1)
            .flat_map(|(_, r)| r)
            .chain(&self.pending)
            .any(|r| r.near(x, y, margin));
        if changed {
            Verdict::Changed
        } else {
            Verdict::Unchanged
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: i32) -> Rect {
        Rect {
            x: 0,
            y: n * 20,
            w: 400,
            h: 20,
        }
    }

    #[test]
    fn a_click_on_a_row_that_moved_is_refused() {
        let mut g = ScreenGuard::new();
        g.damaged(row(1));
        g.frame_sent(10); // the user sees this one
        assert_eq!(g.check(10, 100, 30, 2), Verdict::Unchanged);
        g.damaged(row(1)); // the list reorders, not yet sent
        assert_eq!(g.check(10, 100, 30, 2), Verdict::Changed);
        g.frame_sent(11);
        assert_eq!(g.check(10, 100, 30, 2), Verdict::Changed);
        // having seen the new list, the same click is fine
        assert_eq!(g.check(11, 100, 30, 2), Verdict::Unchanged);
    }

    #[test]
    fn changes_elsewhere_do_not_matter_and_old_frames_are_unknown() {
        let mut g = ScreenGuard::new();
        g.frame_sent(0);
        for seq in 1..HISTORY as u32 {
            g.damaged(row(10)); // an animation far from the target
            g.frame_sent(seq);
        }
        assert_eq!(g.check(0, 100, 30, 8), Verdict::Unchanged);
        g.frame_sent(HISTORY as u32);
        assert_eq!(g.check(0, 100, 30, 8), Verdict::Unknown);
        assert_eq!(g.check(9999, 100, 30, 8), Verdict::Unknown);
    }

    #[test]
    fn too_many_regions_merge_without_losing_any() {
        let mut g = ScreenGuard::new();
        g.frame_sent(0);
        for n in 0..100 {
            g.damaged(row(n));
        }
        for n in [0, 31, 32, 99] {
            assert_eq!(g.check(0, 5, n * 20 + 5, 0), Verdict::Changed, "{n}");
        }
        assert_eq!(g.check(0, 5, 100 * 20 + 5, 0), Verdict::Unchanged);
    }
}
