//! Keyboard, mouse and scroll events that survive loss without waiting for it.
//!
//! A reliable stream recovers a lost keystroke only after it notices the loss,
//! and everything typed meanwhile waits behind it. Plain datagrams can lose a
//! key release and leave the key stuck. Here every packet carries all events
//! the receiver has not yet acknowledged, so the next packet repairs the last
//! one. Input is tiny, so the repetition costs little.
//!
//! The absolute pointer position is different: only the newest matters. It is
//! sent beside the events and applied only when every event before it has been.
//! Gamepad sticks and triggers are the same: only where they are now matters,
//! and zero is where they rest.
//!
//! If the link goes quiet while a key or button is held or a stick is pushed, the receiver releases
//! it: a stalled or revoked connection must not leave the remote machine typing.
//!
//! These are state machines with no I/O; [`crate::MediaPeer`] drives them.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

/// Events waiting for an acknowledgement. Beyond this the link is gone, and
/// the caller is told so rather than having events silently discarded.
pub const MAX_QUEUED: usize = 1024;
/// Largest input packet; fits any path.
const MAX_PACKET: usize = 1000;
const VERSION: u8 = 1;
const HAS_POINTER: u8 = 1;
const HAS_AXES: u8 = 2;
/// Stick and trigger axes in use at once: four pads of sixteen.
pub const MAX_AXES: usize = 64;
/// How long the receiver keeps keys held without hearing from the sender.
pub const HOLD_TIMEOUT: Duration = Duration::from_secs(1);
/// How often the sender speaks while something is held.
const KEEPALIVE: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputEvent {
    /// `code` is whatever the two ends agree on, for example a USB HID usage.
    Key {
        code: u32,
        down: bool,
    },
    Button {
        button: u8,
        down: bool,
        x: i32,
        y: i32,
        /// Sequence number of the video frame on screen when this happened,
        /// for [`crate::ScreenGuard`]. Releases made up by the receiver
        /// carry zero: never refuse a release.
        seen: u32,
    },
    Scroll {
        dx: i16,
        dy: i16,
    },
    /// Relative pointer motion, as games use it. None of it may be lost.
    Motion {
        dx: i16,
        dy: i16,
    },
    /// Where the pointer is now. Produced by the receiver from
    /// [`InputSender::pointer`]; only the newest position is delivered.
    Pointer {
        x: i32,
        y: i32,
    },
    /// Where a gamepad stick or trigger is now, set with
    /// [`InputSender::axis`]. Pad buttons are [`InputEvent::Key`]s.
    Axis {
        pad: u8,
        axis: u8,
        value: i16,
    },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InputError {
    #[error("too many input events are waiting for the other side")]
    Full,
    #[error("positions are set with `pointer` or `axis`, not queued as events")]
    NotQueueable,
}

fn put_event(b: &mut BytesMut, e: InputEvent) {
    match e {
        InputEvent::Key { code, down } => {
            b.put_u8(1);
            b.put_u32(code);
            b.put_u8(down.into());
        }
        InputEvent::Button {
            button,
            down,
            x,
            y,
            seen,
        } => {
            b.put_u8(2);
            b.put_u8(button);
            b.put_u8(down.into());
            b.put_i32(x);
            b.put_i32(y);
            b.put_u32(seen);
        }
        InputEvent::Scroll { dx, dy } => {
            b.put_u8(3);
            b.put_i16(dx);
            b.put_i16(dy);
        }
        InputEvent::Motion { dx, dy } => {
            b.put_u8(4);
            b.put_i16(dx);
            b.put_i16(dy);
        }
        // Never queued: see `InputSender::push`.
        InputEvent::Pointer { .. } | InputEvent::Axis { .. } => {}
    }
}

fn get_event(b: &mut &[u8]) -> Option<InputEvent> {
    let tag = b.try_get_u8().ok()?;
    Some(match tag {
        1 => InputEvent::Key {
            code: b.try_get_u32().ok()?,
            down: b.try_get_u8().ok()? != 0,
        },
        2 => InputEvent::Button {
            button: b.try_get_u8().ok()?,
            down: b.try_get_u8().ok()? != 0,
            x: b.try_get_i32().ok()?,
            y: b.try_get_i32().ok()?,
            seen: b.try_get_u32().ok()?,
        },
        3 => InputEvent::Scroll {
            dx: b.try_get_i16().ok()?,
            dy: b.try_get_i16().ok()?,
        },
        4 => InputEvent::Motion {
            dx: b.try_get_i16().ok()?,
            dy: b.try_get_i16().ok()?,
        },
        _ => return None,
    })
}

/// What is held down: keys, buttons and pushed axes.
#[derive(Default)]
struct Held {
    keys: BTreeSet<u32>,
    buttons: BTreeSet<u8>,
    at: (i32, i32),
    /// Axes away from rest.
    axes: BTreeMap<(u8, u8), i16>,
}

impl Held {
    fn apply(&mut self, e: InputEvent) {
        match e {
            InputEvent::Key { code, down: true } => {
                self.keys.insert(code);
            }
            InputEvent::Key { code, down: false } => {
                self.keys.remove(&code);
            }
            InputEvent::Button {
                button, down, x, y, ..
            } => {
                self.at = (x, y);
                if down {
                    self.buttons.insert(button);
                } else {
                    self.buttons.remove(&button);
                }
            }
            InputEvent::Pointer { x, y } => self.at = (x, y),
            InputEvent::Axis {
                pad,
                axis,
                value: 0,
            } => {
                self.axes.remove(&(pad, axis));
            }
            InputEvent::Axis { pad, axis, value } => {
                self.axes.insert((pad, axis), value);
            }
            InputEvent::Scroll { .. } | InputEvent::Motion { .. } => {}
        }
    }

    fn any(&self) -> bool {
        !self.keys.is_empty() || !self.buttons.is_empty() || !self.axes.is_empty()
    }
}

#[derive(Default)]
pub struct InputSender {
    /// Unacknowledged events; the front one has number `acked + 1`.
    queue: VecDeque<InputEvent>,
    acked: u32,
    pointer: Option<(i32, i32)>,
    pointer_seq: u32,
    pointer_acked: u32,
    /// Every axis ever set, at rest or not.
    axes: BTreeMap<(u8, u8), i16>,
    axes_seq: u32,
    axes_acked: u32,
    held: Held,
    dirty: bool,
    last_sent: Option<Instant>,
    /// Sends since the last useful acknowledgement, to back off a dead link.
    unanswered: u32,
}

impl InputSender {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, e: InputEvent) -> Result<(), InputError> {
        if matches!(e, InputEvent::Pointer { .. } | InputEvent::Axis { .. }) {
            return Err(InputError::NotQueueable);
        }
        if self.queue.len() >= MAX_QUEUED {
            return Err(InputError::Full);
        }
        self.queue.push_back(e);
        self.held.apply(e);
        self.dirty = true;
        Ok(())
    }

    /// Move the absolute pointer. Replaces any position not yet delivered.
    pub fn pointer(&mut self, x: i32, y: i32) {
        self.pointer = Some((x, y));
        self.pointer_seq = self.pointer_seq.wrapping_add(1);
        self.dirty = true;
    }

    /// Set a gamepad axis. Zero is rest. Only the newest value is delivered.
    pub fn axis(&mut self, pad: u8, axis: u8, value: i16) -> Result<(), InputError> {
        match self.axes.get(&(pad, axis)) {
            Some(&v) if v == value => return Ok(()),
            None if self.axes.len() >= MAX_AXES => return Err(InputError::Full),
            _ => {}
        }
        self.axes.insert((pad, axis), value);
        self.held.apply(InputEvent::Axis { pad, axis, value });
        self.axes_seq = self.axes_seq.wrapping_add(1);
        self.dirty = true;
        Ok(())
    }

    fn axes_pending(&self) -> bool {
        self.axes_acked != self.axes_seq
    }

    fn pointer_pending(&self) -> bool {
        self.pointer.is_some() && self.pointer_acked != self.pointer_seq
    }

    /// How long to wait for an acknowledgement before repeating.
    fn resend_after(&self, rtt: Duration) -> Duration {
        let base = (rtt / 4).clamp(Duration::from_millis(8), Duration::from_millis(50));
        base * (1 << self.unanswered.saturating_sub(8).min(2))
    }

    /// The next moment `poll` may have something to send, if any.
    pub fn deadline(&self, now: Instant, rtt: Duration) -> Option<Instant> {
        if self.dirty {
            return Some(now);
        }
        let wait = if !self.queue.is_empty() || self.pointer_pending() || self.axes_pending() {
            self.resend_after(rtt)
        } else if self.held.any() {
            KEEPALIVE
        } else {
            return None;
        };
        Some(self.last_sent.map_or(now, |t| t + wait))
    }

    /// The packet to send now, if one is due.
    pub fn poll(&mut self, now: Instant, rtt: Duration) -> Option<Bytes> {
        if self.deadline(now, rtt)? > now {
            return None;
        }
        self.dirty = false;
        self.last_sent = Some(now);
        self.unanswered = self.unanswered.saturating_add(1);

        // All of them while any is pushed, so each keepalive restores them.
        let axes = self.axes_pending() || !self.held.axes.is_empty();
        let axes_len = if axes { 5 + 4 * self.axes.len() } else { 0 };
        let mut events = BytesMut::new();
        let mut count = 0u8;
        for &e in self.queue.iter().take(usize::from(u8::MAX)) {
            if events.len() + axes_len + 32 > MAX_PACKET {
                break;
            }
            put_event(&mut events, e);
            count += 1;
        }
        let mut b = BytesMut::with_capacity(events.len() + 32);
        b.put_u8(VERSION);
        let pointer = self.pointer.filter(|_| self.pointer_pending());
        b.put_u8(if pointer.is_some() { HAS_POINTER } else { 0 } | if axes { HAS_AXES } else { 0 });
        if let Some((x, y)) = pointer {
            b.put_u32(self.pointer_seq);
            // The number of the last event that happened before this position.
            b.put_u32(self.acked.wrapping_add(self.queue.len() as u32));
            b.put_i32(x);
            b.put_i32(y);
        }
        if axes {
            b.put_u32(self.axes_seq);
            b.put_u8(self.axes.len() as u8);
            for (&(pad, axis), &value) in &self.axes {
                b.put_u8(pad);
                b.put_u8(axis);
                b.put_i16(value);
            }
        }
        b.put_u32(self.acked.wrapping_add(1));
        b.put_u8(count);
        b.put_slice(&events);
        Some(b.freeze())
    }

    pub fn on_ack(&mut self, packet: &[u8]) {
        let mut p = packet;
        let (Ok(VERSION), Ok(seq), Ok(pointer), Ok(axes)) = (
            p.try_get_u8(),
            p.try_get_u32(),
            p.try_get_u32(),
            p.try_get_u32(),
        ) else {
            return;
        };
        let n = seq.wrapping_sub(self.acked) as usize;
        // Older or impossible acknowledgements are ignored.
        if n > 0 && n <= self.queue.len() {
            self.queue.drain(..n);
            self.acked = seq;
            self.unanswered = 0;
        }
        if pointer == self.pointer_seq {
            self.pointer_acked = pointer;
            self.unanswered = 0;
        }
        if axes == self.axes_seq {
            self.axes_acked = axes;
            self.unanswered = 0;
        }
    }
}

#[derive(Default)]
pub struct InputReceiver {
    delivered: u32,
    pointer_seq: u32,
    axes_seq: u32,
    held: Held,
    heard: Option<Instant>,
}

impl InputReceiver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one packet. Returns the new events, in order and each once, and the
    /// acknowledgement to send back. At most `room` events are taken; the rest
    /// stay unacknowledged and come again.
    pub fn on_packet(
        &mut self,
        packet: &[u8],
        now: Instant,
        room: usize,
    ) -> Option<(Vec<InputEvent>, Bytes)> {
        let mut p = packet;
        if p.try_get_u8().ok()? != VERSION {
            return None;
        }
        let flags = p.try_get_u8().ok()?;
        let pointer = if flags & HAS_POINTER != 0 {
            Some((
                p.try_get_u32().ok()?,
                p.try_get_u32().ok()?,
                p.try_get_i32().ok()?,
                p.try_get_i32().ok()?,
            ))
        } else {
            None
        };
        let mut axes = Vec::new();
        let mut axes_seq = None;
        if flags & HAS_AXES != 0 {
            axes_seq = Some(p.try_get_u32().ok()?);
            let n = usize::from(p.try_get_u8().ok()?);
            if n > MAX_AXES {
                return None;
            }
            for _ in 0..n {
                axes.push((
                    p.try_get_u8().ok()?,
                    p.try_get_u8().ok()?,
                    p.try_get_i16().ok()?,
                ));
            }
        }
        let first = p.try_get_u32().ok()?;
        let count = p.try_get_u8().ok()?;
        // Parse everything before changing anything: half a packet is no packet.
        let mut events = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            events.push(get_event(&mut p)?);
        }
        self.heard = Some(now);

        let mut out = Vec::new();
        for (i, e) in events.into_iter().enumerate() {
            if first.wrapping_add(i as u32) == self.delivered.wrapping_add(1) && out.len() < room {
                self.delivered = self.delivered.wrapping_add(1);
                self.held.apply(e);
                out.push(e);
            }
        }
        if let Some((seq, after, x, y)) = pointer {
            let newer = seq.wrapping_sub(self.pointer_seq).wrapping_sub(1) < (1 << 31) - 1;
            // Not before the events it follows, and not after later ones.
            if newer && after == self.delivered && out.len() < room {
                self.pointer_seq = seq;
                let e = InputEvent::Pointer { x, y };
                self.held.apply(e);
                out.push(e);
            }
        }
        // The same state again is welcome: it restores axes that were put to
        // rest while the sender was silent.
        if let Some(seq) = axes_seq.filter(|s| s.wrapping_sub(self.axes_seq) < 1 << 31) {
            let changed: Vec<_> = axes
                .into_iter()
                .filter(|&(pad, axis, value)| {
                    let now = self.held.axes.get(&(pad, axis)).copied().unwrap_or(0);
                    now != value && (value == 0 || now != 0 || self.held.axes.len() < MAX_AXES)
                })
                .collect();
            if changed.len() <= room.saturating_sub(out.len()) {
                self.axes_seq = seq;
                for (pad, axis, value) in changed {
                    let e = InputEvent::Axis { pad, axis, value };
                    self.held.apply(e);
                    out.push(e);
                }
            }
        }
        let mut ack = BytesMut::with_capacity(13);
        ack.put_u8(VERSION);
        ack.put_u32(self.delivered);
        ack.put_u32(self.pointer_seq);
        ack.put_u32(self.axes_seq);
        Some((out, ack.freeze()))
    }

    /// Releases for everything held, once the sender has been silent too long.
    pub fn expire(&mut self, now: Instant) -> Vec<InputEvent> {
        match self.heard {
            Some(t) if now.saturating_duration_since(t) >= HOLD_TIMEOUT => self.release_all(),
            _ => Vec::new(),
        }
    }

    /// Releases for everything held: call when the connection ends.
    pub fn release_all(&mut self) -> Vec<InputEvent> {
        let (x, y) = self.held.at;
        let keys = std::mem::take(&mut self.held.keys);
        let buttons = std::mem::take(&mut self.held.buttons);
        let axes = std::mem::take(&mut self.held.axes);
        keys.into_iter()
            .map(|code| InputEvent::Key { code, down: false })
            .chain(buttons.into_iter().map(|button| InputEvent::Button {
                button,
                down: false,
                x,
                y,
                seen: 0,
            }))
            .chain(axes.into_keys().map(|(pad, axis)| InputEvent::Axis {
                pad,
                axis,
                value: 0,
            }))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }
    }

    fn key(code: u32, down: bool) -> InputEvent {
        InputEvent::Key { code, down }
    }

    /// Packets in flight, each with the millisecond it arrives.
    type Wire = Vec<(u64, Bytes)>;

    const RTT: Duration = Duration::from_millis(40);

    /// A path with 20 ms each way that loses, doubles and reorders packets.
    /// Returns what arrived and the longest any event took.
    fn run(loss: u64, seed: u64) -> (Vec<InputEvent>, Vec<InputEvent>, Duration) {
        let t0 = Instant::now();
        let mut rng = Rng(seed);
        let (mut tx, mut rx) = (InputSender::new(), InputReceiver::new());
        let (mut there, mut back) = (Wire::new(), Wire::new());
        let (mut sent, mut got) = (Vec::new(), Vec::new());
        let mut pushed_at = Vec::new();
        let mut worst = Duration::ZERO;
        let mut events = 0;
        for ms in 0..20_000u64 {
            let now = t0 + Duration::from_millis(ms);
            if ms.is_multiple_of(7) && ms < 10_000 {
                let e = key(rng.next() as u32 % 50, rng.next().is_multiple_of(2));
                tx.push(e).unwrap();
                sent.push(e);
                pushed_at.push(ms);
                tx.pointer(ms as i32, 1);
            }
            let carry = |q: &mut Wire, p: Bytes, rng: &mut Rng| {
                for _ in 0..if rng.next().is_multiple_of(20) { 2 } else { 1 } {
                    if rng.next() % 100 >= loss {
                        q.push((ms + 20 + rng.next() % 10, p.clone()));
                    }
                }
            };
            if let Some(p) = tx.poll(now, RTT) {
                carry(&mut there, p, &mut rng);
            }
            let due: Vec<_> = there.iter().filter(|(t, _)| *t <= ms).cloned().collect();
            there.retain(|(t, _)| *t > ms);
            for (_, p) in due {
                let (out, ack) = rx.on_packet(&p, now, usize::MAX).unwrap();
                for e in out {
                    if !matches!(e, InputEvent::Pointer { .. }) {
                        worst = worst.max(Duration::from_millis(ms - pushed_at[events]));
                        events += 1;
                    }
                    got.push(e);
                }
                carry(&mut back, ack, &mut rng);
            }
            back.retain(|(t, p)| {
                if *t <= ms {
                    tx.on_ack(p);
                }
                *t > ms
            });
        }
        (sent, got, worst)
    }

    #[test]
    fn every_event_arrives_once_and_in_order_through_heavy_loss() {
        for seed in 0..20 {
            let (sent, got, _) = run(30, seed);
            let events: Vec<_> = got
                .iter()
                .copied()
                .filter(|e| !matches!(e, InputEvent::Pointer { .. }))
                .collect();
            // Keys still held at the end stay held: the keepalive keeps them.
            assert_eq!(events, sent, "seed {seed}");
            let last = got.iter().rev().find_map(|e| match e {
                InputEvent::Pointer { x, .. } => Some(*x),
                _ => None,
            });
            assert_eq!(last, Some(9_996), "seed {seed}");
        }
    }

    #[test]
    fn loss_costs_milliseconds_not_round_trips() {
        let (_, _, clean) = run(0, 1);
        assert!(clean <= Duration::from_millis(30), "{clean:?}");
        // One way is up to 30 ms; a retransmission timer would add an RTT or
        // more for every loss in a row.
        let (_, _, lossy) = run(5, 1);
        assert!(lossy <= Duration::from_millis(60), "{lossy:?}");
    }

    #[test]
    fn a_silent_sender_has_its_keys_released() {
        let t0 = Instant::now();
        let (mut tx, mut rx) = (InputSender::new(), InputReceiver::new());
        tx.push(key(30, true)).unwrap();
        tx.push(InputEvent::Button {
            button: 1,
            down: true,
            x: 4,
            y: 5,
            seen: 9,
        })
        .unwrap();
        let p = tx.poll(t0, RTT).unwrap();
        // The frame number travels with the click.
        let got = rx.on_packet(&p, t0, usize::MAX).unwrap().0;
        assert!(
            matches!(got[1], InputEvent::Button { seen: 9, .. }),
            "{got:?}"
        );
        assert!(rx.expire(t0 + Duration::from_millis(900)).is_empty());
        assert_eq!(
            rx.expire(t0 + HOLD_TIMEOUT),
            vec![
                key(30, false),
                InputEvent::Button {
                    button: 1,
                    down: false,
                    x: 4,
                    y: 5,
                    seen: 0
                }
            ]
        );
        assert!(rx.expire(t0 + HOLD_TIMEOUT * 2).is_empty());
    }

    #[test]
    fn an_idle_sender_is_silent_and_a_holding_one_is_not() {
        let t0 = Instant::now();
        let (mut tx, mut rx) = (InputSender::new(), InputReceiver::new());
        assert!(tx.poll(t0, RTT).is_none());
        tx.push(key(1, true)).unwrap();
        let p = tx.poll(t0, RTT).unwrap();
        tx.on_ack(&rx.on_packet(&p, t0, usize::MAX).unwrap().1);
        assert!(tx.poll(t0 + KEEPALIVE, RTT).is_some());
        tx.push(key(1, false)).unwrap();
        let p = tx.poll(t0 + KEEPALIVE, RTT).unwrap();
        tx.on_ack(&rx.on_packet(&p, t0, usize::MAX).unwrap().1);
        assert_eq!(tx.deadline(t0, RTT), None);
    }

    #[test]
    fn what_does_not_fit_comes_again_and_the_queue_is_bounded() {
        let t0 = Instant::now();
        let (mut tx, mut rx) = (InputSender::new(), InputReceiver::new());
        for i in 0..MAX_QUEUED as u32 {
            tx.push(key(i, true)).unwrap();
        }
        assert_eq!(tx.push(key(0, false)), Err(InputError::Full));
        let p = tx.poll(t0, RTT).unwrap();
        assert!(p.len() <= MAX_PACKET);
        let (out, ack) = rx.on_packet(&p, t0, 2).unwrap();
        assert_eq!(out, vec![key(0, true), key(1, true)]);
        tx.on_ack(&ack);
        let p = tx.poll(t0 + Duration::from_secs(1), RTT).unwrap();
        assert_eq!(rx.on_packet(&p, t0, 1).unwrap().0, vec![key(2, true)]);
    }

    #[test]
    fn a_stick_converges_and_never_stays_pushed_by_itself() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let (mut tx, mut rx) = (InputSender::new(), InputReceiver::new());
        let axis = |value| InputEvent::Axis {
            pad: 0,
            axis: 1,
            value,
        };
        tx.axis(0, 1, 500).unwrap();
        let _lost = tx.poll(t0, RTT).unwrap();
        tx.axis(0, 1, 900).unwrap();
        let p = tx.poll(at(1), RTT).unwrap();
        let (got, ack) = rx.on_packet(&p, at(1), 8).unwrap();
        assert_eq!(got, vec![axis(900)]);
        tx.on_ack(&ack);
        // Silence puts it to rest; the sender returning pushes it again.
        assert_eq!(rx.expire(at(1) + HOLD_TIMEOUT), vec![axis(0)]);
        let p = tx.poll(at(2000), RTT).unwrap();
        assert_eq!(rx.on_packet(&p, at(2000), 8).unwrap().0, vec![axis(900)]);
        // Let go: delivered, then nothing more to say.
        tx.axis(0, 1, 0).unwrap();
        let p = tx.poll(at(2001), RTT).unwrap();
        let (got, ack) = rx.on_packet(&p, at(2001), 8).unwrap();
        assert_eq!(got, vec![axis(0)]);
        tx.on_ack(&ack);
        assert_eq!(tx.deadline(at(2001), RTT), None);
    }

    #[test]
    fn hostile_bytes_change_nothing_and_never_panic() {
        let now = Instant::now();
        let mut rng = Rng(3);
        let (mut tx, mut rx) = (InputSender::new(), InputReceiver::new());
        for _ in 0..20_000 {
            let p: Vec<u8> = (0..rng.next() % 40).map(|_| rng.next() as u8).collect();
            let _ = rx.on_packet(&p, now, 16);
            tx.on_ack(&p);
        }
    }
}
