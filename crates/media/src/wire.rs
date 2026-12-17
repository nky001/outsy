//! Packet layout. Every media packet is one datagram; a frame is split into
//! data packets of equal size (the last may be shorter) with an XOR parity
//! packet after every `group` of them, so one lost packet per group is rebuilt
//! at the receiver without waiting a round trip.

use bytes::{BufMut, Bytes, BytesMut};

pub const HEADER: usize = 24;
/// A frame larger than this is refused rather than buffered.
pub const MAX_FRAME: usize = 8 << 20;
pub const MAX_FRAGMENTS: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Audio = 0,
    Video = 1,
    Data = 2,
}

impl Kind {
    fn from_bits(b: u8) -> Option<Kind> {
        match b {
            0 => Some(Kind::Audio),
            1 => Some(Kind::Video),
            2 => Some(Kind::Data),
            _ => None,
        }
    }
}

/// One unit the application encodes and decodes: an audio packet, a video
/// frame, a data message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: Kind,
    pub seq: u32,
    /// Capture time in microseconds on the sender's clock. Only differences matter.
    pub pts_us: u64,
    /// A frame the decoder can start from.
    pub key: bool,
    pub data: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub key: bool,
    pub parity: bool,
    pub seq: u32,
    pub pts_us: u64,
    pub total: u32,
    pub index: u16,
    pub count: u16,
    pub group: u8,
    pub chunk: u16,
}

impl Header {
    pub fn encode(&self, payload: &[u8]) -> Bytes {
        let mut b = BytesMut::with_capacity(HEADER + payload.len());
        b.put_u8(self.kind as u8 | u8::from(self.key) << 2 | u8::from(self.parity) << 3);
        b.put_u32(self.seq);
        b.put_u64(self.pts_us);
        b.put_u32(self.total);
        b.put_u16(self.index);
        b.put_u16(self.count);
        b.put_u8(self.group);
        b.put_u16(self.chunk);
        b.put_slice(payload);
        b.freeze()
    }

    /// Parse and validate. Returns the header and the payload. Everything a
    /// hostile sender controls is checked here, so later code can index freely.
    pub fn decode(p: &[u8]) -> Option<(Header, &[u8])> {
        if p.len() < HEADER {
            return None;
        }
        let f = p[0];
        if f & 0xf0 != 0 {
            return None;
        }
        let h = Header {
            kind: Kind::from_bits(f & 3)?,
            key: f & 4 != 0,
            parity: f & 8 != 0,
            seq: u32::from_be_bytes(p[1..5].try_into().ok()?),
            pts_us: u64::from_be_bytes(p[5..13].try_into().ok()?),
            total: u32::from_be_bytes(p[13..17].try_into().ok()?),
            index: u16::from_be_bytes(p[17..19].try_into().ok()?),
            count: u16::from_be_bytes(p[19..21].try_into().ok()?),
            group: p[21],
            chunk: u16::from_be_bytes(p[22..24].try_into().ok()?),
        };
        let payload = &p[HEADER..];
        let (total, chunk, count) = (h.total as usize, h.chunk as usize, h.count as usize);
        if total > MAX_FRAME || chunk == 0 || count == 0 || count > MAX_FRAGMENTS {
            return None;
        }
        if count != total.div_ceil(chunk).max(1) {
            return None;
        }
        if h.parity {
            let groups = if h.group == 0 {
                0
            } else {
                count.div_ceil(usize::from(h.group))
            };
            if usize::from(h.index) >= groups || payload.len() != chunk {
                return None;
            }
        } else {
            if usize::from(h.index) >= count
                || payload.len() != frag_len(total, chunk, count, h.index.into())
            {
                return None;
            }
        }
        Some((h, payload))
    }
}

/// Length of data fragment `i` of a frame.
pub fn frag_len(total: usize, chunk: usize, count: usize, i: usize) -> usize {
    if i + 1 < count {
        chunk
    } else {
        total - (count - 1) * chunk
    }
}

/// Split a frame into datagrams no larger than `max_packet`. `group` is the
/// number of data packets protected by one parity packet; 0 turns it off.
pub fn packetize(f: &Frame, max_packet: usize, group: u8) -> Vec<Bytes> {
    let chunk = max_packet
        .saturating_sub(HEADER)
        .clamp(1, u16::MAX as usize);
    let total = f.data.len();
    let count = total.div_ceil(chunk).max(1);
    assert!(
        total <= MAX_FRAME && count <= MAX_FRAGMENTS,
        "frame too large"
    );
    let base = Header {
        kind: f.kind,
        key: f.key,
        parity: false,
        seq: f.seq,
        pts_us: f.pts_us,
        total: total as u32,
        index: 0,
        count: count as u16,
        group,
        chunk: chunk as u16,
    };
    let mut out = Vec::with_capacity(count + count / usize::from(group.max(1)) + 1);
    let mut parity = vec![0u8; if group > 0 { chunk } else { 0 }];
    for i in 0..count {
        let part = &f.data[(i * chunk).min(total)..((i + 1) * chunk).min(total)];
        out.push(
            Header {
                index: i as u16,
                ..base
            }
            .encode(part),
        );
        if group > 0 {
            xor_into(&mut parity, part);
            let last = i + 1 == count;
            if (i + 1) % usize::from(group) == 0 || last {
                out.push(
                    Header {
                        parity: true,
                        index: (i / usize::from(group)) as u16,
                        ..base
                    }
                    .encode(&parity),
                );
                parity.iter_mut().for_each(|b| *b = 0);
            }
        }
    }
    out
}

pub fn xor_into(acc: &mut [u8], part: &[u8]) {
    for (a, b) in acc.iter_mut().zip(part) {
        *a ^= *b;
    }
}

/// What the receiving side tells the sending side, about 10 times a second.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Feedback {
    /// Ask for a key frame: the decoder lost its reference.
    pub keyframe: bool,
    pub highest_seq: u32,
    pub received_frames: u32,
    pub lost_frames: u32,
    pub recovered_frames: u32,
    /// Bytes of media received since the last report.
    pub received_bytes: u32,
    pub period_ms: u16,
    pub jitter_us: u32,
}

pub const FEEDBACK_LEN: usize = 1 + 4 * 6 + 2;

impl Feedback {
    pub fn encode(&self) -> Bytes {
        let mut b = BytesMut::with_capacity(FEEDBACK_LEN);
        b.put_u8(u8::from(self.keyframe));
        for v in [
            self.highest_seq,
            self.received_frames,
            self.lost_frames,
            self.recovered_frames,
            self.received_bytes,
            self.jitter_us,
        ] {
            b.put_u32(v);
        }
        b.put_u16(self.period_ms);
        b.freeze()
    }

    pub fn decode(p: &[u8]) -> Option<Feedback> {
        if p.len() != FEEDBACK_LEN || p[0] > 1 {
            return None;
        }
        let u = |i: usize| u32::from_be_bytes(p[1 + 4 * i..5 + 4 * i].try_into().unwrap());
        Some(Feedback {
            keyframe: p[0] == 1,
            highest_seq: u(0),
            received_frames: u(1),
            lost_frames: u(2),
            recovered_frames: u(3),
            received_bytes: u(4),
            jitter_us: u(5),
            period_ms: u16::from_be_bytes(p[25..27].try_into().unwrap()),
        })
    }
}
