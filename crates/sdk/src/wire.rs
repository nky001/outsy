//! What goes on the wire. Two things only: flow datagrams and a short preface
//! at the start of every stream the application opens.
//!
//! Datagram:  tag(1) = FRAME_FLOW | flow id (u16, little endian) | payload
//! Preface:   kind(1) 'S' stream | class(1) | service length(1) | service
//!            kind(1) 'F' flow   | flow id (u16) | service length(1) | service
//!
//! Every length is checked before it is used; a peer cannot make us allocate
//! or read past what it actually sent.

use bytes::{BufMut, Bytes, BytesMut};
use outsy_qos::Class;

/// Datagram tag for application flows. 0..=2 belong to the tunnel.
pub const FRAME_FLOW: u8 = 3;
/// Bytes a flow datagram adds to its payload.
pub const FLOW_HEADER: usize = 3;
/// Longest service name.
pub const MAX_SERVICE: usize = 64;

pub(crate) const KIND_STREAM: u8 = b'S';
pub(crate) const KIND_FLOW: u8 = b'F';

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Preface {
    Stream { class: Class, service: String },
    Flow { id: u16, service: String },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WireError {
    Short,
    Kind(u8),
    Class(u8),
    Service,
}

pub(crate) fn valid_service(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SERVICE
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/'))
}

fn class_from(b: u8) -> Result<Class, WireError> {
    match b {
        0 => Ok(Class::Interactive),
        1 => Ok(Class::Realtime),
        2 => Ok(Class::Bulk),
        n => Err(WireError::Class(n)),
    }
}

pub(crate) fn encode_stream(class: Class, service: &str) -> Vec<u8> {
    let mut v = vec![KIND_STREAM, class as u8, service.len() as u8];
    v.extend_from_slice(service.as_bytes());
    v
}

pub(crate) fn encode_flow(id: u16, service: &str) -> Vec<u8> {
    let mut v = vec![KIND_FLOW];
    v.extend_from_slice(&id.to_le_bytes());
    v.push(service.len() as u8);
    v.extend_from_slice(service.as_bytes());
    v
}

/// Bytes the preface needs in total, once its first four bytes are known.
/// Lets the reader ask for exactly the rest.
pub(crate) fn preface_len(head: &[u8; 4]) -> Result<usize, WireError> {
    match head[0] {
        KIND_STREAM => Ok(3 + usize::from(head[2])),
        KIND_FLOW => Ok(4 + usize::from(head[3])),
        k => Err(WireError::Kind(k)),
    }
}

pub(crate) fn decode_preface(b: &[u8]) -> Result<Preface, WireError> {
    let kind = *b.first().ok_or(WireError::Short)?;
    let (rest, len_at) = match kind {
        KIND_STREAM => (3, 2),
        KIND_FLOW => (4, 3),
        k => return Err(WireError::Kind(k)),
    };
    let n = usize::from(*b.get(len_at).ok_or(WireError::Short)?);
    let svc = b.get(rest..rest + n).ok_or(WireError::Short)?;
    if b.len() != rest + n {
        return Err(WireError::Short);
    }
    let service = std::str::from_utf8(svc).map_err(|_| WireError::Service)?;
    if !valid_service(service) {
        return Err(WireError::Service);
    }
    let service = service.to_owned();
    Ok(if kind == KIND_STREAM {
        Preface::Stream {
            class: class_from(b[1])?,
            service,
        }
    } else {
        Preface::Flow {
            id: u16::from_le_bytes([b[1], b[2]]),
            service,
        }
    })
}

pub(crate) fn frame(id: u16, payload: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(FLOW_HEADER + payload.len());
    b.put_u8(FRAME_FLOW);
    b.put_u16_le(id);
    b.put_slice(payload);
    b.freeze()
}

/// Flow id and payload of a flow datagram, or `None` for any other frame.
pub(crate) fn parse_frame(d: &Bytes) -> Option<(u16, Bytes)> {
    if d.len() < FLOW_HEADER || d[0] != FRAME_FLOW {
        return None;
    }
    Some((u16::from_le_bytes([d[1], d[2]]), d.slice(FLOW_HEADER..)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefaces_round_trip() {
        let s = encode_stream(Class::Bulk, "files/upload");
        assert_eq!(
            decode_preface(&s),
            Ok(Preface::Stream {
                class: Class::Bulk,
                service: "files/upload".into()
            })
        );
        let f = encode_flow(513, "display.cast");
        assert_eq!(
            decode_preface(&f),
            Ok(Preface::Flow {
                id: 513,
                service: "display.cast".into()
            })
        );
        let head: [u8; 4] = f[..4].try_into().unwrap();
        assert_eq!(preface_len(&head), Ok(f.len()));
    }

    #[test]
    fn hostile_prefaces_are_refused() {
        assert_eq!(decode_preface(&[]), Err(WireError::Short));
        assert_eq!(
            decode_preface(&[b'X', 0, 1, b'a']),
            Err(WireError::Kind(b'X'))
        );
        assert_eq!(
            decode_preface(&[b'S', 0, 200, 1, 2, 3]),
            Err(WireError::Short)
        );
        assert_eq!(
            decode_preface(&[b'S', 0, 1, b'a', b'b']),
            Err(WireError::Short)
        );
        assert_eq!(
            decode_preface(&[b'S', 9, 1, b'a']),
            Err(WireError::Class(9))
        );
        assert_eq!(decode_preface(&[b'S', 0, 0]), Err(WireError::Service));
        assert_eq!(
            decode_preface(&[b'S', 0, 2, 0xff, 0xfe]),
            Err(WireError::Service)
        );
        assert_eq!(
            decode_preface(&[b'S', 0, 3, b'a', b' ', b'b']),
            Err(WireError::Service)
        );
        let long = "a".repeat(MAX_SERVICE + 1);
        assert_eq!(
            decode_preface(&encode_stream(Class::Bulk, &long)),
            Err(WireError::Service)
        );
        assert_eq!(preface_len(&[b'Q', 0, 0, 0]), Err(WireError::Kind(b'Q')));
    }

    #[test]
    fn frames_carry_the_flow_id() {
        let d = frame(4095, b"hello");
        assert_eq!(d.len(), FLOW_HEADER + 5);
        assert_eq!(parse_frame(&d), Some((4095, Bytes::from_static(b"hello"))));
        assert_eq!(parse_frame(&Bytes::from_static(&[FRAME_FLOW, 1])), None);
        assert_eq!(parse_frame(&Bytes::from_static(&[0, 1, 0, 9])), None);
    }

    /// Whatever bytes arrive, decoding returns a result and never panics.
    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let n = (x % 20) as usize;
            let v: Vec<u8> = (0..n)
                .map(|i| (x >> (i % 8 * 8)) as u8 ^ (i as u8))
                .collect();
            let _ = decode_preface(&v);
            let _ = parse_frame(&Bytes::from(v));
        }
    }
}
