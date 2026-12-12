//! Bounded IP header parsing and in-place address rewriting.
//!
//! Only what policy needs is parsed: version, addresses, protocol and the
//! L4 ports (ICMP echo identifier acts as both ports). Anything else is
//! rejected with a reason: IPv4 fragments, IPv6 extension headers, unsupported
//! protocols or ICMP types, truncated or inconsistent lengths.

use outsy_model::Proto;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    Truncated,
    BadVersion,
    BadLength,
    /// IPv4 fragment (first or later): ports cannot be policed reliably.
    Fragment,
    /// IPv6 extension header present.
    ExtensionHeader,
    UnsupportedProto(u8),
    UnsupportedIcmp(u8),
}

#[derive(Clone, Copy, Debug)]
pub struct Parsed {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: Proto,
    pub ip_proto: u8,
    /// IP header length in bytes.
    pub l3: usize,
    pub total: usize,
    pub sport: u16,
    pub dport: u16,
    /// ICMP echo *request* (initiates a flow) vs reply.
    pub icmp_request: bool,
}

pub fn parse(b: &[u8]) -> Result<Parsed, Malformed> {
    let first = *b.first().ok_or(Malformed::Truncated)?;
    match first >> 4 {
        4 => parse_v4(b),
        6 => parse_v6(b),
        _ => Err(Malformed::BadVersion),
    }
}

fn parse_v4(b: &[u8]) -> Result<Parsed, Malformed> {
    if b.len() < 20 {
        return Err(Malformed::Truncated);
    }
    let ihl = (b[0] & 0x0f) as usize * 4;
    let total = u16::from_be_bytes([b[2], b[3]]) as usize;
    if ihl < 20 || total < ihl || total > b.len() {
        return Err(Malformed::BadLength);
    }
    let frag = u16::from_be_bytes([b[6], b[7]]);
    if frag & 0x3fff != 0 {
        return Err(Malformed::Fragment);
    }
    let ip_proto = b[9];
    let src = IpAddr::V4(Ipv4Addr::new(b[12], b[13], b[14], b[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(b[16], b[17], b[18], b[19]));
    l4(b, ihl, total, ip_proto, src, dst, false)
}

fn parse_v6(b: &[u8]) -> Result<Parsed, Malformed> {
    if b.len() < 40 {
        return Err(Malformed::Truncated);
    }
    let plen = u16::from_be_bytes([b[4], b[5]]) as usize;
    if 40 + plen > b.len() {
        return Err(Malformed::BadLength);
    }
    let nh = b[6];
    if !matches!(nh, 6 | 17 | 58) {
        return Err(if matches!(nh, 0 | 43 | 44 | 50 | 51 | 60 | 135) {
            Malformed::ExtensionHeader
        } else {
            Malformed::UnsupportedProto(nh)
        });
    }
    let mut s = [0u8; 16];
    s.copy_from_slice(&b[8..24]);
    let mut d = [0u8; 16];
    d.copy_from_slice(&b[24..40]);
    l4(
        b,
        40,
        40 + plen,
        nh,
        IpAddr::V6(Ipv6Addr::from(s)),
        IpAddr::V6(Ipv6Addr::from(d)),
        true,
    )
}

fn l4(
    b: &[u8],
    l3: usize,
    total: usize,
    ip_proto: u8,
    src: IpAddr,
    dst: IpAddr,
    v6: bool,
) -> Result<Parsed, Malformed> {
    let p = &b[l3..total];
    let (proto, sport, dport, icmp_request) = match ip_proto {
        6 => {
            if p.len() < 20 {
                return Err(Malformed::Truncated);
            }
            (
                Proto::Tcp,
                u16::from_be_bytes([p[0], p[1]]),
                u16::from_be_bytes([p[2], p[3]]),
                false,
            )
        }
        17 => {
            if p.len() < 8 {
                return Err(Malformed::Truncated);
            }
            (
                Proto::Udp,
                u16::from_be_bytes([p[0], p[1]]),
                u16::from_be_bytes([p[2], p[3]]),
                false,
            )
        }
        1 | 58 => {
            if (ip_proto == 58) != v6 {
                return Err(Malformed::UnsupportedProto(ip_proto));
            }
            if p.len() < 8 {
                return Err(Malformed::Truncated);
            }
            let (req, rep) = if v6 { (128, 129) } else { (8, 0) };
            let t = p[0];
            if t != req && t != rep {
                return Err(Malformed::UnsupportedIcmp(t));
            }
            let id = u16::from_be_bytes([p[4], p[5]]);
            (Proto::Icmp, id, id, t == req)
        }
        o => return Err(Malformed::UnsupportedProto(o)),
    };
    Ok(Parsed {
        src,
        dst,
        proto,
        ip_proto,
        l3,
        total,
        sport,
        dport,
        icmp_request,
    })
}

fn csum_fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// RFC 1624 incremental update for replacing 4 bytes (two words).
fn adjust4(csum: u16, old: [u8; 4], new: [u8; 4]) -> u16 {
    let w = |a: [u8; 4]| {
        [
            u16::from_be_bytes([a[0], a[1]]),
            u16::from_be_bytes([a[2], a[3]]),
        ]
    };
    let mut s = (!csum) as u32;
    for x in w(old) {
        s += (!x) as u32;
    }
    for x in w(new) {
        s += x as u32;
    }
    !csum_fold(s)
}

fn v4_header_checksum(h: &[u8]) -> u16 {
    let mut s = 0u32;
    for (i, c) in h.chunks(2).enumerate() {
        if i == 5 {
            continue; // checksum field
        }
        s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    !csum_fold(s)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Src,
    Dst,
}

/// Rewrite one IPv4 address in place and repair checksums. ICMPv4 echo has no
/// pseudo-header so only the IP header changes for it.
pub fn rewrite_v4(b: &mut [u8], p: &Parsed, side: Side, new: Ipv4Addr) {
    let off = if side == Side::Src { 12 } else { 16 };
    let old = [b[off], b[off + 1], b[off + 2], b[off + 3]];
    let new_b = new.octets();
    b[off..off + 4].copy_from_slice(&new_b);
    let hc = v4_header_checksum(&b[..p.l3]);
    b[10..12].copy_from_slice(&hc.to_be_bytes());
    let csum_at = match p.proto {
        Proto::Tcp => Some(p.l3 + 16),
        Proto::Udp => Some(p.l3 + 6),
        Proto::Icmp => None,
    };
    if let Some(at) = csum_at {
        let cur = u16::from_be_bytes([b[at], b[at + 1]]);
        // UDP over IPv4 with checksum 0 means "none": leave it.
        if !(p.proto == Proto::Udp && cur == 0) {
            let mut n = adjust4(cur, old, new_b);
            if p.proto == Proto::Udp && n == 0 {
                n = 0xffff;
            }
            b[at..at + 2].copy_from_slice(&n.to_be_bytes());
        }
    }
}

/// Test helper: build a minimal valid IPv4 packet.
pub fn build_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> Vec<u8> {
    let total = 20 + l4.len();
    let mut b = vec![0u8; total];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    b[8] = 64;
    b[9] = proto;
    b[12..16].copy_from_slice(&src.octets());
    b[16..20].copy_from_slice(&dst.octets());
    b[20..].copy_from_slice(l4);
    let hc = v4_header_checksum(&b[..20]);
    b[10..12].copy_from_slice(&hc.to_be_bytes());
    b
}

/// Verify the IPv4 header and L4 checksums of a packet (tests).
pub fn checksums_ok(b: &[u8]) -> bool {
    let Ok(p) = parse(b) else { return false };
    if let (IpAddr::V4(s), IpAddr::V4(d)) = (p.src, p.dst) {
        let mut hs = 0u32;
        for c in b[..p.l3].chunks(2) {
            hs += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        if csum_fold(hs) != 0xffff {
            return false;
        }
        let l4 = &b[p.l3..p.total];
        match p.proto {
            Proto::Icmp => {
                let mut s2 = 0u32;
                for c in l4.chunks(2) {
                    s2 += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
                }
                return csum_fold(s2) == 0xffff;
            }
            _ => {
                if p.proto == Proto::Udp && l4[6] == 0 && l4[7] == 0 {
                    return true;
                }
                let mut s2 = 0u32;
                for c in s.octets().chunks(2).chain(d.octets().chunks(2)) {
                    s2 += u16::from_be_bytes([c[0], c[1]]) as u32;
                }
                s2 += p.ip_proto as u32 + l4.len() as u32;
                for c in l4.chunks(2) {
                    s2 += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
                }
                return csum_fold(s2) == 0xffff;
            }
        }
    }
    true
}

/// Fill the TCP/UDP checksum of a freshly built IPv4 packet (tests).
pub fn fix_l4_checksum_v4(b: &mut [u8]) {
    let p = parse(b).unwrap();
    let at = match p.proto {
        Proto::Tcp => p.l3 + 16,
        Proto::Udp => p.l3 + 6,
        Proto::Icmp => p.l3 + 2,
    };
    b[at] = 0;
    b[at + 1] = 0;
    let l4 = b[p.l3..p.total].to_vec();
    let mut s = 0u32;
    if p.proto != Proto::Icmp {
        if let (IpAddr::V4(sa), IpAddr::V4(da)) = (p.src, p.dst) {
            for c in sa.octets().chunks(2).chain(da.octets().chunks(2)) {
                s += u16::from_be_bytes([c[0], c[1]]) as u32;
            }
        }
        s += p.ip_proto as u32 + l4.len() as u32;
    }
    for c in l4.chunks(2) {
        s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    let cs = !csum_fold(s);
    b[at..at + 2].copy_from_slice(&cs.to_be_bytes());
}
