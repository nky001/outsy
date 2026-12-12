//! Locally generated ICMP "packet too big" / "fragmentation needed" errors so
//! the kernel's path-MTU discovery adapts to the tunnel's real capacity.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn sum(data: &[u8], mut s: u32) -> u32 {
    for c in data.chunks(2) {
        s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// Build the error packet to hand back to the local stack, or `None` when no
/// valid error can be sent (e.g. IPv6 with a path MTU below the 1280 minimum).
pub fn too_big(orig: &[u8], mtu: usize) -> Option<Vec<u8>> {
    match orig.first()? >> 4 {
        4 => too_big_v4(orig, mtu),
        6 => too_big_v6(orig, mtu),
        _ => None,
    }
}

fn too_big_v4(orig: &[u8], mtu: usize) -> Option<Vec<u8>> {
    if orig.len() < 20 {
        return None;
    }
    // DF clear means the kernel may fragment itself; only signal when DF is set.
    if orig[6] & 0x40 == 0 {
        return None;
    }
    let ihl = (orig[0] & 0x0f) as usize * 4;
    let quote = orig.len().min(ihl + 8);
    let src = Ipv4Addr::new(orig[12], orig[13], orig[14], orig[15]);
    let dst = Ipv4Addr::new(orig[16], orig[17], orig[18], orig[19]);
    let mut icmp = vec![3, 4, 0, 0, 0, 0, (mtu >> 8) as u8, mtu as u8];
    icmp.extend_from_slice(&orig[..quote]);
    let c = fold(sum(&icmp, 0));
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let total = 20 + icmp.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    // Appear to come from the unreachable destination's direction (router role).
    p[12..16].copy_from_slice(&dst.octets());
    p[16..20].copy_from_slice(&src.octets());
    let hc = fold(sum(&p[..20], 0));
    p[10..12].copy_from_slice(&hc.to_be_bytes());
    p[20..].copy_from_slice(&icmp);
    Some(p)
}

fn too_big_v6(orig: &[u8], mtu: usize) -> Option<Vec<u8>> {
    // RFC 8200: the IPv6 minimum link MTU is 1280. A path that cannot carry it
    // cannot carry IPv6, and advertising a smaller MTU would be invalid.
    if mtu < 1280 || orig.len() < 40 {
        return None;
    }
    let mut s = [0u8; 16];
    s.copy_from_slice(&orig[8..24]);
    let mut d = [0u8; 16];
    d.copy_from_slice(&orig[24..40]);
    let (src, dst) = (Ipv6Addr::from(s), Ipv6Addr::from(d));
    let quote = orig.len().min(1280 - 40 - 8);
    let mut icmp = vec![2, 0, 0, 0];
    icmp.extend_from_slice(&(mtu as u32).to_be_bytes());
    icmp.extend_from_slice(&orig[..quote]);
    let mut pseudo = 0u32;
    pseudo = sum(&dst.octets(), pseudo);
    pseudo = sum(&src.octets(), pseudo);
    pseudo += icmp.len() as u32 + 58;
    let c = fold(sum(&icmp, pseudo));
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut p = vec![0u8; 40 + icmp.len()];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
    p[6] = 58;
    p[7] = 64;
    p[8..24].copy_from_slice(&dst.octets());
    p[24..40].copy_from_slice(&src.octets());
    p[40..].copy_from_slice(&icmp);
    Some(p)
}

/// Convenience used by tests and the daemon to tell which family a packet is.
pub fn family(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        ))),
        6 if pkt.len() >= 40 => {
            let mut d = [0u8; 16];
            d.copy_from_slice(&pkt[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(d)))
        }
        _ => None,
    }
}
