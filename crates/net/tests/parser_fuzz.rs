//! Property and fuzz-style tests for the inner-packet parser: arbitrary bytes
//! must never panic, and address rewriting must keep checksums valid.

use outsy_net::packet::*;
use std::net::Ipv4Addr;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn l4(proto: u8, r: &mut Rng, payload: usize) -> Vec<u8> {
    let mut v = r.bytes(
        match proto {
            6 => 20,
            17 => 8,
            _ => 8,
        } + payload,
    );
    match proto {
        6 => v[12] = 0x50, // data offset 5 words
        17 => {
            let n = v.len() as u16;
            v[4..6].copy_from_slice(&n.to_be_bytes());
        }
        _ => v[0] = 8, // echo request
    }
    v
}

#[test]
fn random_bytes_never_panic() {
    let mut r = Rng(0x9e3779b97f4a7c15);
    for i in 0..200_000 {
        let n = (r.next() % 200) as usize;
        let mut b = r.bytes(n);
        // Bias the first byte towards plausible versions so deeper paths run.
        if i % 2 == 0 && !b.is_empty() {
            b[0] = if i % 4 == 0 { 0x45 } else { 0x60 };
        }
        let _ = parse(&b);
        let _ = checksums_ok(&b);
    }
}

#[test]
fn truncations_and_bit_flips_of_valid_packets_never_panic() {
    let mut r = Rng(42);
    for proto in [6u8, 17, 1] {
        for _ in 0..2000 {
            let payload = (r.next() % 64) as usize;
            let seg = l4(proto, &mut r, payload);
            let mut p = build_v4(
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 2),
                proto,
                &seg,
            );
            fix_l4_checksum_v4(&mut p);
            let _ = parse(&p);
            for cut in 0..p.len() {
                let _ = parse(&p[..cut]);
            }
            for _ in 0..16 {
                let mut m = p.clone();
                let at = (r.next() as usize) % m.len();
                m[at] ^= 1 << (r.next() % 8);
                let _ = parse(&m);
            }
        }
    }
}

#[test]
fn rewrite_preserves_checksums_for_any_address_pair() {
    let mut r = Rng(7);
    for proto in [6u8, 17, 1] {
        for _ in 0..3000 {
            let payload = (r.next() % 100) as usize;
            let seg = l4(proto, &mut r, payload);
            let src = Ipv4Addr::from(r.next() as u32);
            let dst = Ipv4Addr::from(r.next() as u32);
            let mut p = build_v4(src, dst, proto, &seg);
            fix_l4_checksum_v4(&mut p);
            let parsed = parse(&p).expect("valid packet parses");
            assert!(checksums_ok(&p));
            let new_dst = Ipv4Addr::from(r.next() as u32);
            rewrite_v4(&mut p, &parsed, Side::Dst, new_dst);
            let new_src = Ipv4Addr::from(r.next() as u32);
            let parsed = parse(&p).expect("still parses");
            rewrite_v4(&mut p, &parsed, Side::Src, new_src);
            assert!(
                checksums_ok(&p),
                "proto {proto}: incremental update must equal a full recompute"
            );
            let q = parse(&p).unwrap();
            assert_eq!(q.dst, std::net::IpAddr::V4(new_dst));
            assert_eq!(q.src, std::net::IpAddr::V4(new_src));
        }
    }
}
