use super::*;
use crate::packet::*;
use outsy_model::*;
use outsy_policy::fixture::*;
use outsy_policy::{Compiled, Lease};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn engine(me: &str, p: Policy) -> Engine {
    let c = Arc::new(Compiled::from_policy(p, &[], 1_100));
    Engine::new(me, c, Lease::with_remaining(3600), 64, Timeouts::default())
}

fn tcp(src: &str, sport: u16, dst: &str, dport: u16) -> Vec<u8> {
    let mut l4 = vec![0u8; 20];
    l4[0..2].copy_from_slice(&sport.to_be_bytes());
    l4[2..4].copy_from_slice(&dport.to_be_bytes());
    l4[12] = 0x50;
    l4[13] = 0x02;
    let mut b = build_v4(src.parse().unwrap(), dst.parse().unwrap(), 6, &l4);
    fix_l4_checksum_v4(&mut b);
    b
}

fn icmp_echo(src: &str, dst: &str, id: u16, reply: bool) -> Vec<u8> {
    let mut l4 = vec![0u8; 8];
    l4[0] = if reply { 0 } else { 8 };
    l4[4..6].copy_from_slice(&id.to_be_bytes());
    let mut b = build_v4(src.parse().unwrap(), dst.parse().unwrap(), 1, &l4);
    fix_l4_checksum_v4(&mut b);
    b
}

fn udp(src: &str, sport: u16, dst: &str, dport: u16) -> Vec<u8> {
    let mut l4 = vec![0u8; 12];
    l4[0..2].copy_from_slice(&sport.to_be_bytes());
    l4[2..4].copy_from_slice(&dport.to_be_bytes());
    l4[4..6].copy_from_slice(&12u16.to_be_bytes());
    let mut b = build_v4(src.parse().unwrap(), dst.parse().unwrap(), 17, &l4);
    fix_l4_checksum_v4(&mut b);
    b
}

struct Lab {
    laptop: Engine,
    gw_w: Engine,
    gw_h: Engine,
}

fn lab() -> Lab {
    let p = two_site_policy("t-1");
    Lab {
        laptop: engine("n-laptop", p.clone()),
        gw_w: engine("n-gw-w", p.clone()),
        gw_h: engine("n-gw-h", p),
    }
}

#[test]
fn authorized_flow_round_trip_translates_both_ways() {
    let l = lab();
    let now = Instant::now();
    let mut req = tcp("198.18.0.3", 40000, "198.19.1.50", 631);
    let peer = l
        .laptop
        .outbound(&mut req, now)
        .expect("laptop may connect");
    assert_eq!(peer.id, "n-gw-w");
    assert_eq!(
        parse(&req).unwrap().dst.to_string(),
        "198.19.1.50",
        "initiator keeps the alias"
    );

    l.gw_w
        .inbound("n-laptop", &mut req, now)
        .expect("gateway authorizes independently");
    let p = parse(&req).unwrap();
    assert_eq!(
        p.dst.to_string(),
        "192.168.51.50",
        "gateway translates alias to the LAN device"
    );
    assert!(checksums_ok(&req), "checksums repaired after rewrite");

    // The LAN host answers from its real address toward the (NATed) client.
    let mut rep = tcp("192.168.51.50", 631, "198.18.0.3", 40000);
    let peer = l
        .gw_w
        .outbound(&mut rep, now)
        .expect("reply allowed by flow state");
    assert_eq!(peer.id, "n-laptop");
    assert_eq!(
        parse(&rep).unwrap().src.to_string(),
        "198.19.1.50",
        "reply carries the alias"
    );
    assert!(checksums_ok(&rep));
    l.laptop
        .inbound("n-gw-w", &mut rep, now)
        .expect("laptop accepts the reply");
}

#[test]
fn same_lan_ip_in_the_other_site_is_a_different_destination() {
    let l = lab();
    let now = Instant::now();
    let mut to_home = tcp("198.18.0.3", 40001, "198.19.2.50", 631);
    let e = l.laptop.outbound(&mut to_home, now).unwrap_err();
    assert_eq!(e.reason, DropReason::Denied);
    // a forged packet that bypasses the sender is still stopped by the gateway
    let mut forged = tcp("198.18.0.3", 40001, "198.19.2.50", 631);
    let e = l.gw_h.inbound("n-laptop", &mut forged, now).unwrap_err();
    assert_eq!(e.reason, DropReason::Denied);
    // and aiming at the workshop alias through the home gateway is "not my export"
    let mut wrong_gw = tcp("198.18.0.3", 40001, "198.19.1.50", 631);
    assert_eq!(
        l.gw_h
            .inbound("n-laptop", &mut wrong_gw, now)
            .unwrap_err()
            .reason,
        DropReason::NotMyExport
    );
}

#[test]
fn spoofed_source_and_unknown_peers_are_dropped() {
    let l = lab();
    let now = Instant::now();
    let mut p = tcp("198.18.0.99", 1, "198.19.1.50", 631);
    assert_eq!(
        l.gw_w.inbound("n-laptop", &mut p, now).unwrap_err().reason,
        DropReason::SourceSpoof
    );
    let mut p = tcp("198.18.0.3", 1, "198.19.1.50", 631);
    assert_eq!(
        l.gw_w
            .inbound("n-stranger", &mut p, now)
            .unwrap_err()
            .reason,
        DropReason::NotMember
    );
}

#[test]
fn port_and_protocol_scoping() {
    let l = lab();
    let now = Instant::now();
    let mut ssh = tcp("198.18.0.3", 1, "198.19.1.50", 22);
    assert_eq!(
        l.laptop.outbound(&mut ssh, now).unwrap_err().reason,
        DropReason::Denied
    );
    let mut u = udp("198.18.0.3", 1, "198.19.1.50", 631);
    assert_eq!(
        l.laptop.outbound(&mut u, now).unwrap_err().reason,
        DropReason::Denied
    );
    let mut ping = icmp_echo("198.18.0.3", "198.19.1.50", 7, false);
    assert_eq!(
        l.laptop.outbound(&mut ping, now).unwrap_err().reason,
        DropReason::Denied
    );
}

#[test]
fn unsolicited_traffic_toward_a_node_is_dropped() {
    let l = lab();
    let mut p = tcp("192.168.51.50", 631, "198.18.0.3", 40000);
    assert_eq!(
        l.gw_w.outbound(&mut p, Instant::now()).unwrap_err().reason,
        DropReason::NoFlow
    );
}

#[test]
fn two_way_access_is_directional() {
    let l = lab();
    let now = Instant::now();
    // home LAN (masqueraded to gw-home's overlay 198.18.0.2) reaches the workshop printer
    let mut a = tcp("198.18.0.2", 5000, "198.19.1.50", 631);
    assert_eq!(l.gw_h.outbound(&mut a, now).unwrap().id, "n-gw-w");
    l.gw_w.inbound("n-gw-h", &mut a, now).unwrap();
    // nothing allows the workshop to initiate toward home
    let mut b = tcp("198.18.0.1", 5000, "198.19.2.50", 631);
    assert_eq!(
        l.gw_w.outbound(&mut b, now).unwrap_err().reason,
        DropReason::Denied
    );
}

#[test]
fn revocation_and_grant_removal_take_effect_on_the_next_packet() {
    let l = lab();
    let now = Instant::now();
    let mut req = tcp("198.18.0.3", 40000, "198.19.1.50", 631);
    l.gw_w.inbound("n-laptop", &mut req, now).unwrap();

    // revoke the laptop
    let mut p = two_site_policy("t-1");
    p.generation = 2;
    p.revoked_nodes.push("n-laptop".into());
    l.gw_w.set_policy(
        Arc::new(Compiled::from_policy(p, &[], 1_100)),
        Lease::with_remaining(3600),
    );
    let mut again = tcp("198.18.0.3", 40000, "198.19.1.50", 631);
    assert_eq!(
        l.gw_w
            .inbound("n-laptop", &mut again, now)
            .unwrap_err()
            .reason,
        DropReason::NotMember
    );
    let mut rep = tcp("192.168.51.50", 631, "198.18.0.3", 40000);
    assert_eq!(
        l.gw_w.outbound(&mut rep, now).unwrap_err().reason,
        DropReason::NoRoute,
        "revoked node has no route and no flow state"
    );

    // grant removal on the other gateway: established flow stops at next packet
    let mut req = tcp("198.18.0.3", 40002, "198.19.1.50", 631);
    l.gw_h
        .inbound("n-laptop", &mut req.clone(), now)
        .unwrap_err();
    let mut p = two_site_policy("t-1");
    p.generation = 3;
    p.grants.retain(|g| g.id != "g-conn-w");
    l.gw_w.set_policy(
        Arc::new(Compiled::from_policy(p, &[], 1_100)),
        Lease::with_remaining(3600),
    );
    assert_eq!(
        l.gw_w
            .inbound("n-laptop", &mut req, now)
            .unwrap_err()
            .reason,
        DropReason::Denied
    );
}

#[test]
fn routine_renewal_keeps_flows() {
    let l = lab();
    let now = Instant::now();
    let mut req = tcp("198.18.0.3", 40000, "198.19.1.50", 631);
    l.gw_w.inbound("n-laptop", &mut req, now).unwrap();
    let mut p = two_site_policy("t-1");
    p.generation = 9;
    p.issued_at += 60;
    p.expires_at += 60;
    l.gw_w.set_policy(
        Arc::new(Compiled::from_policy(p, &[], 1_100)),
        Lease::with_remaining(3600),
    );
    let mut rep = tcp("192.168.51.50", 631, "198.18.0.3", 40000);
    l.gw_w
        .outbound(&mut rep, now)
        .expect("a lease renewal must not break established flows");
}

#[test]
fn expired_lease_fails_closed() {
    let c = Arc::new(Compiled::from_policy(two_site_policy("t-1"), &[], 1_100));
    let e = Engine::new(
        "n-laptop",
        c,
        Lease::with_remaining(0),
        8,
        Timeouts::default(),
    );
    let mut p = tcp("198.18.0.3", 1, "198.19.1.50", 631);
    assert_eq!(
        e.outbound(&mut p, Instant::now()).unwrap_err().reason,
        DropReason::PolicyExpired
    );
    let l = lab();
    l.laptop.expire_now();
    let mut p = tcp("198.18.0.3", 1, "198.19.1.50", 631);
    assert_eq!(
        l.laptop
            .outbound(&mut p, Instant::now())
            .unwrap_err()
            .reason,
        DropReason::PolicyExpired
    );
}

#[test]
fn fragments_and_extension_headers_are_rejected() {
    let l = lab();
    let now = Instant::now();
    let mut f = tcp("198.18.0.3", 1, "198.19.1.50", 631);
    f[6] = 0x20; // MF
    assert_eq!(
        l.laptop.outbound(&mut f, now).unwrap_err().reason,
        DropReason::Fragment
    );
    let mut f = tcp("198.18.0.3", 1, "198.19.1.50", 631);
    f[7] = 8; // offset
    assert_eq!(
        l.laptop.outbound(&mut f, now).unwrap_err().reason,
        DropReason::Fragment
    );
    // IPv6 with a hop-by-hop header
    let mut v6 = vec![0u8; 48];
    v6[0] = 0x60;
    v6[4..6].copy_from_slice(&8u16.to_be_bytes());
    v6[6] = 0;
    assert_eq!(parse(&v6).unwrap_err(), Malformed::ExtensionHeader);
    assert_eq!(parse(&[0x45]).unwrap_err(), Malformed::Truncated);
    assert_eq!(parse(&[0x15, 0]).unwrap_err(), Malformed::BadVersion);
}

#[test]
fn flow_table_is_bounded_and_expires() {
    let mut t = FlowTable::new(
        2,
        Timeouts {
            tcp: Duration::from_secs(1),
            udp: Duration::from_secs(1),
            icmp: Duration::from_secs(1),
        },
    );
    let now = Instant::now();
    let mk = |p: u16| Tuple {
        proto: Proto::Udp,
        src: "10.0.0.1".parse().unwrap(),
        sport: p,
        dst: "10.0.0.2".parse().unwrap(),
        dport: 9,
    };
    assert!(t.expect(mk(1), now) && t.expect(mk(2), now));
    assert!(
        !t.expect(mk(3), now),
        "full of live entries: refuse, never grow"
    );
    assert!(
        t.expect(mk(3), now + Duration::from_secs(2)),
        "expired entries make room"
    );
    assert!(!t.hit(&mk(1), now + Duration::from_secs(5)));
}

#[test]
fn rewrite_keeps_checksums_valid_for_tcp_udp_icmp() {
    for mut pkt in [
        tcp("198.18.0.3", 1234, "198.19.1.50", 631),
        udp("198.18.0.3", 1234, "198.19.1.50", 53),
        icmp_echo("198.18.0.3", "198.19.1.50", 9, false),
    ] {
        assert!(checksums_ok(&pkt));
        let p = parse(&pkt).unwrap();
        rewrite_v4(&mut pkt, &p, Side::Dst, Ipv4Addr::new(192, 168, 51, 50));
        assert!(checksums_ok(&pkt), "{:?}", p.proto);
        let p2 = parse(&pkt).unwrap();
        rewrite_v4(&mut pkt, &p2, Side::Src, Ipv4Addr::new(10, 1, 2, 3));
        assert!(checksums_ok(&pkt));
    }
}

#[test]
fn icmp_requires_its_own_grant() {
    let mut p = two_site_policy("t-1");
    p.grants.push(Grant {
        id: "g-ping".into(),
        effect: Effect::Allow,
        principals: vec![Principal::Group("operators".into())],
        action: Action::Connect,
        resource: Resource {
            site: WORKSHOP.into(),
            protos: vec![Proto::Icmp],
            ..Default::default()
        },
        expires_at: None,
    });
    let laptop = engine("n-laptop", p.clone());
    let gw = engine("n-gw-w", p);
    let now = Instant::now();
    let mut ping = icmp_echo("198.18.0.3", "198.19.1.50", 77, false);
    laptop.outbound(&mut ping, now).unwrap();
    gw.inbound("n-laptop", &mut ping, now).unwrap();
    let mut pong = icmp_echo("192.168.51.50", "198.18.0.3", 77, true);
    gw.outbound(&mut pong, now).unwrap();
    assert!(checksums_ok(&pong));
}

#[test]
fn too_big_v4_is_valid_and_only_when_df_is_set() {
    let mut big = tcp("198.18.0.3", 1, "198.19.1.50", 631);
    big[6] = 0x40; // DF
    let e = icmp::too_big(&big, 1200).expect("DF packets get an error");
    let ones = |d: &[u8]| {
        let mut s = 0u32;
        for c in d.chunks(2) {
            s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
        }
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        s
    };
    assert_eq!(ones(&e[..20]), 0xffff, "IP header checksum");
    assert_eq!(ones(&e[20..]), 0xffff, "ICMP checksum");
    assert_eq!(e[20], 3);
    assert_eq!(e[21], 4);
    assert_eq!(u16::from_be_bytes([e[26], e[27]]), 1200);
    let mut nodf = tcp("198.18.0.3", 1, "198.19.1.50", 631);
    nodf[6] = 0;
    assert!(icmp::too_big(&nodf, 1200).is_none());
}

#[test]
fn too_big_v6_refuses_below_the_ipv6_minimum() {
    let mut v6 = vec![0u8; 60];
    v6[0] = 0x60;
    v6[4..6].copy_from_slice(&20u16.to_be_bytes());
    v6[6] = 6;
    v6[8..24].copy_from_slice(&"fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    v6[24..40].copy_from_slice(&"fd00::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    assert!(
        icmp::too_big(&v6, 1191).is_none(),
        "path cannot carry IPv6: no invalid PTB"
    );
    let e = icmp::too_big(&v6, 1400).unwrap();
    assert_eq!(e[40], 2);
    assert_eq!(u32::from_be_bytes([e[44], e[45], e[46], e[47]]), 1400);
}

#[test]
fn a_flow_judged_by_a_replaced_policy_is_not_recorded() {
    let e = engine("n-laptop", two_site_policy("t-1"));
    let old = e.policy();
    assert!(e.still_current(&old).is_ok());
    let mut p = two_site_policy("t-1");
    p.generation = 2;
    e.set_policy(
        Arc::new(Compiled::from_policy(p, &[], 1_100)),
        Lease::with_remaining(3600),
    );
    assert_eq!(
        e.still_current(&old).unwrap_err().reason,
        DropReason::Denied
    );
    assert!(e.still_current(&e.policy()).is_ok());
}
