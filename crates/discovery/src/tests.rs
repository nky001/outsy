use super::*;
use crate::dns::*;
use outsy_policy::fixture::*;
use outsy_policy::Compiled;

fn c() -> Compiled {
    Compiled::from_policy(two_site_policy("t-1"), &[], 1_100)
}

fn who(c: &Compiled, id: &str) -> Vec<Principal> {
    c.principals_of(c.nodes.get(id).unwrap())
}

#[test]
fn site_qualified_names_pick_the_right_alias() {
    let c = c();
    let laptop = who(&c, "n-laptop");
    match lookup(&c, &laptop, "printer.workshop.outsy.internal") {
        Lookup::Found { alias, .. } => assert_eq!(alias.to_string(), "198.19.1.50"),
        o => panic!("{o:?}"),
    }
    // the same name in the other site is hidden from this laptop (no discovery grant)
    assert_eq!(
        lookup(&c, &laptop, "printer.home.outsy.internal"),
        Lookup::NoSuchService
    );
    // the home gateway's LAN may see the workshop printer, and its own is not shared back
    let gw_h = who(&c, "n-gw-h");
    assert!(matches!(
        lookup(&c, &gw_h, "printer.workshop.outsy.internal"),
        Lookup::Found { .. }
    ));
    assert_eq!(
        lookup(&c, &gw_h, "printer.home.outsy.internal"),
        Lookup::NoSuchService
    );
}

#[test]
fn unqualified_and_foreign_names_never_resolve() {
    let c = c();
    let laptop = who(&c, "n-laptop");
    assert_eq!(
        lookup(&c, &laptop, "printer.outsy.internal"),
        Lookup::Unqualified
    );
    assert_eq!(lookup(&c, &laptop, "printer.example.com"), Lookup::NotOurs);
    assert_eq!(
        lookup(&c, &laptop, "printer.nowhere.outsy.internal"),
        Lookup::NoSuchSite
    );
    // suffix lookalike
    assert_eq!(
        lookup(&c, &laptop, "printer.workshop.notoutsy.internal"),
        Lookup::NotOurs
    );
}

#[test]
fn revocation_withdraws_names_immediately() {
    let mut p = two_site_policy("t-1");
    p.grants.retain(|g| g.id != "g-disc-w");
    let c = Compiled::from_policy(p, &[], 1_100);
    let laptop = who(&c, "n-laptop");
    assert_eq!(
        lookup(&c, &laptop, "printer.workshop.outsy.internal"),
        Lookup::NoSuchService
    );
    let (code, _) = denial_reason(&c, &laptop, &c.policy.services[0]);
    assert_eq!(code, Code::DiscoveryDenied);
}

#[test]
fn visible_but_not_connectable_is_a_distinct_denial() {
    let mut p = two_site_policy("t-1");
    p.grants.retain(|g| g.id != "g-conn-w");
    let c = Compiled::from_policy(p, &[], 1_100);
    let laptop = who(&c, "n-laptop");
    assert!(matches!(
        lookup(&c, &laptop, "printer.workshop.outsy.internal"),
        Lookup::Found { .. }
    ));
    assert_eq!(
        denial_reason(&c, &laptop, &c.policy.services[0]).0,
        Code::TrafficDenied
    );
}

#[test]
fn dns_wire_round_trip_a_nxdomain_ptr_srv() {
    let c = c();
    let laptop = who(&c, "n-laptop");
    let q = parse_question(&build_query(7, "printer.workshop.outsy.internal", T_A)).unwrap();
    let r = answer(&c, &laptop, &q, 60, Some(512));
    assert_eq!(
        summarize_response(&r).unwrap(),
        (0, vec!["198.19.1.50".to_string()])
    );

    let q = parse_question(&build_query(8, "printer.home.outsy.internal", T_A)).unwrap();
    assert_eq!(
        summarize_response(&answer(&c, &laptop, &q, 60, Some(512)))
            .unwrap()
            .0,
        RC_NXDOMAIN
    );

    let q = parse_question(&build_query(9, "50.1.19.198.in-addr.arpa", T_PTR)).unwrap();
    let r = answer(&c, &laptop, &q, 60, Some(512));
    assert_eq!(summarize_response(&r).unwrap().0, 0);
    // a PTR for an alias the laptop may not see is NXDOMAIN
    let q = parse_question(&build_query(9, "50.2.19.198.in-addr.arpa", T_PTR)).unwrap();
    assert_eq!(
        summarize_response(&answer(&c, &laptop, &q, 60, Some(512)))
            .unwrap()
            .0,
        RC_NXDOMAIN
    );

    let q = parse_question(&build_query(10, "_ipp._tcp.workshop.outsy.internal", T_PTR)).unwrap();
    let r = answer(&c, &laptop, &q, 60, None);
    assert_eq!(
        u16::from_be_bytes([r[6], r[7]]),
        1,
        "one visible printer instance"
    );
    let q = parse_question(&build_query(11, "_ipp._tcp.home.outsy.internal", T_PTR)).unwrap();
    let r = answer(&c, &laptop, &q, 60, None);
    assert_eq!(
        u16::from_be_bytes([r[6], r[7]]),
        0,
        "home printer hidden from the laptop"
    );

    let q = parse_question(&build_query(
        12,
        "printer._ipp._tcp.workshop.outsy.internal",
        T_SRV,
    ))
    .unwrap();
    let r = answer(&c, &laptop, &q, 60, None);
    assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
}

#[test]
fn ttl_is_capped_by_lease() {
    let c = c();
    let laptop = who(&c, "n-laptop");
    let q = parse_question(&build_query(1, "printer.workshop.outsy.internal", T_A)).unwrap();
    let r = answer(&c, &laptop, &q, 5, None);
    // TTL lives 6 bytes after the answer's pointer+type+class
    let off = r.len() - 4 - 2 - 4 - 2 - 2 - 2 - 2 + 6; // pointer(2) type(2) class(2) ttl(4) len(2) data(4)
    let _ = off;
    let ttl = u32::from_be_bytes([
        r[r.len() - 10],
        r[r.len() - 9],
        r[r.len() - 8],
        r[r.len() - 7],
    ]);
    assert_eq!(ttl, 5);
}

#[test]
fn malformed_queries_are_rejected_without_panic() {
    assert_eq!(parse_question(&[0; 5]).unwrap_err(), ParseError::Short);
    let mut q = build_query(1, "a.b", T_A);
    q[4] = 0;
    q[5] = 2;
    assert_eq!(parse_question(&q).unwrap_err(), ParseError::BadCount);
    let mut q = build_query(1, "a.b", T_A);
    q[12] = 0xc0;
    assert_eq!(parse_question(&q).unwrap_err(), ParseError::Compression);
    for n in 0..300usize {
        let junk: Vec<u8> = (0..n).map(|i| (i * 37 + n) as u8).collect();
        let _ = parse_question(&junk);
    }
}

#[test]
fn oversize_udp_answers_are_truncated() {
    let c = c();
    let laptop = who(&c, "n-laptop");
    let q = parse_question(&build_query(1, "printer.workshop.outsy.internal", T_A)).unwrap();
    let r = answer(&c, &laptop, &q, 60, Some(20));
    assert_eq!(
        r[2] & 0x02,
        0x02,
        "TC bit set so the client retries over TCP"
    );
}
