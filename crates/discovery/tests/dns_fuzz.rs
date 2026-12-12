//! The DNS parser faces any process on the host: it must be total and bounded.

use outsy_discovery::dns::*;
use outsy_policy::fixture::two_site_policy;
use outsy_policy::Compiled;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn exercise(c: &Compiled, who: &[outsy_model::Principal], b: &[u8]) {
    if let Ok(q) = parse_question(b) {
        let udp = answer(c, who, &q, 60, Some(512));
        assert!(
            udp.len() <= 512 || udp.len() <= 12 + 512,
            "UDP answers stay bounded"
        );
        let tcp = answer(c, who, &q, 60, None);
        assert!(summarize_response(&tcp).is_some());
        let _ = notimp(&q);
    } else {
        let _ = formerr(b);
    }
    let _ = summarize_response(b);
}

#[test]
fn random_and_mutated_messages_never_panic() {
    let c = Compiled::from_policy(two_site_policy("t-1"), &[], 1_100);
    let who = c.principals_of(c.nodes.get("n-laptop").unwrap());
    let mut r = Rng(0xdead_beef_1234_5678);
    for _ in 0..100_000 {
        let n = (r.next() % 300) as usize;
        let b: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        exercise(&c, &who, &b);
    }
    let good = build_query(7, "printer.workshop.outsy.internal", T_A);
    for qt in [T_A, T_AAAA, T_PTR, T_SRV, T_TXT, T_ANY] {
        let g = build_query(9, "printer.workshop.outsy.internal", qt);
        for cut in 0..=g.len() {
            exercise(&c, &who, &g[..cut]);
        }
    }
    for _ in 0..50_000 {
        let mut m = good.clone();
        for _ in 0..(1 + r.next() % 4) {
            let at = (r.next() as usize) % m.len();
            m[at] = r.next() as u8;
        }
        exercise(&c, &who, &m);
    }
}

#[test]
fn compression_loops_and_oversized_labels_are_rejected() {
    // header (1 question) then a pointer to itself
    let mut b = vec![0u8; 12];
    b[5] = 1;
    b.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    assert!(parse_question(&b).is_err());
    // label length 63 followed by too little data
    let mut b = vec![0u8; 12];
    b[5] = 1;
    b.extend_from_slice(&[63, b'a', b'b']);
    assert!(parse_question(&b).is_err());
    // very long name made of 63-byte labels must be refused, not allocated without bound
    let mut b = vec![0u8; 12];
    b[5] = 1;
    for _ in 0..20 {
        b.push(63);
        b.extend(std::iter::repeat_n(b'a', 63));
    }
    b.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert!(parse_question(&b).is_err());
}

#[test]
fn unqualified_and_foreign_names_never_resolve() {
    let c = Compiled::from_policy(two_site_policy("t-1"), &[], 1_100);
    let who = c.principals_of(c.nodes.get("n-laptop").unwrap());
    for name in [
        "printer",
        "printer.outsy.internal",
        "printer.local",
        "printer.workshop.example.com",
        "printer.nosuch.outsy.internal",
    ] {
        let q = parse_question(&build_query(1, name, T_A)).expect("well-formed query");
        let (rc, answers) =
            summarize_response(&answer(&c, &who, &q, 60, Some(512))).expect("response");
        assert!(answers.is_empty(), "{name} must not resolve: {answers:?}");
        assert_ne!(rc, RC_OK, "{name} must not succeed");
    }
}
