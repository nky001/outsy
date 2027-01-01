//! The promise of a trial: once a node has accepted a policy, it never allows
//! what that policy refuses, whether it keeps it or falls back.

use crate::fixture::*;
use crate::*;
use ipnet::IpNet;
use outsy_trust::{SignedPolicy, TenantSecrets};

/// Small deterministic generator, so a failure names its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.next(100) < percent
    }
}

const NODES: [&str; 5] = ["n-gw-w", "n-gw-h", "n-laptop", "n-phone", "n-tv"];
const GROUPS: [&str; 3] = ["a", "b", "c"];
const SITES: [&str; 2] = [WORKSHOP, HOME];

fn random_grant(r: &mut Rng, id: usize) -> Grant {
    let who = match r.next(4) {
        0 => Principal::Node(NODES[r.next(NODES.len())].into()),
        1 => Principal::SiteLan(SITES[r.next(2)].into()),
        _ => Principal::Group(GROUPS[r.next(3)].into()),
    };
    let site = SITES[r.next(2)];
    let action = if r.chance(70) {
        Action::Connect
    } else {
        Action::Discover
    };
    let mut g = grant(&format!("g{id}"), action, who, site, None);
    match r.next(4) {
        0 => {
            g.resource.service = Some(if site == WORKSHOP {
                "svc-workshop-printer".into()
            } else {
                "svc-home-printer".into()
            })
        }
        1 => g.resource.cidr = Some("192.168.51.50/32".parse().unwrap()),
        2 => {
            g.resource.protos = vec![Proto::Tcp];
            let from = [22u16, 80, 600][r.next(3)];
            g.resource.ports = vec![PortRange {
                from,
                to: from + [0u16, 100][r.next(2)],
            }];
        }
        _ => {}
    }
    if r.chance(12) {
        g.effect = Effect::Deny;
    } else if r.chance(10) {
        g.expires_at = Some(1_050 + r.next(200) as u64);
    }
    g
}

fn random_base(r: &mut Rng) -> Policy {
    let mut p = base_policy("t-prop");
    p.nodes = NODES
        .iter()
        .enumerate()
        .map(|(i, id)| {
            let (role, site) = match i {
                0 => (Role::Gateway, Some(WORKSHOP)),
                1 => (Role::Gateway, Some(HOME)),
                _ => (Role::Roaming, None),
            };
            let groups: Vec<&str> = GROUPS.iter().copied().filter(|_| r.chance(45)).collect();
            node(id, id, role, site, i as u8 + 1, &groups)
        })
        .collect();
    p.grants = (0..4 + r.next(10)).map(|i| random_grant(r, i)).collect();
    p
}

/// Change who may do what: grants, groups, members.
fn change_rules(r: &mut Rng, p: &mut Policy) {
    p.generation += 1;
    p.grants.retain(|_| !r.chance(25));
    for i in 0..r.next(5) {
        p.grants.push(random_grant(r, 100 + i));
    }
    for n in &mut p.nodes {
        n.groups.retain(|_| !r.chance(25));
        if r.chance(20) {
            let g = GROUPS[r.next(3)].to_string();
            if !n.groups.contains(&g) {
                n.groups.push(g);
            }
        }
    }
    if r.chance(15) {
        let gone = p.nodes.remove(r.next(p.nodes.len()));
        if r.chance(50) {
            p.revoked_nodes.push(gone.id);
        }
    }
    if r.chance(15) {
        let gone = p.services.remove(r.next(p.services.len()));
        p.grants
            .retain(|g| g.resource.service.as_deref() != Some(gone.id.as_str()));
    }
}

/// Change where things are, keeping their ids.
fn change_wiring(r: &mut Rng, p: &mut Policy) {
    if r.chance(60) && !p.services.is_empty() {
        let i = r.next(p.services.len());
        p.services[i].addr = "192.168.51.51".parse().unwrap();
        p.services[i].port = 80;
    }
    if r.chance(50) {
        let i = r.next(2);
        p.sites[i].exports[0].alias = Some("198.19.7.0/24".parse().unwrap());
    }
    if r.chance(30) {
        p.dns_suffix = "moved.internal".into();
    }
    if r.chance(30) && !p.nodes.is_empty() {
        let i = r.next(p.nodes.len());
        p.nodes[i].overlay_v4 = "198.18.9.9".parse().unwrap();
    }
}

type Question = (Action, &'static str, IpAddr, Option<Proto>, Option<u16>);

/// Every question the tests ask of a compiled policy.
fn questions() -> Vec<Question> {
    let mut out = vec![];
    for action in [Action::Connect, Action::Discover] {
        for site in SITES {
            for addr in ["192.168.51.50", "192.168.51.51"] {
                for (proto, port) in [
                    (Some(Proto::Tcp), Some(22)),
                    (Some(Proto::Tcp), Some(80)),
                    (Some(Proto::Tcp), Some(631)),
                    (Some(Proto::Udp), Some(631)),
                    (Some(Proto::Icmp), None),
                ] {
                    out.push((action, site, addr.parse().unwrap(), proto, port));
                }
            }
        }
    }
    out
}

fn allowed(c: &Compiled) -> Vec<bool> {
    let mut out = vec![];
    for node in NODES {
        for (action, site, addr, proto, port) in questions() {
            let t = Target {
                site,
                export: Some("lan"),
                addr,
                proto,
                port,
                service: None,
            };
            out.push(c.decide_for(node, action, &t).allow);
        }
        for svc in ["svc-workshop-printer", "svc-home-printer"] {
            out.push(
                c.policy
                    .services
                    .iter()
                    .find(|s| s.id == svc)
                    .is_some_and(|s| {
                        c.decide_for(node, Action::Connect, &c.service_target(s))
                            .allow
                    }),
            );
        }
        for site in SITES {
            out.push(c.may_reach_site(node, site));
        }
    }
    out
}

/// Whether the gateway firewall built from `c` would pass this from its LAN.
fn lan_passes(c: &Compiled, site: &str, daddr: IpAddr, proto: Proto, port: u16) -> bool {
    c.lan_rules(site).iter().any(|r| {
        r.daddr.contains(&daddr)
            && r.proto.is_none_or(|p| p == proto)
            && (r.ports.is_empty() || r.ports.iter().any(|(a, b)| (*a..=*b).contains(&port)))
    })
}

struct Net {
    secrets: TenantSecrets,
    base: SignedPolicy,
}

impl Net {
    fn new(base: &Policy) -> Net {
        let secrets = TenantSecrets::generate().unwrap();
        let mut base = base.clone();
        base.tenant = secrets.tenant.clone();
        let base = secrets.sign_policy(&base).unwrap();
        Net { secrets, base }
    }

    fn on_trial(&self, new: &Policy, confirm_by: u64) -> SignedPolicy {
        let mut new = new.clone();
        new.tenant = self.secrets.tenant.clone();
        new.trial = Some(Trial {
            base: self.base.full_digest(),
            confirm_by,
            checks: vec![],
        });
        let mut signed = self.secrets.sign_policy(&new).unwrap();
        signed.attach_base(&self.base);
        signed
    }

    fn accept(&self, sp: &SignedPolicy, now: u64) -> Result<Compiled, Reject> {
        Compiled::accept(sp, &self.secrets.bundle(), None, now)
    }

    fn verdict(&self, sp: &mut SignedPolicy, keep: bool) {
        let v = self
            .secrets
            .sign_verdict(&sp.trial_subject(), keep)
            .unwrap();
        sp.verdicts.push(v);
    }
}

#[test]
fn the_fallback_is_what_both_policies_allow() {
    for seed in 1..=600u64 {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let base = random_base(&mut r);
        let mut new = base.clone();
        change_rules(&mut r, &mut new);

        let net = Net::new(&base);
        let tenant = net.secrets.tenant.clone();
        let sp = net.on_trial(&new, 1_100);
        let now = 1_000 + r.next(99) as u64;
        let on_trial = net.accept(&sp, now).unwrap();
        let fallback = net.accept(&sp, 1_200).unwrap();

        let mut plain_base = base.clone();
        plain_base.tenant = tenant.clone();
        let mut plain_new = new.clone();
        plain_new.tenant = tenant;
        let b = Compiled::from_policy(plain_base, &[], 1_200);
        let n = Compiled::from_policy(plain_new.clone(), &[], 1_200);

        // On trial it is exactly the new policy.
        assert_eq!(
            allowed(&on_trial),
            allowed(&Compiled::from_policy(plain_new, &[], now)),
            "seed {seed}"
        );
        // Fallen back it is exactly both.
        let both: Vec<bool> = allowed(&b)
            .into_iter()
            .zip(allowed(&n))
            .map(|(x, y)| x && y)
            .collect();
        let got = allowed(&fallback);
        for (i, (g, e)) in got.iter().zip(&both).enumerate() {
            // A route needs a rule in each; the two need not be the same rule.
            assert_eq!(g, e, "seed {seed}, question {i}");
        }
        for site in SITES {
            for daddr in ["198.19.1.50", "198.19.2.50", "198.19.1.51"] {
                let daddr: IpAddr = daddr.parse().unwrap();
                for port in [22, 80, 631] {
                    for proto in [Proto::Tcp, Proto::Udp] {
                        if lan_passes(&fallback, site, daddr, proto, port) {
                            assert!(
                                lan_passes(&b, site, daddr, proto, port)
                                    && lan_passes(&n, site, daddr, proto, port),
                                "seed {seed}: {site} LAN to {daddr}:{port}"
                            );
                        }
                    }
                }
            }
        }
        // The clock reaching the deadline gives the same thing as a restart.
        let mut ticked = on_trial.clone();
        ticked.advance(1_200);
        assert_eq!(allowed(&ticked), got, "seed {seed}");
        assert_eq!(ticked.trial.unwrap().status, TrialStatus::Reverted);
    }
}

#[test]
fn the_fallback_takes_its_wiring_from_the_base() {
    for seed in 1..=600u64 {
        let mut r = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03));
        let base = random_base(&mut r);
        let mut rules_only = base.clone();
        change_rules(&mut r, &mut rules_only);
        let mut rewired = rules_only.clone();
        change_wiring(&mut r, &mut rewired);

        let net = Net::new(&base);
        let a = net
            .accept(&net.on_trial(&rules_only, 1_100), 1_200)
            .unwrap();
        let b = net.accept(&net.on_trial(&rewired, 1_100), 1_200).unwrap();
        assert_eq!(allowed(&a), allowed(&b), "seed {seed}");
        assert_eq!(a.policy.services, b.policy.services, "seed {seed}");
        assert_eq!(a.policy.sites, b.policy.sites, "seed {seed}");
        assert_eq!(a.policy.dns_suffix, b.policy.dns_suffix);
        for (id, n) in &b.nodes {
            assert_eq!(n.overlay_v4, base.node(id).unwrap().overlay_v4);
        }
    }
}

#[test]
fn verdicts_decide_and_a_drop_wins() {
    let base = two_site_policy("t");
    let mut new = base.clone();
    new.generation += 1;
    new.services[0].addr = "192.168.51.99".parse().unwrap();
    let net = Net::new(&base);
    let sp = net.on_trial(&new, 1_100);
    let moved = |c: &Compiled| c.policy.services[0].addr.to_string() == "192.168.51.99";
    let status = |c: &Compiled| c.trial.as_ref().unwrap().status;

    let open = net.accept(&sp, 1_050).unwrap();
    assert!(moved(&open));
    assert_eq!(status(&open), TrialStatus::OnTrial);
    assert!(!moved(open.fallback().unwrap()));
    assert_eq!(open.next_deadline(), Some(1_100));

    let mut kept = sp.clone();
    net.verdict(&mut kept, true);
    // A late keep moves a node that had fallen back forward again.
    let c = net.accept(&kept, 2_000).unwrap();
    assert!(moved(&c));
    assert_eq!(status(&c), TrialStatus::Kept);

    let mut both = kept.clone();
    net.verdict(&mut both, false);
    assert!(!moved(&net.accept(&both, 1_050).unwrap()));

    // A copy without the drop cannot make it be forgotten.
    let mut replayed = kept.clone();
    replayed.merge_verdicts(&both);
    assert!(!moved(&net.accept(&replayed, 1_050).unwrap()));
}

#[test]
fn verdicts_for_something_else_are_ignored() {
    let base = two_site_policy("t");
    let mut new = base.clone();
    new.generation += 1;
    let net = Net::new(&base);
    let mut sp = net.on_trial(&new, 1_100);
    let stranger = TenantSecrets::generate().unwrap();
    sp.verdicts
        .push(stranger.sign_verdict(&sp.trial_subject(), true).unwrap());
    sp.verdicts
        .push(net.secrets.sign_verdict("another policy", true).unwrap());
    // Edited after signing: the signature no longer covers it.
    let mut edited = net
        .secrets
        .sign_verdict(&sp.trial_subject(), false)
        .unwrap();
    edited.payload = net
        .secrets
        .sign_verdict(&sp.trial_subject(), true)
        .unwrap()
        .payload;
    sp.verdicts.push(edited);
    let mut pruned = sp.clone();
    pruned.prune_verdicts(&net.secrets.bundle());
    assert!(pruned.verdicts.is_empty(), "junk was kept");
    let mut real = sp.clone();
    net.verdict(&mut real, true);
    net.verdict(&mut real, true);
    net.verdict(&mut real, false);
    real.prune_verdicts(&net.secrets.bundle());
    assert_eq!(real.verdicts.len(), 2, "one keep and one drop");
    let c = net.accept(&sp, 1_050).unwrap();
    assert_eq!(c.trial.unwrap().status, TrialStatus::OnTrial);
}

#[test]
fn a_trial_needs_the_base_it_names() {
    let base = two_site_policy("t");
    let mut new = base.clone();
    new.generation += 2;
    let net = Net::new(&base);
    let good = net.on_trial(&new, 1_100);

    let mut none = good.clone();
    none.base = None;
    assert_eq!(net.accept(&none, 1_050).unwrap_err().code, Code::Invalid);

    let mut other = base.clone();
    other.tenant = net.secrets.tenant.clone();
    other.generation += 1;
    let mut swapped = good.clone();
    swapped.attach_base(&net.secrets.sign_policy(&other).unwrap());
    assert_eq!(net.accept(&swapped, 1_050).unwrap_err().code, Code::Invalid);

    let late = net.on_trial(&new, 1_000 + MAX_TRIAL_SECS + 1);
    assert_eq!(net.accept(&late, 1_050).unwrap_err().code, Code::Invalid);
}

#[test]
fn revocation_survives_the_fallback() {
    let base = two_site_policy("t");
    let mut new = base.clone();
    new.generation += 1;
    new.nodes.retain(|n| n.id != "n-laptop");
    new.revoked_nodes.push("n-laptop".into());
    let net = Net::new(&base);
    let fallback = net.accept(&net.on_trial(&new, 1_100), 1_200).unwrap();
    assert!(!fallback.is_member("n-laptop"));
    assert!(fallback.policy.revoked_nodes.contains(&"n-laptop".into()));
}

#[test]
fn lan_rules_intersect_by_prefix_and_port() {
    use crate::rules::{intersect, LanRule};
    let rule = |d: &str, proto, ports: &[(u16, u16)]| LanRule {
        daddr: d.parse::<IpNet>().unwrap(),
        proto,
        ports: ports.to_vec(),
    };
    let wide = [rule("198.19.1.0/24", None, &[])];
    let narrow = [rule("198.19.1.50/32", Some(Proto::Tcp), &[(600, 700)])];
    assert_eq!(intersect(&wide, &narrow), narrow);
    let other = [rule("198.19.1.50/32", Some(Proto::Tcp), &[(650, 800)])];
    assert_eq!(intersect(&narrow, &other)[0].ports, vec![(650, 700)]);
    let udp = [rule("198.19.1.0/24", Some(Proto::Udp), &[])];
    assert!(intersect(&narrow, &udp).is_empty());
}

#[test]
fn must_reach_is_checked_on_paper() {
    use crate::impact::{must_reach, Guard};
    let c = |p: &Policy| Compiled::from_policy(p.clone(), &[], 1_100);
    let base = two_site_policy("t");
    let guard = Guard {
        id: "guard1".into(),
        who: Principal::Group("operators".into()),
        site: WORKSHOP.into(),
        service: Some("svc-workshop-printer".into()),
        always: true,
    };
    let check = |new: &Policy, me: Option<&str>| {
        must_reach(
            &c(&base),
            &c(new),
            &c(&base),
            std::slice::from_ref(&guard),
            me,
        )
    };
    let same = check(&base, Some("n-laptop"));
    assert!(same.lost.is_empty());
    assert_eq!(same.paths.len(), 1);
    assert_eq!(same.paths[0].node, "n-laptop");

    let mut no_rule = base.clone();
    no_rule.grants.retain(|g| g.id != "g-conn-w");
    assert_eq!(check(&no_rule, None).lost[0].0, "svc-workshop-printer");
    assert!(!check(&no_rule, Some("n-laptop")).lost.is_empty());

    // Taking the last device out of the group loses the rule as well.
    let mut no_group = base.clone();
    no_group.nodes[2].groups.clear();
    assert!(check(&no_group, None).lost[0].1.contains("no device"));

    let mut gone = base.clone();
    gone.services.remove(0);
    gone.grants
        .retain(|g| g.resource.service.as_deref() != Some("svc-workshop-printer"));
    assert!(check(&gone, None).lost[0].1.contains("gone"));
}

/// `cargo test -p outsy-policy --release -- --ignored --nocapture`: what a
/// trial costs at a thousand devices.
#[test]
#[ignore = "a measurement, not a check"]
fn a_thousand_nodes() {
    let mut base = two_site_policy("t");
    for i in 0..1_000u32 {
        let mut n = node(
            &format!("n-{i:020}"),
            &format!("device-{i}"),
            Role::Roaming,
            None,
            1,
            &["operators"],
        );
        n.overlay_v4 = std::net::Ipv4Addr::from(0xC612_0100 + i);
        n.overlay_v6 = std::net::Ipv6Addr::from(0xfd5a_1111_2222_u128 << 80 | u128::from(i + 100));
        base.nodes.push(n);
    }
    let mut new = base.clone();
    new.generation += 1;
    let net = Net::new(&base);
    let plain = serde_json::to_vec(&net.base).unwrap().len();
    let sp = net.on_trial(&new, 1_100);
    let trial = serde_json::to_vec(&sp).unwrap().len();
    let started = std::time::Instant::now();
    let c = net.accept(&sp, 1_050).unwrap();
    let accept = started.elapsed();
    assert!(c.fallback().is_some());
    println!("1,003 nodes: plain {plain} bytes, on trial {trial} bytes, accepted in {accept:?}");
}
