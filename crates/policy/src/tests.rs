use super::*;
use crate::fixture::*;
use outsy_trust::TenantSecrets;

fn compiled() -> Compiled {
    Compiled::from_policy(two_site_policy("t-1"), &[], 1_100)
}

#[test]
fn fixture_validates() {
    assert_eq!(validate(&two_site_policy("t-1"), 1_100), vec![]);
}

#[test]
fn same_ip_same_name_in_two_sites_get_distinct_aliases() {
    let c = compiled();
    let a = c.service_alias(&c.policy.services[0]);
    let b = c.service_alias(&c.policy.services[1]);
    assert_eq!(a.to_string(), "198.19.1.50");
    assert_eq!(b.to_string(), "198.19.2.50");
    let (m, real) = c.resolve_alias("198.19.2.50".parse().unwrap()).unwrap();
    assert_eq!(m.site, HOME);
    assert_eq!(real.to_string(), "192.168.51.50");
}

#[test]
fn grants_are_scoped_to_site_and_service() {
    let c = compiled();
    let laptop = c.nodes.get("n-laptop").unwrap();
    let who = crate::rules::principals(laptop);
    let w = &c.policy.services[0];
    let h = &c.policy.services[1];
    assert!(c.decide(&who, Action::Connect, &c.service_target(w)).allow);
    // same IP, same port, other site: denied
    let d = c.decide(&who, Action::Connect, &c.service_target(h));
    assert!(!d.allow);
    assert_eq!(d.reason, Reason::NoGrant);
    // discovery is a separate permission
    assert!(c
        .visible_services("n-laptop")
        .iter()
        .all(|s| s.site == WORKSHOP));
}

#[test]
fn deny_overrides_allow() {
    let mut p = two_site_policy("t-1");
    let mut d = grant(
        "g-deny",
        Action::Connect,
        Principal::Node("n-laptop".into()),
        WORKSHOP,
        None,
    );
    d.effect = Effect::Deny;
    p.grants.push(d);
    let c = Compiled::from_policy(p, &[], 1_100);
    let who = crate::rules::principals(c.nodes.get("n-laptop").unwrap());
    let r = c.decide(
        &who,
        Action::Connect,
        &c.service_target(&c.policy.services[0]),
    );
    assert_eq!(r.reason, Reason::DeniedBy("g-deny".into()));
}

#[test]
fn site_lan_principal_only_for_gateways() {
    let c = compiled();
    let laptop = c.nodes.get("n-laptop").unwrap();
    assert!(!crate::rules::principals(laptop)
        .iter()
        .any(|p| matches!(p, Principal::SiteLan(_))));
    let gw = c.nodes.get("n-gw-h").unwrap();
    assert!(crate::rules::principals(gw).contains(&Principal::SiteLan(HOME.into())));
    // home LAN reaches the workshop printer but there is no reverse grant
    let who = crate::rules::principals(gw);
    assert!(
        c.decide(
            &who,
            Action::Connect,
            &c.service_target(&c.policy.services[0])
        )
        .allow
    );
    let who_w = crate::rules::principals(c.nodes.get("n-gw-w").unwrap());
    assert!(
        !c.decide(
            &who_w,
            Action::Connect,
            &c.service_target(&c.policy.services[1])
        )
        .allow
    );
}

#[test]
fn validation_catches_overlapping_aliases_and_pool_collisions() {
    let mut p = two_site_policy("t-1");
    p.sites[1].exports[0].alias = p.sites[0].exports[0].alias;
    let issues = validate(&p, 1_100);
    assert!(
        issues
            .iter()
            .any(|i| i.message.contains("overlaps an alias")),
        "{issues:?}"
    );

    let mut p = two_site_policy("t-1");
    p.sites[0].exports[0].cidr = "198.18.5.0/24".parse().unwrap();
    p.services[0].addr = "198.18.5.50".parse().unwrap();
    let issues = validate(&p, 1_100);
    assert!(
        issues
            .iter()
            .any(|i| i.message.contains("collides with the overlay/alias pools")),
        "{issues:?}"
    );
}

#[test]
fn retired_alias_cannot_be_reassigned() {
    let mut p = two_site_policy("t-1");
    p.retired_aliases.push("198.19.2.0/24".parse().unwrap());
    assert!(validate(&p, 1_100)
        .iter()
        .any(|i| i.message.contains("retired")));
    let next = allocate_alias(
        p.alias_pool_v4,
        24,
        &[
            "198.19.0.0/24".parse().unwrap(),
            "198.19.1.0/24".parse().unwrap(),
        ],
        &p.retired_aliases,
    )
    .unwrap();
    assert_eq!(next.to_string(), "198.19.3.0/24");
}

#[test]
fn accept_rejects_stale_expired_and_other_tenants() {
    let t = TenantSecrets::generate().unwrap();
    let b = t.bundle();
    let mut p = two_site_policy(&t.tenant);
    p.generation = 5;
    let sp = t.sign_policy(&p).unwrap();
    assert!(Compiled::accept(&sp, &b, Some((0, 5)), 1_100).is_ok());
    assert_eq!(
        Compiled::accept(&sp, &b, Some((5, 6)), 1_100)
            .unwrap_err()
            .code,
        Code::Stale
    );
    assert_eq!(
        Compiled::accept(&sp, &b, None, 99_999).unwrap_err().code,
        Code::PolicyExpired
    );
    let other = TenantSecrets::generate().unwrap();
    assert_eq!(
        Compiled::accept(&sp, &other.bundle(), None, 1_100)
            .unwrap_err()
            .code,
        Code::AuthFailed
    );
}

#[test]
fn revoked_nodes_are_not_members() {
    let mut p = two_site_policy("t-1");
    p.revoked_nodes.push("n-laptop".into());
    let c = Compiled::from_policy(p, &[], 1_100);
    assert!(!c.is_member("n-laptop"));
}

#[test]
fn ambiguous_invite_claims_are_void() {
    use outsy_trust::InviteSecret;
    let inv = InviteSecret::generate();
    let mut p = two_site_policy("t-1");
    p.invites.push(Invite {
        id: inv.id.clone(),
        public_key: inv.public_key(),
        role: Role::Roaming,
        site: None,
        name: "phone".into(),
        groups: vec![],
        expires_at: 5_000,
        overlay_v4: "198.18.0.9".parse().unwrap(),
        overlay_v6: "fd5a:1111:2222::9".parse().unwrap(),
    });
    let one = inv.prove("t-1", "n-a");
    let c = Compiled::from_policy(p.clone(), std::slice::from_ref(&one), 1_100);
    assert!(c.is_member("n-a"));
    let two = inv.prove("t-1", "n-b");
    let c = Compiled::from_policy(p.clone(), &[one, two], 1_100);
    assert!(!c.is_member("n-a") && !c.is_member("n-b"));
    // a claim past its grace period grants nothing
    let late = 5_000 + outsy_model::CLAIM_GRACE_SECS;
    let c = Compiled::from_policy(p, &[inv.prove("t-1", "n-a")], late);
    assert!(!c.is_member("n-a"));
}

#[test]
fn lease_is_bound_to_the_boottime_clock() {
    let l = Lease::new(1_000 + 3600, 1_000);
    assert!(!l.expired());
    assert!(l.remaining() > 3590);
    assert!(Lease::with_remaining(0).expired());
}

mod operator {
    use super::*;
    use crate::impact::*;

    fn contractor_policy() -> Policy {
        let mut p = two_site_policy("t-1");
        p.nodes.push(node(
            "n-c",
            "carol",
            Role::Roaming,
            None,
            9,
            &["contractors"],
        ));
        p
    }

    fn guard(service: Option<&str>) -> Guard {
        Guard {
            id: "guard1".into(),
            who: Principal::Group("contractors".into()),
            site: WORKSHOP.into(),
            service: service.map(Into::into),
            always: false,
        }
    }

    fn compile(p: &Policy) -> Compiled {
        Compiled::from_policy(p.clone(), &[], 1_100)
    }

    #[test]
    fn temporary_grants_end_and_are_explained() {
        let mut p = contractor_policy();
        let who = [Principal::Group("contractors".into())];
        let mut g = grant(
            "g-temp",
            Action::Connect,
            who[0].clone(),
            WORKSHOP,
            Some("svc-workshop-printer"),
        );
        g.expires_at = Some(1_200);
        p.grants.push(g);
        let mut c = compile(&p);
        let svc = p
            .services
            .iter()
            .find(|s| s.id == "svc-workshop-printer")
            .unwrap();
        assert!(
            c.decide(&who, Action::Connect, &c.service_target(svc))
                .allow
        );
        assert!(!c.advance(1_199));
        assert!(c.advance(1_200));
        assert!(
            !c.decide(&who, Action::Connect, &c.service_target(svc))
                .allow
        );
        assert_eq!(
            c.expired_grant_for("n-c", Action::Connect, &c.service_target(svc))
                .unwrap()
                .id,
            "g-temp"
        );
        // A node that starts after the end never honors it.
        let late = Compiled::from_policy(p.clone(), &[], 1_200);
        assert!(
            !late
                .decide(&who, Action::Connect, &late.service_target(svc))
                .allow
        );
        // A deny that lapses would open access silently.
        p.grants.last_mut().unwrap().effect = Effect::Deny;
        assert!(validate(&p, 1_100)
            .iter()
            .any(|i| i.message.contains("deny grant may not expire")));
    }

    #[test]
    fn impact_names_who_gains_and_loses() {
        let old = contractor_policy();
        let mut new = old.clone();
        new.grants.push(grant(
            "g9",
            Action::Connect,
            Principal::Group("contractors".into()),
            WORKSHOP,
            Some("svc-workshop-printer"),
        ));
        let i = impact(&compile(&old), &compile(&new));
        assert!(i
            .gained
            .iter()
            .any(|a| a.who == "carol" && a.can == "connect"));
        assert!(i.lost.is_empty());
        let back = impact(&compile(&new), &compile(&old));
        assert_eq!(back.lost, i.gained);
        assert!(impact(&compile(&old), &compile(&old)).is_empty());
    }

    #[test]
    fn guards_catch_direct_indirect_and_network_wide_access() {
        let ok = contractor_policy();
        assert!(violations(&compile(&ok), &[guard(None)]).is_empty());
        // Through a service rule.
        let mut p = ok.clone();
        p.grants.push(grant(
            "g9",
            Action::Connect,
            Principal::Group("contractors".into()),
            WORKSHOP,
            Some("svc-workshop-printer"),
        ));
        assert!(!violations(&compile(&p), &[guard(Some("svc-workshop-printer"))]).is_empty());
        // Through a rule for the whole network.
        let mut p = ok.clone();
        p.grants.push(grant(
            "g9",
            Action::Connect,
            Principal::Group("contractors".into()),
            WORKSHOP,
            None,
        ));
        assert!(!violations(&compile(&p), &[guard(None)]).is_empty());
        assert!(!violations(&compile(&p), &[guard(Some("svc-workshop-printer"))]).is_empty());
        // A site-wide deny satisfies the guard.
        let mut deny = grant(
            "g10",
            Action::Connect,
            Principal::Group("contractors".into()),
            WORKSHOP,
            None,
        );
        deny.effect = Effect::Deny;
        p.grants.push(deny);
        assert!(violations(
            &compile(&p),
            &[guard(None), guard(Some("svc-workshop-printer"))]
        )
        .is_empty());
        // Because the same person also joined an allowed group.
        let mut p = ok;
        p.nodes.last_mut().unwrap().groups.push("operators".into());
        let v = violations(&compile(&p), &[guard(None)]);
        assert!(v.iter().any(|m| m.contains("carol")), "{v:?}");
    }

    #[test]
    fn rollback_restores_rules_but_never_a_revoked_device() {
        let old = contractor_policy();
        let mut cur = old.clone();
        cur.generation = 7;
        cur.grants.clear();
        cur.nodes.retain(|n| n.id != "n-c");
        cur.revoked_nodes.push("n-c".into());
        cur.nodes.push(node(
            "n-new",
            "dave",
            Role::Roaming,
            None,
            10,
            &["operators"],
        ));
        let p = restore_rules(&cur, &old, 1_100);
        assert_eq!(p.grants, old.grants);
        assert_eq!(
            p.generation, 7,
            "signing moves the generation forward, never back"
        );
        let c = compile(&p);
        assert!(!c.is_member("n-c"));
        assert!(c.is_member("n-new"));
    }
}

mod delegation {
    use super::*;
    use outsy_model::{Invite, CLAIM_GRACE_SECS};
    use outsy_trust::{InviteSecret, Scope, SignedPolicy, TrustError};

    fn invite(sec: &InviteSecret, expires_at: u64) -> Invite {
        Invite {
            id: sec.id.clone(),
            public_key: sec.public_key(),
            role: outsy_model::Role::Roaming,
            site: None,
            name: "tablet".into(),
            groups: vec!["operators".into()],
            expires_at,
            overlay_v4: "198.18.0.77".parse().unwrap(),
            overlay_v6: "fd5a:1111:2222::77".parse().unwrap(),
        }
    }

    #[test]
    fn a_redeemed_invite_outlives_its_expiry_for_the_grace_period_only() {
        let sec = InviteSecret::generate();
        let mut p = two_site_policy("t-1");
        p.invites.push(invite(&sec, 1_300));
        let mut claim = sec.prove("t-1", "n-tablet");
        claim.redeemed_at = Some(1_060);
        let claims = [claim.clone()];
        let member = |now| Compiled::from_policy(p.clone(), &claims, now).is_member("n-tablet");
        assert!(member(1_100));
        assert!(member(1_300 + 3_600), "an hour after the invite expired");
        assert!(member(1_060 + CLAIM_GRACE_SECS - 1));
        assert!(!member(1_060 + CLAIM_GRACE_SECS));
        // A coordinator cannot stretch it by claiming a later redemption.
        claim.redeemed_at = Some(u64::MAX);
        let late = 1_300 + MAX_SKEW_SECS + CLAIM_GRACE_SECS;
        assert!(!Compiled::from_policy(p.clone(), &[claim], late).is_member("n-tablet"));
    }

    #[test]
    fn adopting_a_claim_lists_the_member_and_retires_the_invite() {
        let sec = InviteSecret::generate();
        let mut p = two_site_policy("t-1");
        p.invites.push(invite(&sec, 1_300));
        let mut claim = sec.prove("t-1", "n-tablet");
        claim.redeemed_at = Some(1_060);
        let added = adopt_claims(&mut p, &[claim], 1_100);
        assert_eq!(added, vec!["n-tablet".to_string()]);
        assert!(p.invites.is_empty());
        let n = p.nodes.iter().find(|n| n.id == "n-tablet").unwrap();
        assert_eq!(n.invited.as_ref().unwrap().at, 1_060);
        assert_eq!(validate(&p, 1_100), vec![]);
    }

    fn refused(r: Result<SignedPolicy, TrustError>, why: &str) {
        let e = r.expect_err(why).to_string();
        assert!(e.contains(why), "{e}");
    }

    #[test]
    fn an_operator_changes_only_what_the_root_gave_it() {
        let t = TenantSecrets::generate().unwrap();
        let b = t.bundle();
        let mut root = two_site_policy(&t.tenant);
        root.generation = 5;
        let base = t.sign_policy(&root).unwrap();
        let (_, op) = t
            .issue_operator(vec![Scope::Members, Scope::Lease], 1_000, u64::MAX)
            .unwrap();
        let next = |f: &dyn Fn(&mut Policy)| {
            let mut p = root.clone();
            p.generation = 6;
            f(&mut p);
            op.sign_policy(&b, &base, &p)
        };

        let renewed = next(&|p| {
            p.expires_at += 500;
            p.revoked_nodes.push("n-laptop".into());
            p.nodes.retain(|n| n.id != "n-laptop");
        })
        .unwrap();
        let c = Compiled::accept(&renewed, &b, Some((5, 5)), 1_100).unwrap();
        assert_eq!((c.root_generation, c.policy.generation), (5, 6));

        refused(
            next(&|p| p.overlay_v4 = "10.0.0.0/16".parse().unwrap()),
            "address ranges",
        );
        refused(next(&|p| p.grants.clear()), "grants");
        refused(next(&|p| p.sites.clear()), "sites");
        refused(
            next(&|p| p.nodes.retain(|n| n.role != outsy_model::Role::Gateway)),
            "gateways",
        );
        refused(next(&|p| p.control = vec!["evil:1".into()]), "addresses");
        refused(
            next(&|p| p.revoked_operators.push("o-x".into())),
            "operators",
        );
        refused(next(&|p| p.generation = 5), "generation");

        // A newer root policy wins, whatever number the operator reached.
        let mut high = root.clone();
        high.generation = 900;
        let high = op.sign_policy(&b, &base, &high).unwrap();
        let c = Compiled::accept(&high, &b, Some((5, 6)), 1_100).unwrap();
        let mut newer_root = root.clone();
        newer_root.generation = 7;
        let newer_root = t.sign_policy(&newer_root).unwrap();
        let held = Some((c.root_generation, c.policy.generation));
        assert!(Compiled::accept(&newer_root, &b, held, 1_100).is_ok());
    }

    #[test]
    fn a_revoked_operator_is_refused_everywhere() {
        let t = TenantSecrets::generate().unwrap();
        let b = t.bundle();
        let (cert, op) = t
            .issue_operator(vec![Scope::Members], 1_000, u64::MAX)
            .unwrap();
        let mut root = two_site_policy(&t.tenant);
        root.generation = 5;
        let before = t.sign_policy(&root).unwrap();
        let mut change = root.clone();
        change.generation = 6;
        let old = op.sign_policy(&b, &before, &change).unwrap();

        root.generation = 7;
        root.revoked_operators.push(cert.id.clone());
        let revocation = t.sign_policy(&root).unwrap();
        let c = Compiled::accept(&revocation, &b, Some((5, 6)), 1_100).unwrap();
        let held = Some((c.root_generation, c.policy.generation));

        // Its next policy, built on the revocation, is refused outright...
        let mut next = root.clone();
        next.generation = 8;
        refused(op.sign_policy(&b, &revocation, &next), "was revoked");
        // ...and one built on the older root no longer counts.
        assert_eq!(
            Compiled::accept(&old, &b, held, 1_100).unwrap_err().code,
            Code::Stale
        );
    }

    #[test]
    fn an_operator_cannot_outlive_its_certificate() {
        let t = TenantSecrets::generate().unwrap();
        let b = t.bundle();
        let (_, op) = t.issue_operator(vec![Scope::Lease], 1_000, 2_000).unwrap();
        let root = two_site_policy(&t.tenant);
        let base = t.sign_policy(&root).unwrap();
        let mut p = root.clone();
        p.generation += 1;
        p.expires_at = 2_001;
        refused(op.sign_policy(&b, &base, &p), "expires before");
    }
}
