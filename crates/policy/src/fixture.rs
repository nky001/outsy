//! The canonical overlap scenario used by unit tests, the lab and the CLI
//! self-tests: two sites using the same LAN prefix, each with a printer at
//! `.50` that is called `printer`, plus a roaming laptop.

use outsy_model::*;

pub const WORKSHOP: &str = "s-workshop";
pub const HOME: &str = "s-home";

pub fn base_policy(tenant: &str) -> Policy {
    Policy {
        version: POLICY_VERSION,
        tenant: tenant.into(),
        generation: 1,
        issued_at: 1_000,
        expires_at: 1_000 + 3600,
        dns_suffix: "outsy.internal".into(),
        overlay_v4: "198.18.0.0/16".parse().unwrap(),
        alias_pool_v4: "198.19.0.0/16".parse().unwrap(),
        overlay_v6: "fd5a:1111:2222::/48".parse().unwrap(),
        min_profile: SecurityProfile::HybridStrict,
        sites: vec![
            Site {
                id: WORKSHOP.into(),
                name: "workshop".into(),
                endpoints: vec![],
                exports: vec![Export {
                    id: "lan".into(),
                    cidr: "192.168.51.0/24".parse().unwrap(),
                    alias: Some("198.19.1.0/24".parse().unwrap()),
                    interface: "lan0".into(),
                    nat: true,
                }],
            },
            Site {
                id: HOME.into(),
                name: "home".into(),
                endpoints: vec![],
                exports: vec![Export {
                    id: "lan".into(),
                    cidr: "192.168.51.0/24".parse().unwrap(),
                    alias: Some("198.19.2.0/24".parse().unwrap()),
                    interface: "lan0".into(),
                    nat: true,
                }],
            },
        ],
        nodes: vec![],
        invites: vec![],
        grants: vec![],
        services: vec![
            svc("svc-workshop-printer", "printer", WORKSHOP),
            svc("svc-home-printer", "printer", HOME),
        ],
        retired_aliases: vec![],
        revoked_nodes: vec![],
        revoked_operators: vec![],
        control: vec![],
        trial: None,
        pq_signer: None,
    }
}

fn svc(id: &str, name: &str, site: &str) -> Service {
    Service {
        id: id.into(),
        name: name.into(),
        site: site.into(),
        export: "lan".into(),
        addr: "192.168.51.50".parse().unwrap(),
        port: 631,
        proto: Proto::Tcp,
        dns_sd: Some("_ipp._tcp".into()),
        device_identity: None,
    }
}

pub fn node(id: &str, name: &str, role: Role, site: Option<&str>, n: u8, groups: &[&str]) -> Node {
    Node {
        id: id.into(),
        name: name.into(),
        role,
        site: site.map(|s| s.to_string()),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        overlay_v4: format!("198.18.0.{n}").parse().unwrap(),
        overlay_v6: format!("fd5a:1111:2222::{n:x}").parse().unwrap(),
        source_prefixes: vec![],
        invited: None,
    }
}

pub fn grant(id: &str, action: Action, who: Principal, site: &str, service: Option<&str>) -> Grant {
    Grant {
        id: id.into(),
        effect: Effect::Allow,
        principals: vec![who],
        action,
        resource: Resource {
            site: site.into(),
            service: service.map(|s| s.into()),
            ..Default::default()
        },
        expires_at: None,
    }
}

/// Policy with gateways `gw-w`, `gw-h`, roaming `laptop` in group `operators`.
/// The laptop may discover and connect to the *workshop* printer only.
pub fn two_site_policy(tenant: &str) -> Policy {
    let mut p = base_policy(tenant);
    p.nodes = vec![
        node(
            "n-gw-w",
            "gw-workshop",
            Role::Gateway,
            Some(WORKSHOP),
            1,
            &[],
        ),
        node("n-gw-h", "gw-home", Role::Gateway, Some(HOME), 2, &[]),
        node("n-laptop", "laptop", Role::Roaming, None, 3, &["operators"]),
    ];
    let ops = Principal::Group("operators".into());
    p.grants = vec![
        grant(
            "g-disc-w",
            Action::Discover,
            ops.clone(),
            WORKSHOP,
            Some("svc-workshop-printer"),
        ),
        grant(
            "g-conn-w",
            Action::Connect,
            ops,
            WORKSHOP,
            Some("svc-workshop-printer"),
        ),
        // two-way: the home LAN may reach the workshop printer, nothing reverse
        grant(
            "g-home-lan",
            Action::Connect,
            Principal::SiteLan(HOME.into()),
            WORKSHOP,
            Some("svc-workshop-printer"),
        ),
        grant(
            "g-home-lan-d",
            Action::Discover,
            Principal::SiteLan(HOME.into()),
            WORKSHOP,
            Some("svc-workshop-printer"),
        ),
    ];
    p
}
