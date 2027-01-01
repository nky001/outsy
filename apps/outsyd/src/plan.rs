//! Compile the accepted policy into the host-change plan for this node.
//!
//! Least route: a node only gets routes to the alias blocks of sites it may
//! actually connect to, so a path that policy forbids fails immediately with
//! "network unreachable" instead of reaching the gateway only to be dropped.

use ipnet::IpNet;
use outsy_model::*;
use outsy_node::NodeConfig;
use outsy_platform::plan::*;
use outsy_policy::Compiled;

pub fn build_plan(c: &Compiled, me: &Node, cfg: &NodeConfig) -> Plan {
    let mut routes: Vec<RouteSpec> = vec![
        RouteSpec {
            dst: IpNet::V4(c.policy.overlay_v4),
            src: Some(me.overlay_v4.into()),
        },
        RouteSpec {
            dst: IpNet::V6(c.policy.overlay_v6),
            src: Some(me.overlay_v6.into()),
        },
    ];
    let my_site = me.site.as_deref();
    for s in &c.policy.sites {
        if Some(s.id.as_str()) == my_site {
            continue;
        }
        if !c.may_reach_site(&me.id, &s.id) {
            continue;
        }
        for e in &s.exports {
            match (&e.cidr, &e.alias) {
                (IpNet::V4(_), Some(a)) => routes.push(RouteSpec {
                    dst: IpNet::V4(*a),
                    src: Some(me.overlay_v4.into()),
                }),
                (IpNet::V6(_), _) => routes.push(RouteSpec {
                    dst: e.cidr,
                    src: Some(me.overlay_v6.into()),
                }),
                _ => {}
            }
        }
    }

    let gateway = match (me.role, my_site, &cfg.net.lan_interface) {
        (Role::Gateway, Some(site_id), Some(lan)) => {
            let site = c.policy.site(site_id);
            let exports: Vec<ExportSpec> = site
                .map(|s| {
                    s.exports
                        .iter()
                        .map(|e| ExportSpec {
                            cidr: e.cidr,
                            nat: e.nat,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let allows = c
                .lan_rules(site_id)
                .into_iter()
                .map(|r| LanAllow {
                    daddr: r.daddr,
                    proto: r.proto,
                    ports: r.ports,
                })
                .collect();
            Some(GatewaySpec {
                lan_iface: lan.clone(),
                exports,
                lan_allows: allows,
            })
        }
        _ => None,
    };

    let dns = Some(DnsSpec {
        server: cfg.net.dns_listen,
        domain: c.policy.dns_suffix.clone(),
    });
    Plan {
        id: format!("g{}-{}", c.policy.generation, c.digest),
        generation: c.policy.generation,
        valid_until: c.policy.expires_at,
        tun: TunSpec {
            name: cfg.net.tun.clone(),
            mtu: cfg.net.mtu,
            addrs: vec![
                IpNet::V4(ipnet::Ipv4Net::new(me.overlay_v4, 32).unwrap_or_default()),
                IpNet::V6(ipnet::Ipv6Net::new(me.overlay_v6, 128).unwrap_or_default()),
            ],
            owner_uid: None,
        },
        routes,
        gateway,
        dns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use outsy_policy::fixture::*;

    fn cfg(role: &str) -> NodeConfig {
        NodeConfig::from_toml(&format!(
            "name='x'\nrole='{role}'\n[net]\nlan_interface='lan0'\nlisten='0.0.0.0:1'\n"
        ))
        .unwrap()
    }

    #[test]
    fn roaming_gets_routes_only_to_granted_sites() {
        let c = Compiled::from_policy(two_site_policy("t"), &[], 1_100);
        let me = c.nodes.get("n-laptop").unwrap();
        let p = build_plan(&c, me, &cfg("roaming"));
        let dsts: Vec<String> = p.routes.iter().map(|r| r.dst.to_string()).collect();
        assert!(dsts.contains(&"198.19.1.0/24".to_string()));
        assert!(
            !dsts.contains(&"198.19.2.0/24".to_string()),
            "no route to the site it may not use"
        );
        assert!(p.gateway.is_none());
    }

    #[test]
    fn gateway_firewall_allows_only_site_lan_grants() {
        let c = Compiled::from_policy(two_site_policy("t"), &[], 1_100);
        let me = c.nodes.get("n-gw-h").unwrap();
        let p = build_plan(&c, me, &cfg("gateway"));
        let g = p.gateway.unwrap();
        assert_eq!(g.lan_allows.len(), 1);
        assert_eq!(g.lan_allows[0].daddr.to_string(), "198.19.1.50/32");
        assert_eq!(g.lan_allows[0].ports, vec![(631, 631)]);
        // the workshop gateway has no SiteLan grant: its LAN may not initiate anything
        let me = c.nodes.get("n-gw-w").unwrap();
        let p = build_plan(&c, me, &cfg("gateway"));
        assert!(p.gateway.unwrap().lan_allows.is_empty());
    }
}
