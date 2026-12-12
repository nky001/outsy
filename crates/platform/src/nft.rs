//! nftables ruleset generation. One table (`inet outsy`) owned entirely by
//! Outsy and replaced atomically; nothing else on the host is touched.

use crate::plan::*;
use ipnet::IpNet;
use outsy_model::Proto;
use std::fmt::Write;

fn set(prefixes: &[IpNet], v6: bool) -> Option<String> {
    let v: Vec<String> = prefixes
        .iter()
        .filter(|p| matches!(p, IpNet::V6(_)) == v6)
        .map(|p| p.to_string())
        .collect();
    if v.is_empty() {
        None
    } else {
        Some(format!("{{ {} }}", v.join(", ")))
    }
}

/// The complete ruleset text. The first two lines make the replacement a
/// single atomic transaction that works whether or not the table exists.
pub fn ruleset(plan: &Plan) -> String {
    let tun = &plan.tun.name;
    let mut s = String::new();
    let _ = writeln!(s, "add table inet {NFT_TABLE}");
    let _ = writeln!(s, "delete table inet {NFT_TABLE}");
    let _ = writeln!(s, "table inet {NFT_TABLE} {{");
    // Traffic from the tunnel to this host: only answers to our own flows.
    let _ = writeln!(
        s,
        "  chain input {{ type filter hook input priority -5; policy accept;"
    );
    let _ = writeln!(
        s,
        "    iifname \"{tun}\" ct state established,related accept"
    );
    let _ = writeln!(s, "    iifname \"{tun}\" counter drop");
    let _ = writeln!(s, "  }}");
    let _ = writeln!(
        s,
        "  chain forward {{ type filter hook forward priority -5; policy accept;"
    );
    let _ = writeln!(s, "    iifname \"{tun}\" jump from_tunnel");
    let _ = writeln!(s, "    oifname \"{tun}\" jump to_tunnel");
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "  chain from_tunnel {{");
    let _ = writeln!(s, "    ct state established,related accept");
    if let Some(g) = &plan.gateway {
        let exports: Vec<IpNet> = g.exports.iter().map(|e| e.cidr).collect();
        let lan = &g.lan_iface;
        if let Some(v4) = set(&exports, false) {
            let _ = writeln!(s, "    oifname \"{lan}\" ip daddr {v4} accept");
        }
        if let Some(v6) = set(&exports, true) {
            let _ = writeln!(s, "    oifname \"{lan}\" ip6 daddr {v6} accept");
        }
    }
    let _ = writeln!(s, "    counter drop");
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "  chain to_tunnel {{");
    let _ = writeln!(s, "    ct state established,related accept");
    if let Some(g) = &plan.gateway {
        let exports: Vec<IpNet> = g.exports.iter().map(|e| e.cidr).collect();
        let lan = &g.lan_iface;
        for a in &g.lan_allows {
            let (fam, saddrs) = match a.daddr {
                IpNet::V4(_) => ("ip", set(&exports, false)),
                IpNet::V6(_) => ("ip6", set(&exports, true)),
            };
            let Some(saddrs) = saddrs else { continue };
            let l4 = match a.proto {
                Some(Proto::Tcp) | Some(Proto::Udp) => {
                    let p = if a.proto == Some(Proto::Tcp) {
                        "tcp"
                    } else {
                        "udp"
                    };
                    if a.ports.is_empty() {
                        format!("meta l4proto {p}")
                    } else {
                        let r: Vec<String> = a
                            .ports
                            .iter()
                            .map(|(x, y)| {
                                if x == y {
                                    x.to_string()
                                } else {
                                    format!("{x}-{y}")
                                }
                            })
                            .collect();
                        format!("{p} dport {{ {} }}", r.join(", "))
                    }
                }
                Some(Proto::Icmp) => {
                    if fam == "ip" {
                        "meta l4proto icmp".into()
                    } else {
                        "meta l4proto ipv6-icmp".into()
                    }
                }
                None => String::new(),
            };
            let _ = writeln!(
                s,
                "    iifname \"{lan}\" {fam} saddr {saddrs} {fam} daddr {} {l4} accept",
                a.daddr
            );
        }
    }
    let _ = writeln!(s, "    counter drop");
    let _ = writeln!(s, "  }}");
    if let Some(g) = &plan.gateway {
        let _ = writeln!(
            s,
            "  chain postrouting {{ type nat hook postrouting priority 100; policy accept;"
        );
        let lan = &g.lan_iface;
        // Tunnel traffic entering a NATed export looks like the gateway.
        let nat_exports: Vec<IpNet> = g.exports.iter().filter(|e| e.nat).map(|e| e.cidr).collect();
        if !nat_exports.is_empty() {
            let _ = writeln!(s, "    iifname \"{tun}\" oifname \"{lan}\" masquerade");
        }
        // LAN traffic entering the tunnel is carried under the gateway's overlay
        // address, so overlapping LAN prefixes never reach the remote side.
        let all: Vec<IpNet> = g.exports.iter().map(|e| e.cidr).collect();
        if let Some(v4) = set(&all, false) {
            let _ = writeln!(s, "    oifname \"{tun}\" ip saddr {v4} masquerade");
        }
        if let Some(v6) = set(&all, true) {
            let _ = writeln!(s, "    oifname \"{tun}\" ip6 saddr {v6} masquerade");
        }
        let _ = writeln!(s, "  }}");
    }
    let _ = writeln!(s, "}}");
    s
}

/// Ruleset for the closed state: nothing may traverse or reach the host via
/// the tunnel. Used when safe recovery cannot be proven.
pub fn closed_ruleset(tun: &str) -> String {
    format!(
        "add table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\ntable inet {NFT_TABLE} {{\n  chain input {{ type filter hook input priority -5; policy accept; iifname \"{tun}\" drop }}\n  chain forward {{ type filter hook forward priority -5; policy accept; iifname \"{tun}\" drop\n    oifname \"{tun}\" drop }}\n}}\n"
    )
}
