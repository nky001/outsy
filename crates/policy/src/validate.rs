//! Structural validation. Returns every problem, not just the first, so
//! `outsy policy validate` gives one actionable list.

use ipnet::IpNet;
use outsy_model::*;
use std::collections::HashSet;
use std::fmt;

/// A lease longer than this is refused outright; operators pick a shorter one
/// per deployment (see `outsy policy sign --lease`).
pub const MAX_LEASE_SECS: u64 = 30 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub path: String,
    pub message: String,
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

/// Longest a policy may stay on trial.
pub const MAX_TRIAL_SECS: u64 = 86_400;
/// Most connections one trial may ask for.
pub const MAX_TRIAL_CHECKS: usize = 256;

fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

pub fn validate(p: &Policy, now: u64) -> Vec<Issue> {
    let mut out = vec![];
    let mut bad = |path: String, message: String| out.push(Issue { path, message });

    if p.expires_at <= p.issued_at {
        bad("expires_at".into(), "must be after issued_at".into());
    } else if p.expires_at - p.issued_at > MAX_LEASE_SECS {
        bad(
            "expires_at".into(),
            format!("lease longer than {} days", MAX_LEASE_SECS / 86400),
        );
    }
    let _ = now;
    if let Some(t) = &p.trial {
        // An operator's later policy carries the same deadline, which may by
        // then be behind its own `issued_at`.
        if t.confirm_by > p.issued_at.saturating_add(MAX_TRIAL_SECS) {
            bad(
                "trial.confirm_by".into(),
                "must be within a day after issued_at".into(),
            );
        }
        if t.checks.len() > MAX_TRIAL_CHECKS {
            bad("trial.checks".into(), "too many checks".into());
        }
        if t.base.len() != 64 || !t.base.bytes().all(|b| b.is_ascii_hexdigit()) {
            bad("trial.base".into(), "not a SHA-256 digest".into());
        }
    }
    if p.control.len() > 8 {
        bad("control".into(), "at most 8 coordinator addresses".into());
    }
    for (i, a) in p.control.iter().enumerate() {
        let ok = a.len() <= 255
            && a.rsplit_once(':').is_some_and(|(host, port)| {
                !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0)
            });
        if !ok {
            bad(format!("control[{i}]"), format!("'{a}' is not host:port"));
        }
    }
    if p.dns_suffix.split('.').any(|l| !valid_label(l)) || p.dns_suffix.is_empty() {
        bad(
            "dns_suffix".into(),
            "must be dot-separated lowercase DNS labels".into(),
        );
    }
    if p.overlay_v4.prefix_len() > 24 {
        bad("overlay_v4".into(), "pool smaller than /24".into());
    }
    if overlaps(&IpNet::V4(p.overlay_v4), &IpNet::V4(p.alias_pool_v4)) {
        bad("alias_pool_v4".into(), "overlaps overlay_v4".into());
    }

    let mut site_ids = HashSet::new();
    let mut site_names = HashSet::new();
    let mut alias_seen: Vec<(String, IpNet)> = vec![];
    for (i, s) in p.sites.iter().enumerate() {
        let path = format!("sites[{i}]");
        if !site_ids.insert(&s.id) {
            bad(format!("{path}.id"), format!("duplicate site id {}", s.id));
        }
        if !valid_label(&s.name) {
            bad(
                format!("{path}.name"),
                format!("'{}' is not a valid DNS label", s.name),
            );
        }
        if !site_names.insert(&s.name) {
            bad(
                format!("{path}.name"),
                format!("duplicate site name {}", s.name),
            );
        }
        let mut export_ids = HashSet::new();
        let mut reals: Vec<IpNet> = vec![];
        for (j, e) in s.exports.iter().enumerate() {
            let ep = format!("{path}.exports[{j}]");
            if !export_ids.insert(&e.id) {
                bad(format!("{ep}.id"), format!("duplicate export id {}", e.id));
            }
            if reals.iter().any(|r| overlaps(r, &e.cidr)) {
                bad(
                    format!("{ep}.cidr"),
                    format!("{} overlaps another export of site {}", e.cidr, s.name),
                );
            }
            reals.push(e.cidr);
            if overlaps(&e.cidr, &IpNet::V4(p.overlay_v4))
                || overlaps(&e.cidr, &IpNet::V4(p.alias_pool_v4))
            {
                bad(
                    format!("{ep}.cidr"),
                    format!(
                        "{} collides with the overlay/alias pools; choose different pools",
                        e.cidr
                    ),
                );
            }
            match (&e.cidr, &e.alias) {
                (IpNet::V4(real), Some(a)) => {
                    if a.prefix_len() != real.prefix_len() {
                        bad(
                            format!("{ep}.alias"),
                            "alias block must have the same prefix length as the export".into(),
                        );
                    }
                    if !p.alias_pool_v4.contains(a) {
                        bad(
                            format!("{ep}.alias"),
                            format!("{a} is outside alias_pool_v4 {}", p.alias_pool_v4),
                        );
                    }
                    if let Some((owner, _)) =
                        alias_seen.iter().find(|(_, o)| overlaps(o, &IpNet::V4(*a)))
                    {
                        bad(
                            format!("{ep}.alias"),
                            format!("{a} overlaps an alias of {owner}"),
                        );
                    }
                    if p.retired_aliases
                        .iter()
                        .any(|r| overlaps(&IpNet::V4(*r), &IpNet::V4(*a)))
                    {
                        bad(
                            format!("{ep}.alias"),
                            format!("{a} was retired and may not be reassigned"),
                        );
                    }
                    alias_seen.push((format!("{}/{}", s.name, e.id), IpNet::V4(*a)));
                }
                (IpNet::V4(_), None) => {
                    bad(
                        format!("{ep}.alias"),
                        "IPv4 export needs an alias block (site-qualified addressing)".into(),
                    );
                }
                (IpNet::V6(_), Some(_)) => {
                    bad(
                        format!("{ep}.alias"),
                        "IPv6 exports are routed natively; remove alias".into(),
                    );
                }
                (IpNet::V6(_), None) => {}
            }
        }
    }

    let mut node_ids = HashSet::new();
    let mut v4s = HashSet::new();
    let mut v6s = HashSet::new();
    let mut names = HashSet::new();
    for (i, n) in p.nodes.iter().enumerate() {
        let path = format!("nodes[{i}]");
        if !node_ids.insert(&n.id) {
            bad(format!("{path}.id"), format!("duplicate node id {}", n.id));
        }
        if !valid_label(&n.name) || !names.insert(&n.name) {
            bad(
                format!("{path}.name"),
                format!("'{}' is invalid or duplicated", n.name),
            );
        }
        if !p.overlay_v4.contains(&n.overlay_v4) || !v4s.insert(n.overlay_v4) {
            bad(
                format!("{path}.overlay_v4"),
                format!("{} is outside overlay_v4 or duplicated", n.overlay_v4),
            );
        }
        if !p.overlay_v6.contains(&n.overlay_v6) || !v6s.insert(n.overlay_v6) {
            bad(
                format!("{path}.overlay_v6"),
                format!("{} is outside overlay_v6 or duplicated", n.overlay_v6),
            );
        }
        match (&n.role, &n.site) {
            (Role::Gateway, Some(s)) if p.site(s).is_some() => {
                let dup = p
                    .nodes
                    .iter()
                    .filter(|m| m.role == Role::Gateway && m.site.as_ref() == Some(s))
                    .count();
                if dup > 1 {
                    bad(
                        format!("{path}.site"),
                        format!("site {s} has more than one gateway"),
                    );
                }
            }
            (Role::Gateway, _) => bad(
                format!("{path}.site"),
                "gateway must reference an existing site".into(),
            ),
            (Role::Roaming, Some(_)) => bad(
                format!("{path}.site"),
                "roaming nodes have no site (and export nothing)".into(),
            ),
            (Role::Roaming, None) => {}
        }
    }

    for (i, s) in p.services.iter().enumerate() {
        let path = format!("services[{i}]");
        let Some(site) = p.site(&s.site) else {
            bad(format!("{path}.site"), format!("unknown site {}", s.site));
            continue;
        };
        match site.exports.iter().find(|e| e.id == s.export) {
            Some(e) if e.cidr.contains(&s.addr) => {}
            Some(e) => bad(
                format!("{path}.addr"),
                format!("{} is outside export {}", s.addr, e.cidr),
            ),
            None => bad(
                format!("{path}.export"),
                format!("unknown export {}", s.export),
            ),
        }
        if !valid_label(&s.name) {
            bad(
                format!("{path}.name"),
                format!("'{}' is not a valid DNS label", s.name),
            );
        }
        // Same name in two sites is fine; twice in one site is ambiguous.
        if p.services
            .iter()
            .filter(|o| o.site == s.site && o.name == s.name)
            .count()
            > 1
        {
            bad(
                format!("{path}.name"),
                format!("duplicate service name {} in site {}", s.name, site.name),
            );
        }
    }

    let mut gids = HashSet::new();
    for (i, g) in p.grants.iter().enumerate() {
        let path = format!("grants[{i}]");
        if !gids.insert(&g.id) {
            bad(format!("{path}.id"), format!("duplicate grant id {}", g.id));
        }
        if g.effect == Effect::Deny && g.expires_at.is_some() {
            bad(
                format!("{path}.expires_at"),
                "a deny grant may not expire: access would open silently".into(),
            );
        }
        if g.principals.is_empty() {
            bad(
                format!("{path}.principals"),
                "a grant without principals applies to nobody".into(),
            );
        }
        let Some(site) = p.site(&g.resource.site) else {
            bad(
                format!("{path}.resource.site"),
                format!("unknown site {}", g.resource.site),
            );
            continue;
        };
        if let Some(e) = &g.resource.export {
            if !site.exports.iter().any(|x| &x.id == e) {
                bad(
                    format!("{path}.resource.export"),
                    format!("unknown export {e}"),
                );
            }
        }
        if let Some(sv) = &g.resource.service {
            if !p.services.iter().any(|x| &x.id == sv) {
                bad(
                    format!("{path}.resource.service"),
                    format!("unknown service {sv}"),
                );
            }
        }
        for pr in &g.principals {
            if let Principal::SiteLan(s) = pr {
                if p.site(s).is_none() {
                    bad(format!("{path}.principals"), format!("unknown site {s}"));
                }
            }
        }
    }
    out
}
