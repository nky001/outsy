//! The part of a policy that says who may do what, kept apart from the wiring
//! (addresses, sites, services) that says where things are. A node normally
//! has one rule set. On fallback it has two, the base's and the new policy's,
//! and both must allow whatever happens.

use crate::{Compiled, Decision, Reason, Target};
use ipnet::IpNet;
use outsy_model::*;
use std::collections::HashMap;

/// A connection the LAN behind a gateway may start, in overlay addressing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanRule {
    pub daddr: IpNet,
    pub proto: Option<Proto>,
    /// Empty means every port.
    pub ports: Vec<(u16, u16)>,
}

#[derive(Clone, Debug)]
pub(crate) struct RuleSet {
    pub(crate) grants: Vec<Grant>,
    /// Temporary grants that have run out; kept only to explain a refusal.
    pub(crate) expired: Vec<Grant>,
    /// What a grant that names a service means. Kept per set, so that a rule
    /// still reads as it was written when the other policy dropped the name.
    pub(crate) services: Vec<Service>,
    /// Every member's principals, as the policy these grants came from saw it.
    pub(crate) principals: HashMap<String, Vec<Principal>>,
}

pub(crate) fn principals(n: &Node) -> Vec<Principal> {
    let mut v = vec![Principal::Node(n.id.clone())];
    v.extend(n.groups.iter().cloned().map(Principal::Group));
    if n.role == Role::Gateway {
        if let Some(s) = &n.site {
            v.push(Principal::SiteLan(s.clone()));
        }
    }
    v
}

impl RuleSet {
    pub(crate) fn new(
        grants: Vec<Grant>,
        services: Vec<Service>,
        nodes: &HashMap<String, Node>,
    ) -> RuleSet {
        RuleSet {
            grants,
            services,
            expired: vec![],
            principals: nodes
                .iter()
                .map(|(id, n)| (id.clone(), principals(n)))
                .collect(),
        }
    }

    pub(crate) fn expire(&mut self, now: u64) -> usize {
        let (gone, kept): (Vec<Grant>, Vec<Grant>) = std::mem::take(&mut self.grants)
            .into_iter()
            .partition(|g| g.expires_at.is_some_and(|e| e <= now));
        self.grants = kept;
        let n = gone.len();
        self.expired.extend(gone);
        n
    }

    /// Deny overrides allow; anything without an applicable grant is denied.
    pub(crate) fn decide(&self, who: &[Principal], action: Action, t: &Target<'_>) -> Decision {
        let mut allowed: Option<&str> = None;
        for g in &self.grants {
            if g.action != action || !g.principals.iter().any(|p| who.contains(p)) {
                continue;
            }
            if !resource_matches(&self.services, &g.resource, t) {
                continue;
            }
            match g.effect {
                Effect::Deny => {
                    return Decision {
                        allow: false,
                        reason: Reason::DeniedBy(g.id.clone()),
                    }
                }
                Effect::Allow => {
                    allowed.get_or_insert(g.id.as_str());
                }
            }
        }
        match allowed {
            Some(id) => Decision {
                allow: true,
                reason: Reason::Granted(id.to_string()),
            },
            None => Decision {
                allow: false,
                reason: Reason::NoGrant,
            },
        }
    }

    pub(crate) fn may_reach_site(&self, who: &[Principal], site: &str) -> bool {
        self.grants.iter().any(|g| {
            g.effect == Effect::Allow
                && g.action == Action::Connect
                && g.resource.site == site
                && g.principals.iter().any(|p| who.contains(p))
        })
    }

    /// What the LAN of `site` may start. Deny rules are applied per packet by
    /// the engine, not here.
    pub(crate) fn lan_rules(&self, wiring: &Compiled, site: &str) -> Vec<LanRule> {
        let lan = Principal::SiteLan(site.to_string());
        let mut out = vec![];
        for g in &self.grants {
            if g.effect != Effect::Allow
                || g.action != Action::Connect
                || !g.principals.contains(&lan)
            {
                continue;
            }
            let Some(remote) = wiring.policy.site(&g.resource.site) else {
                continue;
            };
            if let Some(id) = &g.resource.service {
                let there = self
                    .services
                    .iter()
                    .find(|s| &s.id == id && remote.exports.iter().any(|e| e.id == s.export));
                if let Some(svc) = there {
                    out.push(LanRule {
                        daddr: IpNet::from(wiring.service_alias(svc)),
                        proto: Some(svc.proto),
                        ports: vec![(svc.port, svc.port)],
                    });
                    continue;
                }
                // A grant for a service that is not there opens nothing.
                continue;
            }
            let ports: Vec<(u16, u16)> = g.resource.ports.iter().map(|p| (p.from, p.to)).collect();
            for e in remote
                .exports
                .iter()
                .filter(|e| g.resource.export.as_deref().is_none_or(|x| x == e.id))
            {
                let daddr = match (&e.cidr, &e.alias) {
                    (IpNet::V4(_), Some(a)) => IpNet::V4(*a),
                    (IpNet::V6(_), _) => e.cidr,
                    _ => continue,
                };
                if g.resource.protos.is_empty() {
                    out.push(LanRule {
                        daddr,
                        proto: None,
                        ports: vec![],
                    });
                }
                for p in &g.resource.protos {
                    out.push(LanRule {
                        daddr,
                        proto: Some(*p),
                        ports: ports.clone(),
                    });
                }
            }
        }
        out
    }
}

/// Whether the resource a grant names covers the target.
pub(crate) fn resource_matches(services: &[Service], r: &Resource, t: &Target<'_>) -> bool {
    if r.site != t.site {
        return false;
    }
    if let (Some(a), Some(b)) = (&r.export, t.export) {
        if a != b {
            return false;
        }
    } else if r.export.is_some() && t.export.is_none() {
        return false;
    }
    if let Some(c) = &r.cidr {
        if !c.contains(&t.addr) {
            return false;
        }
    }
    if !r.protos.is_empty() {
        match t.proto {
            Some(p) if r.protos.contains(&p) => {}
            _ => return false,
        }
    }
    if !r.ports.is_empty() {
        match t.port {
            Some(p) if r.ports.iter().any(|x| x.contains(p)) => {}
            _ => return false,
        }
    }
    if let Some(sid) = &r.service {
        // A service-scoped grant matches that service's own endpoint only.
        let Some(s) = services.iter().find(|s| &s.id == sid) else {
            return false;
        };
        if s.site != t.site
            || s.addr != t.addr
            || t.port.is_some_and(|p| p != s.port)
            || t.proto.is_some_and(|p| p != s.proto)
        {
            return false;
        }
    }
    true
}

/// Exactly what both lists allow.
pub(crate) fn intersect(a: &[LanRule], b: &[LanRule]) -> Vec<LanRule> {
    let mut out: Vec<LanRule> = vec![];
    for x in a {
        for y in b {
            let daddr = if x.daddr.contains(&y.daddr) {
                y.daddr
            } else if y.daddr.contains(&x.daddr) {
                x.daddr
            } else {
                continue;
            };
            let proto = match (x.proto, y.proto) {
                (None, p) | (p, None) => p,
                (Some(p), Some(q)) if p == q => Some(p),
                _ => continue,
            };
            let ports = if x.ports.is_empty() {
                y.ports.clone()
            } else if y.ports.is_empty() {
                x.ports.clone()
            } else {
                let both: Vec<(u16, u16)> = x
                    .ports
                    .iter()
                    .flat_map(|p| y.ports.iter().map(move |q| (p.0.max(q.0), p.1.min(q.1))))
                    .filter(|(from, to)| from <= to)
                    .collect();
                if both.is_empty() {
                    continue;
                }
                both
            };
            let rule = LanRule {
                daddr,
                proto,
                ports,
            };
            if !out.contains(&rule) {
                out.push(rule);
            }
        }
    }
    out
}
