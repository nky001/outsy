//! What a policy means in practice: who can reach what, how that changes
//! between two policies, and guardrails no policy may break.

use crate::{Compiled, Target};
use outsy_model::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// One "who can do what" line, ordered for stable output.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Access {
    pub who: String,
    pub can: String,
    pub what: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Impact {
    pub gained: Vec<Access>,
    pub lost: Vec<Access>,
}

impl Impact {
    pub fn is_empty(&self) -> bool {
        self.gained.is_empty() && self.lost.is_empty()
    }
}

/// An invariant kept by the operator and checked before every signature:
/// `who` must never be able to connect to the target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    pub id: String,
    pub who: Principal,
    /// Site id.
    pub site: String,
    /// Service id; `None` protects the whole site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// The opposite rule: `who` must always be able to reach it. Checked before
    /// a policy goes on trial, and tried on the network during it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub always: bool,
}

struct Subject {
    name: String,
    principals: Vec<Principal>,
}

/// Every device (enrolled or invited) plus the groups and LANs grants name, so
/// a rule for a still-empty group is visible too.
fn subjects(c: &Compiled) -> Vec<Subject> {
    let mut out: Vec<Subject> = c
        .nodes
        .values()
        .map(|n| Subject {
            name: n.name.clone(),
            principals: crate::rules::principals(n),
        })
        .collect();
    for i in &c.policy.invites {
        if c.nodes.values().any(|n| n.name == i.name) {
            continue;
        }
        let mut principals: Vec<Principal> =
            i.groups.iter().cloned().map(Principal::Group).collect();
        if let (Role::Gateway, Some(s)) = (i.role, &i.site) {
            principals.push(Principal::SiteLan(s.clone()));
        }
        out.push(Subject {
            name: format!("{} (invited)", i.name),
            principals,
        });
    }
    let named: Vec<&Principal> = grants(c).flat_map(|g| &g.principals).collect();
    for p in named {
        if !matches!(p, Principal::Node(_)) {
            let name = describe_principal(&c.policy, p);
            if !out.iter().any(|s| s.name == name) {
                out.push(Subject {
                    name,
                    principals: vec![p.clone()],
                });
            }
        }
    }
    out
}

/// Rules of the policy itself; a trial's fallback is never described here.
fn grants(c: &Compiled) -> impl Iterator<Item = &Grant> {
    c.rules.iter().take(1).flat_map(|s| &s.grants)
}

pub fn describe_principal(p: &Policy, who: &Principal) -> String {
    match who {
        Principal::Group(g) => format!("group:{g}"),
        Principal::Node(n) => format!("node:{}", p.node(n).map(|x| x.name.as_str()).unwrap_or(n)),
        Principal::SiteLan(s) => format!("site-lan:{}", site_name(p, s)),
    }
}

fn site_name<'a>(p: &'a Policy, id: &'a str) -> &'a str {
    p.site(id).map(|s| s.name.as_str()).unwrap_or(id)
}

fn proto(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
        Proto::Icmp => "icmp",
    }
}

pub fn describe_resource(p: &Policy, r: &Resource) -> String {
    let site = site_name(p, &r.site);
    let mut s = match (&r.service, &r.cidr, &r.export) {
        (Some(id), _, _) => {
            let name = p
                .services
                .iter()
                .find(|s| &s.id == id)
                .map(|s| s.name.as_str())
                .unwrap_or(id);
            format!("{name}.{site}")
        }
        (None, Some(c), _) => format!("{c} at {site}"),
        (None, None, Some(e)) => format!("export '{e}' at {site}"),
        (None, None, None) => format!("everything shared at {site}"),
    };
    if !r.protos.is_empty() {
        s.push_str(&format!(
            " {}",
            r.protos
                .iter()
                .map(|p| proto(*p))
                .collect::<Vec<_>>()
                .join("/")
        ));
    }
    if !r.ports.is_empty() {
        let ports = r.ports.iter().map(|x| {
            if x.from == x.to {
                x.from.to_string()
            } else {
                format!("{}-{}", x.from, x.to)
            }
        });
        s.push_str(&format!(" port {}", ports.collect::<Vec<_>>().join(",")));
    }
    s
}

/// The effective access matrix: each known service decided exactly (deny rules
/// included), plus every network-wide allow rule.
pub fn access(c: &Compiled) -> BTreeSet<Access> {
    let mut out = BTreeSet::new();
    for s in subjects(c) {
        for svc in &c.policy.services {
            for (action, can) in [(Action::Connect, "connect"), (Action::Discover, "see")] {
                if c.decide(&s.principals, action, &c.service_target(svc))
                    .allow
                {
                    out.insert(Access {
                        who: s.name.clone(),
                        can: can.into(),
                        what: format!(
                            "{}.{} ({} {})",
                            svc.name,
                            site_name(&c.policy, &svc.site),
                            proto(svc.proto),
                            svc.port
                        ),
                    });
                }
            }
        }
        for g in grants(c) {
            let applies = g.effect == Effect::Allow
                && g.action == Action::Connect
                && g.resource.service.is_none()
                && g.principals.iter().any(|p| s.principals.contains(p))
                && !site_denied(c, &s, &g.resource.site);
            if applies {
                out.insert(Access {
                    who: s.name.clone(),
                    can: "connect".into(),
                    what: format!(
                        "{} (network rule)",
                        describe_resource(&c.policy, &g.resource)
                    ),
                });
            }
        }
    }
    out
}

pub fn impact(old: &Compiled, new: &Compiled) -> Impact {
    let (a, b) = (access(old), access(new));
    Impact {
        gained: b.difference(&a).cloned().collect(),
        lost: a.difference(&b).cloned().collect(),
    }
}

/// A deny rule that covers the whole site for this subject.
fn site_denied(c: &Compiled, s: &Subject, site: &str) -> bool {
    let whole = Resource {
        site: site.into(),
        ..Default::default()
    };
    grants(c).any(|g| {
        g.effect == Effect::Deny
            && g.action == Action::Connect
            && g.resource == whole
            && g.principals.iter().any(|p| s.principals.contains(p))
    })
}

/// Guards this policy would break, each with the device and rule responsible.
/// Conservative: a site guard is satisfied only when no allow rule applies, or
/// a deny rule covers the whole site.
pub fn violations(c: &Compiled, guards: &[Guard]) -> Vec<String> {
    let mut out = vec![];
    for g in guards.iter().filter(|g| !g.always) {
        let mut who = subjects(c);
        who.push(Subject {
            name: describe_principal(&c.policy, &g.who),
            principals: vec![g.who.clone()],
        });
        who.retain(|s| s.principals.contains(&g.who));
        let mut hits = BTreeSet::new();
        for s in &who {
            match &g.service {
                Some(id) => {
                    let Some(svc) = c.policy.services.iter().find(|x| &x.id == id) else {
                        continue;
                    };
                    let t: Target<'_> = c.service_target(svc);
                    let d = c.decide(&s.principals, Action::Connect, &t);
                    if let crate::Reason::Granted(rule) = d.reason {
                        hits.insert(format!(
                            "guard {}: {} could connect to {}.{} through rule {rule}",
                            g.id,
                            s.name,
                            svc.name,
                            site_name(&c.policy, &g.site)
                        ));
                    }
                }
                None => {
                    if site_denied(c, s, &g.site) {
                        continue;
                    }
                    for r in grants(c) {
                        if r.effect == Effect::Allow
                            && r.action == Action::Connect
                            && r.resource.site == g.site
                            && r.principals.iter().any(|p| s.principals.contains(p))
                        {
                            hits.insert(format!(
                                "guard {}: {} could connect to {} through rule {}",
                                g.id,
                                s.name,
                                describe_resource(&c.policy, &r.resource),
                                r.id
                            ));
                        }
                    }
                }
            }
        }
        out.extend(hits);
    }
    out
}

/// A device and a service it must be able to connect to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Path {
    pub node: String,
    pub service: String,
}

#[derive(Debug, Default)]
pub struct MustReach {
    /// Paths that survive on paper, to be tried on the network.
    pub paths: Vec<Path>,
    /// Service id and why a path to it would be lost.
    pub lost: Vec<(String, String)>,
}

fn reaches(c: &Compiled, node: &str, service: &str) -> bool {
    c.policy
        .services
        .iter()
        .find(|s| s.id == service)
        .is_some_and(|s| {
            c.decide_for(node, Action::Connect, &c.service_target(s))
                .allow
        })
}

/// What must stay reachable, and whether `new` and the fallback from it both
/// keep it. A mistake in a rule cannot be undone by a trial, because the
/// fallback never gives back what was taken, so it has to be caught here.
///
/// The paths are every `always` guard, and every TCP service `me` (the device
/// signing) can reach under `kept`.
pub fn must_reach(
    kept: &Compiled,
    new: &Compiled,
    fallback: &Compiled,
    guards: &[Guard],
    me: Option<&str>,
) -> MustReach {
    let mut wanted = BTreeSet::new();
    let mut out = MustReach::default();
    if let Some(me) = me {
        for s in &kept.policy.services {
            if s.proto == Proto::Tcp && reaches(kept, me, &s.id) {
                wanted.insert(Path {
                    node: me.into(),
                    service: s.id.clone(),
                });
            }
        }
    }
    for g in guards.iter().filter(|g| g.always) {
        let holders = |c: &Compiled| -> Vec<String> {
            c.nodes
                .values()
                .filter(|n| crate::rules::principals(n).contains(&g.who))
                .map(|n| n.id.clone())
                .collect()
        };
        let matching = |c: &Compiled| -> Vec<String> {
            c.policy
                .services
                .iter()
                .filter(|s| {
                    s.proto == Proto::Tcp
                        && s.site == g.site
                        && g.service.as_ref().is_none_or(|id| &s.id == id)
                })
                .map(|s| s.id.clone())
                .collect()
        };
        let (now, then) = (holders(new), holders(kept));
        let services = matching(new);
        for service in matching(kept) {
            if !services.contains(&service) {
                out.lost.push((
                    service,
                    format!("guard {}: the service would be gone", g.id),
                ));
            }
        }
        for service in services {
            if now.is_empty() && !then.is_empty() {
                out.lost.push((
                    service.clone(),
                    format!("guard {}: it would apply to no device", g.id),
                ));
            }
            for node in &now {
                wanted.insert(Path {
                    node: node.clone(),
                    service: service.clone(),
                });
            }
        }
    }
    for path in wanted {
        let name = new
            .nodes
            .get(&path.node)
            .or_else(|| kept.nodes.get(&path.node))
            .map_or(path.node.as_str(), |n| n.name.as_str())
            .to_string();
        if !reaches(new, &path.node, &path.service) {
            out.lost.push((
                path.service.clone(),
                format!("{name} could no longer connect"),
            ));
        } else if reaches(kept, &path.node, &path.service)
            && !reaches(fallback, &path.node, &path.service)
        {
            out.lost.push((
                path.service.clone(),
                format!("{name} could not connect if the change were dropped"),
            ));
        } else {
            out.paths.push(path);
        }
    }
    out
}

/// The current draft with the sites, services and rules of an older policy.
/// Enrollment and revocation are never undone: devices added since stay, and
/// a revoked device stays revoked.
pub fn restore_rules(current: &Policy, old: &Policy, now: u64) -> Policy {
    let mut p = current.clone();
    p.dns_suffix = old.dns_suffix.clone();
    p.services = old.services.clone();
    p.grants = old
        .grants
        .iter()
        .filter(|g| g.expires_at.map(|e| e > now).unwrap_or(true))
        .cloned()
        .collect();
    p.sites = old.sites.clone();
    for n in &mut p.nodes {
        if let Some(o) = old.node(&n.id) {
            n.groups = o.groups.clone();
        }
    }
    // A gateway enrolled since then keeps its site.
    for s in &current.sites {
        let needed = p.nodes.iter().any(|n| n.site.as_ref() == Some(&s.id))
            || p.invites.iter().any(|i| i.site.as_ref() == Some(&s.id));
        if needed && p.site(&s.id).is_none() {
            p.sites.push(s.clone());
        }
    }
    // Alias blocks that fall out of use stay reserved, as for any removal.
    let used: Vec<_> = p
        .sites
        .iter()
        .flat_map(|s| s.exports.iter().filter_map(|e| e.alias))
        .collect();
    let dropped = current
        .sites
        .iter()
        .flat_map(|s| s.exports.iter().filter_map(|e| e.alias));
    for a in dropped.chain(old.retired_aliases.iter().copied()) {
        if !p.retired_aliases.contains(&a) {
            p.retired_aliases.push(a);
        }
    }
    p.retired_aliases.retain(|a| !used.contains(a));
    for r in &old.revoked_nodes {
        if !p.revoked_nodes.contains(r) {
            p.revoked_nodes.push(r.clone());
        }
    }
    p
}
