//! Site-qualified naming and the scoped DNS responder logic.
//!
//! Names are `<service>.<site>.<suffix>`. The same host label can exist in many
//! sites, so an unqualified name never resolves. Every answer is computed from
//! the *current* policy for the asking principals at the moment of the query:
//! nothing is cached in a way that outlives a grant.

pub mod dns;

use outsy_model::*;
use outsy_policy::{Compiled, Reason};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// Authorized answer: alias address plus the service record.
    Found { service: String, alias: IpAddr },
    /// The site is unknown.
    NoSuchSite,
    /// The site exists but has no such service (or it is hidden from the asker;
    /// the two are indistinguishable to DNS clients on purpose).
    NoSuchService,
    /// A name without a site label.
    Unqualified,
    /// Outside the delegated suffix.
    NotOurs,
}

pub fn fqdn(p: &Policy, site: &str, name: &str) -> String {
    format!("{name}.{site}.{}", p.dns_suffix)
}

/// Split `name.site.suffix` into (name, site). The suffix match is exact and
/// case-insensitive; anything else is not ours.
pub fn split_name<'a>(p: &Policy, qname: &'a str) -> Result<(&'a str, &'a str), Lookup> {
    let q = qname.trim_end_matches('.');
    let suffix = p.dns_suffix.as_str();
    let lower = q.to_ascii_lowercase();
    let Some(head) = lower.strip_suffix(suffix).and_then(|h| h.strip_suffix('.')) else {
        return Err(Lookup::NotOurs);
    };
    let head_len = head.len();
    let head = &q[..head_len];
    let mut it = head.rsplitn(2, '.');
    let site = it.next().unwrap_or("");
    match it.next() {
        Some(name) if !name.is_empty() => Ok((name, site)),
        _ => Err(Lookup::Unqualified),
    }
}

/// Resolve a service name for a principal set. Used by the DNS server and by
/// `outsy resolve`.
pub fn lookup(c: &Compiled, who: &[Principal], qname: &str) -> Lookup {
    let (name, site_name) = match split_name(&c.policy, qname) {
        Ok(x) => x,
        Err(l) => return l,
    };
    let Some(site) = c.policy.site_by_name(site_name) else {
        return Lookup::NoSuchSite;
    };
    let Some(svc) = c
        .policy
        .services
        .iter()
        .find(|s| s.site == site.id && s.name.eq_ignore_ascii_case(name))
    else {
        return Lookup::NoSuchService;
    };
    if !c
        .decide(who, Action::Discover, &c.service_target(svc))
        .allow
    {
        return Lookup::NoSuchService;
    }
    Lookup::Found {
        service: svc.id.clone(),
        alias: c.service_alias(svc),
    }
}

/// Reverse lookup of an alias for a principal set.
pub fn reverse(c: &Compiled, who: &[Principal], ip: IpAddr) -> Option<String> {
    c.visible_services(who)
        .into_iter()
        .find(|s| c.service_alias(s) == ip)
        .and_then(|s| {
            c.policy
                .site(&s.site)
                .map(|site| fqdn(&c.policy, &site.name, &s.name))
        })
}

/// Why a caller cannot see/reach a service, in terms that are safe to show to
/// the local operator. Roaming users get only the code.
pub fn denial_reason(c: &Compiled, who: &[Principal], svc: &Service) -> (Code, String) {
    let d = c.decide(who, Action::Discover, &c.service_target(svc));
    if !d.allow {
        return (
            Code::DiscoveryDenied,
            match d.reason {
                Reason::DeniedBy(g) => format!("discovery denied by grant {g}"),
                _ => "no grant allows discovery.read for this node".into(),
            },
        );
    }
    let t = c.decide(who, Action::Connect, &c.service_target(svc));
    if !t.allow {
        return (
            Code::TrafficDenied,
            match t.reason {
                Reason::DeniedBy(g) => format!("traffic denied by grant {g}"),
                _ => "visible, but no grant allows traffic.connect to it".into(),
            },
        );
    }
    (Code::Ok, "allowed".into())
}

#[cfg(test)]
mod tests;
