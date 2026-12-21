//! Pure policy logic: validation, compilation and authorization decisions.
//! Nothing here programs the kernel or touches the network.

mod clock;
pub mod impact;
mod validate;

pub use clock::{boottime_secs, wall_secs, Lease};
pub mod fixture;
pub use validate::{validate, Issue};

use ipnet::{IpNet, Ipv4Net};
use outsy_model::*;
use outsy_trust::{MembershipProof, SignedPolicy, TrustBundle};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

/// Maximum accepted clock skew between issuer and verifier.
pub const MAX_SKEW_SECS: u64 = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    pub code: Code,
    pub reason: String,
}

impl Reject {
    fn new(code: Code, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

impl std::error::Error for Reject {}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

/// What a decision was based on; shown by `outsy explain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    Granted(String),
    DeniedBy(String),
    NoGrant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allow: bool,
    pub reason: Reason,
}

/// A concrete thing a grant is matched against. `addr` is always the real
/// (site-local) address, never an alias.
#[derive(Debug, Clone)]
pub struct Target<'a> {
    pub site: &'a str,
    pub export: Option<&'a str>,
    pub addr: IpAddr,
    pub proto: Option<Proto>,
    pub port: Option<u16>,
    pub service: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct AliasMap {
    pub site: String,
    pub export: String,
    pub alias: Ipv4Net,
    pub real: Ipv4Net,
}

/// A policy that passed signature, tenant, freshness and structural checks,
/// with memberships folded into the node list and lookups precomputed.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub policy: Policy,
    pub digest: String,
    /// See `SignedPolicy::root_generation`.
    pub root_generation: u64,
    pub nodes: HashMap<String, Node>,
    pub aliases: Vec<AliasMap>,
    /// Temporary grants that have run out; kept only to explain a refusal.
    pub expired: Vec<Grant>,
}

impl Compiled {
    /// Verify and compile a signed snapshot.
    ///
    /// `have` is the `(root generation, generation)` already accepted (stale
    /// and replayed snapshots are rejected); `now` is wall-clock seconds.
    pub fn accept(
        signed: &SignedPolicy,
        bundle: &TrustBundle,
        have: Option<(u64, u64)>,
        now: u64,
    ) -> Result<Compiled, Reject> {
        let p = signed
            .verify(bundle)
            .map_err(|e| Reject::new(Code::AuthFailed, e.to_string()))?;
        let root = signed
            .root_generation(bundle)
            .map_err(|e| Reject::new(Code::AuthFailed, e.to_string()))?;
        if let Some((have_root, have)) = have {
            if (root, p.generation) < (have_root, have) {
                return Err(Reject::new(
                    Code::Stale,
                    format!(
                        "generation {} (root {root}) is older than accepted {have} (root {have_root})",
                        p.generation
                    ),
                ));
            }
        }
        if p.expires_at <= now {
            return Err(Reject::new(
                Code::PolicyExpired,
                format!("expired at {}, now {now}", p.expires_at),
            ));
        }
        if p.issued_at > now + MAX_SKEW_SECS {
            return Err(Reject::new(
                Code::Stale,
                "issued in the future beyond allowed clock skew",
            ));
        }
        let issues = validate(&p, now);
        if !issues.is_empty() {
            return Err(Reject::new(
                Code::Invalid,
                issues
                    .iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join("; "),
            ));
        }
        let mut c = Self::from_policy(p, &signed.memberships, now);
        c.digest = signed.digest();
        c.root_generation = root;
        Ok(c)
    }

    /// Compile without signature checks (the caller already verified). Used by
    /// the admin CLI preview and in tests.
    pub fn from_policy(policy: Policy, memberships: &[MembershipProof], now: u64) -> Compiled {
        let mut nodes: HashMap<String, Node> = HashMap::new();
        for n in &policy.nodes {
            nodes.insert(n.id.clone(), n.clone());
        }
        // Membership proofs: an invite that two different nodes claim is void.
        let mut claims: HashMap<&str, Vec<&MembershipProof>> = HashMap::new();
        for m in memberships {
            claims.entry(m.invite.as_str()).or_default().push(m);
        }
        for inv in &policy.invites {
            let Some(list) = claims.get(inv.id.as_str()) else {
                continue;
            };
            let valid: Vec<&&MembershipProof> = list
                .iter()
                .filter(|m| m.verify(&policy.tenant, inv) && claim_live(m, inv, now))
                .collect();
            let mut ids: Vec<&str> = valid.iter().map(|m| m.node_id.as_str()).collect();
            ids.sort();
            ids.dedup();
            if ids.len() != 1 {
                continue;
            }
            let id = ids[0].to_string();
            nodes.entry(id.clone()).or_insert(Node {
                id,
                name: inv.name.clone(),
                role: inv.role,
                site: inv.site.clone(),
                groups: inv.groups.clone(),
                overlay_v4: inv.overlay_v4,
                overlay_v6: inv.overlay_v6,
                source_prefixes: vec![],
                invited: Some(Invited {
                    invite: inv.id.clone(),
                    at: redeemed_at(valid[0], inv),
                }),
            });
        }
        for r in &policy.revoked_nodes {
            nodes.remove(r);
        }
        let mut aliases = vec![];
        for s in &policy.sites {
            for e in &s.exports {
                if let (IpNet::V4(real), Some(alias)) = (e.cidr, e.alias) {
                    aliases.push(AliasMap {
                        site: s.id.clone(),
                        export: e.id.clone(),
                        alias,
                        real,
                    });
                }
            }
        }
        let mut c = Compiled {
            root_generation: policy.generation,
            policy,
            digest: String::new(),
            nodes,
            aliases,
            expired: vec![],
        };
        c.expire_grants(now);
        c
    }

    /// Drop temporary grants that ended at or before `now`. Returns how many.
    pub fn expire_grants(&mut self, now: u64) -> usize {
        let before = self.expired.len();
        let (gone, kept) = std::mem::take(&mut self.policy.grants)
            .into_iter()
            .partition(|g| g.expires_at.map(|e| e <= now).unwrap_or(false));
        self.policy.grants = kept;
        self.expired.extend::<Vec<Grant>>(gone);
        self.expired.len() - before
    }

    /// When the next temporary grant ends.
    pub fn next_grant_expiry(&self) -> Option<u64> {
        self.policy.grants.iter().filter_map(|g| g.expires_at).min()
    }

    /// The expired temporary grant that used to allow this, if any.
    pub fn expired_grant_for(
        &self,
        who: &[Principal],
        action: Action,
        t: &Target<'_>,
    ) -> Option<&Grant> {
        self.expired.iter().find(|g| {
            g.effect == Effect::Allow
                && g.action == action
                && g.principals.iter().any(|p| who.contains(p))
                && self.resource_matches(&g.resource, t)
        })
    }

    pub fn is_member(&self, id: &str) -> bool {
        self.nodes.contains_key(id)
    }

    pub fn node_by_overlay(&self, ip: IpAddr) -> Option<&Node> {
        self.nodes.values().find(|n| match ip {
            IpAddr::V4(a) => n.overlay_v4 == a,
            IpAddr::V6(a) => n.overlay_v6 == a,
        })
    }

    pub fn principals_of(&self, n: &Node) -> Vec<Principal> {
        let mut v = vec![Principal::Node(n.id.clone())];
        v.extend(n.groups.iter().cloned().map(Principal::Group));
        if n.role == Role::Gateway {
            if let Some(s) = &n.site {
                v.push(Principal::SiteLan(s.clone()));
            }
        }
        v
    }

    /// Core authorization: deny overrides allow, anything without an applicable
    /// active grant is denied.
    pub fn decide(&self, who: &[Principal], action: Action, t: &Target<'_>) -> Decision {
        let mut allowed: Option<&str> = None;
        for g in &self.policy.grants {
            if g.action != action || !g.principals.iter().any(|p| who.contains(p)) {
                continue;
            }
            if !self.resource_matches(&g.resource, t) {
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

    fn resource_matches(&self, r: &Resource, t: &Target<'_>) -> bool {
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
            match self.policy.services.iter().find(|s| &s.id == sid) {
                Some(s) => {
                    if s.site != t.site || s.addr != t.addr {
                        return false;
                    }
                    if let Some(p) = t.port {
                        if p != s.port {
                            return false;
                        }
                    }
                    if let Some(p) = t.proto {
                        if p != s.proto {
                            return false;
                        }
                    }
                }
                None => return false,
            }
        }
        true
    }

    pub fn alias_for(&self, site: &str, export: &str, real: Ipv4Addr) -> Option<Ipv4Addr> {
        let m = self
            .aliases
            .iter()
            .find(|a| a.site == site && a.export == export && a.real.contains(&real))?;
        let off = u32::from(real) - u32::from(m.real.network());
        Some(Ipv4Addr::from(u32::from(m.alias.network()) + off))
    }

    /// Map an alias address to the real address it stands for.
    pub fn resolve_alias(&self, alias: Ipv4Addr) -> Option<(&AliasMap, Ipv4Addr)> {
        let m = self.aliases.iter().find(|a| a.alias.contains(&alias))?;
        let off = u32::from(alias) - u32::from(m.alias.network());
        Some((m, Ipv4Addr::from(u32::from(m.real.network()) + off)))
    }

    pub fn export_of_real(&self, site: &str, addr: IpAddr) -> Option<&Export> {
        self.policy
            .site(site)?
            .exports
            .iter()
            .find(|e| e.cidr.contains(&addr))
    }

    /// The address other nodes use to reach this service.
    pub fn service_alias(&self, s: &Service) -> IpAddr {
        match s.addr {
            IpAddr::V4(a) => self
                .alias_for(&s.site, &s.export, a)
                .map(IpAddr::V4)
                .unwrap_or(s.addr),
            v6 => v6,
        }
    }

    pub fn service_target<'a>(&'a self, s: &'a Service) -> Target<'a> {
        Target {
            site: &s.site,
            export: Some(&s.export),
            addr: s.addr,
            proto: Some(s.proto),
            port: Some(s.port),
            service: Some(&s.id),
        }
    }

    /// Services a node may see (`discovery.read`).
    pub fn visible_services(&self, who: &[Principal]) -> Vec<&Service> {
        self.policy
            .services
            .iter()
            .filter(|s| {
                self.decide(who, Action::Discover, &self.service_target(s))
                    .allow
            })
            .collect()
    }
}

/// When a claim counts from. The coordinator's timestamp is not signed, so it
/// is never allowed past the invite's own expiry.
fn redeemed_at(m: &MembershipProof, inv: &Invite) -> u64 {
    let latest = inv.expires_at.saturating_add(MAX_SKEW_SECS);
    m.redeemed_at.unwrap_or(inv.expires_at).min(latest)
}

/// A redeemed invite keeps its device a member for the grace period, whether or
/// not the invite itself has expired since.
fn claim_live(m: &MembershipProof, inv: &Invite, now: u64) -> bool {
    now < redeemed_at(m, inv).saturating_add(CLAIM_GRACE_SECS)
}

/// Turn every redeemed invite into a listed member and drop the invite, ready to
/// be signed. An invite claimed by two different devices is left alone, and a
/// claim past its grace period is ignored. Returns the ids of the new members.
pub fn adopt_claims(policy: &mut Policy, claims: &[MembershipProof], now: u64) -> Vec<String> {
    let mut added = vec![];
    let mut used = vec![];
    for inv in &policy.invites {
        let mine: Vec<&MembershipProof> = claims
            .iter()
            .filter(|m| m.verify(&policy.tenant, inv) && claim_live(m, inv, now))
            .collect();
        let Some(first) = mine.first() else { continue };
        if mine.iter().any(|m| m.node_id != first.node_id) {
            continue;
        }
        used.push(inv.id.clone());
        let id = first.node_id.clone();
        if policy.revoked_nodes.contains(&id) || policy.nodes.iter().any(|n| n.id == id) {
            continue;
        }
        let mut name = inv.name.clone();
        let mut n = 2;
        while policy.nodes.iter().any(|x| x.name == name) {
            name = format!("{}-{n}", inv.name);
            n += 1;
        }
        policy.nodes.push(Node {
            id: id.clone(),
            name,
            role: inv.role,
            site: inv.site.clone(),
            groups: inv.groups.clone(),
            overlay_v4: inv.overlay_v4,
            overlay_v6: inv.overlay_v6,
            source_prefixes: vec![],
            invited: Some(Invited {
                invite: inv.id.clone(),
                at: redeemed_at(first, inv),
            }),
        });
        added.push(id);
    }
    policy.invites.retain(|i| !used.contains(&i.id));
    added
}

/// Which alias blocks does each prefix of the pool still have free; used by
/// the admin tooling to allocate a block deterministically.
pub fn allocate_alias(
    pool: Ipv4Net,
    len: u8,
    taken: &[Ipv4Net],
    retired: &[Ipv4Net],
) -> Option<Ipv4Net> {
    pool.subnets(len).ok()?.find(|c| {
        !taken
            .iter()
            .chain(retired.iter())
            .any(|t| t.contains(&c.network()) || c.contains(&t.network()))
    })
}

#[cfg(test)]
mod tests;
