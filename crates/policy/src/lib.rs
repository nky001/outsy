//! Pure policy logic: validation, compilation and authorization decisions.
//! Nothing here programs the kernel or touches the network.

mod clock;
pub mod impact;
mod rules;
mod trial;
mod validate;

pub use clock::{boottime_secs, wall_secs, Lease};
pub mod fixture;
pub use rules::LanRule;
pub use trial::{trial_refusal, TrialState, TrialStatus};
pub use validate::{validate, Issue, MAX_TRIAL_CHECKS, MAX_TRIAL_SECS};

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
///
/// `policy` describes the wiring in force. Its `grants` are empty: who may do
/// what is asked through [`Compiled::decide_for`] and its neighbours, so no
/// caller can decide from one rule set when two apply.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub policy: Policy,
    pub digest: String,
    /// See `SignedPolicy::root_generation`.
    pub root_generation: u64,
    pub nodes: HashMap<String, Node>,
    pub aliases: Vec<AliasMap>,
    rules: Vec<rules::RuleSet>,
    /// Set when the signed policy was published on trial.
    pub trial: Option<TrialState>,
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
        Self::build(p, root, signed, bundle, now)
    }

    /// The signed policy as it stands at `now`, trial and verdicts applied,
    /// without asking whether it is fresh or still valid. For a holder that
    /// serves policy and enforces no traffic.
    pub fn resolve(
        signed: &SignedPolicy,
        bundle: &TrustBundle,
        now: u64,
    ) -> Result<Compiled, Reject> {
        let p = signed
            .verify(bundle)
            .map_err(|e| Reject::new(Code::AuthFailed, e.to_string()))?;
        let root = signed
            .root_generation(bundle)
            .map_err(|e| Reject::new(Code::AuthFailed, e.to_string()))?;
        Self::build(p, root, signed, bundle, now)
    }

    fn build(
        p: Policy,
        root: u64,
        signed: &SignedPolicy,
        bundle: &TrustBundle,
        now: u64,
    ) -> Result<Compiled, Reject> {
        let trial = p.trial.clone();
        let mut c = Self::from_policy(p, &signed.memberships, now);
        c.digest = signed.digest();
        c.root_generation = root;
        match trial {
            Some(t) => Self::resolve_trial(c, signed, bundle, &t, now),
            None => Ok(c),
        }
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
        let mut policy = policy;
        let rules = vec![rules::RuleSet::new(
            std::mem::take(&mut policy.grants),
            policy.services.clone(),
            &nodes,
        )];
        let mut c = Compiled {
            root_generation: policy.generation,
            policy,
            digest: String::new(),
            nodes,
            aliases,
            rules,
            trial: None,
        };
        c.advance(now);
        c
    }

    /// Apply everything that is due at `now`: a trial nobody kept, and
    /// temporary grants that have ended. Returns whether anything changed.
    pub fn advance(&mut self, now: u64) -> bool {
        let reverted = self
            .trial
            .as_ref()
            .is_some_and(|t| t.status == TrialStatus::OnTrial && now >= t.confirm_by)
            && self.end_trial();
        let mut expired = 0;
        for set in &mut self.rules {
            expired += set.expire(now);
        }
        reverted || expired > 0
    }

    /// When `advance` next has something to do.
    pub fn next_deadline(&self) -> Option<u64> {
        let grants = self
            .rules
            .iter()
            .flat_map(|s| &s.grants)
            .filter_map(|g| g.expires_at);
        let trial = self
            .trial
            .iter()
            .filter(|t| t.status == TrialStatus::OnTrial)
            .map(|t| t.confirm_by);
        grants.chain(trial).min()
    }

    /// The expired temporary grant that used to allow this, if any.
    pub fn expired_grant_for(&self, node: &str, action: Action, t: &Target<'_>) -> Option<&Grant> {
        self.rules.iter().find_map(|set| {
            let who = set.principals.get(node)?;
            set.expired.iter().find(|g| {
                g.effect == Effect::Allow
                    && g.action == action
                    && g.principals.iter().any(|p| who.contains(p))
                    && rules::resource_matches(&set.services, &g.resource, t)
            })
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

    /// May this device do `action` on the target? Every rule set in force
    /// must allow it.
    pub fn decide_for(&self, node: &str, action: Action, t: &Target<'_>) -> Decision {
        let mut result = Decision {
            allow: false,
            reason: Reason::NoGrant,
        };
        if !self.nodes.contains_key(node) {
            return result;
        }
        for (i, set) in self.rules.iter().enumerate() {
            let Some(who) = set.principals.get(node) else {
                return Decision {
                    allow: false,
                    reason: Reason::NoGrant,
                };
            };
            let d = set.decide(who, action, t);
            if !d.allow {
                return d;
            }
            if i == 0 {
                result = d;
            }
        }
        result
    }

    /// The same question for a group or a LAN that has no device yet; used to
    /// describe what a policy allows.
    pub(crate) fn decide(&self, who: &[Principal], action: Action, t: &Target<'_>) -> Decision {
        let mut result = Decision {
            allow: false,
            reason: Reason::NoGrant,
        };
        for (i, set) in self.rules.iter().enumerate() {
            let d = set.decide(who, action, t);
            if !d.allow {
                return d;
            }
            if i == 0 {
                result = d;
            }
        }
        result
    }

    /// Whether any rule lets this device connect to something at `site`, so
    /// that a route to it is worth having.
    pub fn may_reach_site(&self, node: &str, site: &str) -> bool {
        !self.rules.is_empty()
            && self.rules.iter().all(|set| {
                set.principals
                    .get(node)
                    .is_some_and(|who| set.may_reach_site(who, site))
            })
    }

    /// What the LAN behind the gateway of `site` may start.
    pub fn lan_rules(&self, site: &str) -> Vec<LanRule> {
        let mut sets = self.rules.iter().map(|s| s.lan_rules(self, site));
        let first = sets.next().unwrap_or_default();
        sets.fold(first, |a, b| rules::intersect(&a, &b))
    }

    /// Everything that decides who may do what. It excludes generation and
    /// validity dates, so a routine lease renewal compares equal.
    pub fn authz_fingerprint(&self) -> String {
        let mut nodes: Vec<&Node> = self.nodes.values().collect();
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        let rules: Vec<_> = self
            .rules
            .iter()
            .map(|s| {
                let who: std::collections::BTreeMap<_, _> = s.principals.iter().collect();
                format!("{:?}{who:?}{:?}", s.grants, s.services)
            })
            .collect();
        format!(
            "{nodes:?}|{rules:?}|{:?}|{:?}",
            self.policy.services, self.policy.sites
        )
    }

    /// Whether anything allowed under `before` may be refused now, so that a
    /// host plan made for `before` must never be restored.
    pub fn narrowed_since(&self, before: &Compiled) -> bool {
        if self.rules.len() > before.rules.len()
            || before.nodes.keys().any(|k| !self.nodes.contains_key(k))
            || before
                .policy
                .services
                .iter()
                .any(|s| !self.policy.services.contains(s))
            || before.policy.sites.iter().any(|old| {
                self.policy
                    .site(&old.id)
                    .is_none_or(|new| old.exports.iter().any(|e| !new.exports.contains(e)))
            })
        {
            return true;
        }
        before.rules.iter().zip(&self.rules).any(|(old, new)| {
            old.principals.iter().any(|(id, who)| {
                new.principals
                    .get(id)
                    .is_some_and(|now| who.iter().any(|p| !now.contains(p)))
            }) || old
                .grants
                .iter()
                .any(|g| g.effect == Effect::Allow && !new.grants.contains(g))
                || new
                    .grants
                    .iter()
                    .any(|g| g.effect == Effect::Deny && !old.grants.contains(g))
        })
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

    /// Services a device may see (`discovery.read`).
    pub fn visible_services(&self, node: &str) -> Vec<&Service> {
        self.policy
            .services
            .iter()
            .filter(|s| {
                self.decide_for(node, Action::Discover, &self.service_target(s))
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
#[cfg(test)]
mod trial_tests;
