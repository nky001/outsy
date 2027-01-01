//! A policy on trial, and what a node allows if nobody keeps it.
//!
//! The fallback is the base (the last kept policy) narrowed by the new one:
//! it allows nothing that either forbids, so taking access away is never
//! undone. Where things are (addresses, sites, services) comes from the base,
//! which is the part a mistake can cut you off with.

use crate::{Code, Compiled, Reject};
use outsy_model::*;
use outsy_trust::{MembershipProof, SignedPolicy, TrustBundle};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialStatus {
    /// The new policy is in force until `confirm_by`.
    OnTrial,
    /// The root key said keep.
    Kept,
    /// Dropped, or nobody kept it in time: the fallback is in force.
    Reverted,
}

#[derive(Debug, Clone)]
pub struct TrialState {
    pub status: TrialStatus,
    pub confirm_by: UnixSecs,
    /// What a verdict on this trial names.
    pub subject: String,
    pub checks: Vec<TrialCheck>,
    /// Present only while on trial.
    fallback: Option<Box<Compiled>>,
}

fn invalid(reason: impl Into<String>) -> Reject {
    Reject::new(Code::Invalid, reason)
}

impl Compiled {
    /// The signed policy `p` carries a trial: work out what is in force.
    pub(crate) fn resolve_trial(
        new: Compiled,
        signed: &SignedPolicy,
        bundle: &TrustBundle,
        trial: &Trial,
        now: u64,
    ) -> Result<Compiled, Reject> {
        let envelope = signed
            .base
            .as_deref()
            .ok_or_else(|| invalid("a policy on trial must come with its base"))?;
        if envelope.full_digest() != trial.base {
            return Err(invalid("the base is not the one the trial names"));
        }
        let base = envelope
            .verify(bundle)
            .map_err(|e| Reject::new(Code::AuthFailed, e.to_string()))?;
        if base.generation >= new.policy.generation {
            return Err(invalid("the base is not older than the trial"));
        }
        // A drop outranks a keep, whatever order they were signed in.
        let subject = signed.trial_subject();
        let verdicts: Vec<bool> = signed
            .verdicts
            .iter()
            .filter_map(|v| v.verify(bundle).ok())
            .filter(|v| v.policy == subject)
            .map(|v| v.keep)
            .collect();
        let status = if verdicts.contains(&false) {
            TrialStatus::Reverted
        } else if verdicts.contains(&true) {
            TrialStatus::Kept
        } else if now < trial.confirm_by {
            TrialStatus::OnTrial
        } else {
            TrialStatus::Reverted
        };
        let mut state = TrialState {
            status,
            confirm_by: trial.confirm_by,
            subject,
            checks: trial.checks.clone(),
            fallback: None,
        };
        if status == TrialStatus::Kept {
            let mut c = new;
            c.trial = Some(state);
            return Ok(c);
        }
        let memberships: Vec<MembershipProof> = signed
            .memberships
            .iter()
            .chain(&envelope.memberships)
            .cloned()
            .collect();
        let mut fallback = fallback(base, &new, &memberships, now);
        match status {
            TrialStatus::OnTrial => {
                fallback.trial = Some(TrialState {
                    status: TrialStatus::Reverted,
                    ..state.clone()
                });
                state.fallback = Some(Box::new(fallback));
                let mut c = new;
                c.trial = Some(state);
                Ok(c)
            }
            _ => {
                fallback.trial = Some(state);
                Ok(fallback)
            }
        }
    }

    /// What this node will allow if the trial is not kept.
    pub fn fallback(&self) -> Option<&Compiled> {
        self.trial.as_ref()?.fallback.as_deref()
    }

    /// Give up on a trial that is still open. Returns whether anything changed.
    pub fn end_trial(&mut self) -> bool {
        let Some(mut next) = self.trial.as_mut().and_then(|t| t.fallback.take()) else {
            return false;
        };
        next.digest = format!("{}-fallback", self.digest);
        next.root_generation = self.root_generation;
        *self = *next;
        true
    }
}

/// Why `new` cannot be published on trial over `base`: changes whose fallback
/// would not mean what either policy says.
pub fn trial_refusal(base: &Policy, new: &Policy) -> Option<String> {
    if base.pq_signer != new.pq_signer {
        return Some(
            "adding the second signing key cannot be undone; publish it on its own".into(),
        );
    }
    if base.tenant != new.tenant {
        return Some("the two policies belong to different networks".into());
    }
    for s in &new.services {
        if base
            .services
            .iter()
            .any(|b| b.id == s.id && b.site != s.site)
        {
            return Some(format!(
                "service id {} now means something at another site; give it a new id",
                s.id
            ));
        }
    }
    // Moving something and rewriting the rules written against its address or
    // port in one step: the fallback would use the old address with new rules.
    let moved: HashSet<&str> = new
        .sites
        .iter()
        .filter(|s| {
            let Some(old) = base.site(&s.id) else {
                return false;
            };
            s.exports.iter().any(|e| {
                old.exports
                    .iter()
                    .any(|o| o.id == e.id && (o.cidr != e.cidr || o.alias != e.alias))
            }) || new.services.iter().filter(|x| x.site == s.id).any(|x| {
                base.services
                    .iter()
                    .any(|o| o.id == x.id && (o.addr != x.addr || o.port != x.port))
            })
        })
        .map(|s| s.id.as_str())
        .collect();
    let narrowed = |p: &Policy| -> Vec<Grant> {
        p.grants
            .iter()
            .filter(|g| moved.contains(g.resource.site.as_str()))
            .filter(|g| g.resource.cidr.is_some() || !g.resource.ports.is_empty())
            .cloned()
            .collect()
    };
    let (before, after) = (narrowed(base), narrowed(new));
    if before != after {
        return Some(
            "this moves an address or port and changes rules written against addresses or ports at the same site; publish the two separately".into(),
        );
    }
    None
}

/// Base narrowed by `new`, which is already compiled.
fn fallback(
    mut base: Policy,
    new: &Compiled,
    memberships: &[MembershipProof],
    now: u64,
) -> Compiled {
    // The new policy is root-signed, so where it lists a device as having
    // redeemed one of the base's invites, the base knows that device too.
    for n in &new.policy.nodes {
        let Some(invited) = &n.invited else { continue };
        let Some(inv) = base.invites.iter().find(|i| i.id == invited.invite) else {
            continue;
        };
        if base.node(&n.id).is_none() {
            let node = Node {
                id: n.id.clone(),
                name: inv.name.clone(),
                role: inv.role,
                site: inv.site.clone(),
                groups: inv.groups.clone(),
                overlay_v4: inv.overlay_v4,
                overlay_v6: inv.overlay_v6,
                source_prefixes: vec![],
                invited: Some(invited.clone()),
            };
            base.nodes.push(node);
        }
    }
    let old = Compiled::from_policy(base.clone(), memberships, now);

    let mut p = new.policy.clone();
    p.trial = None;
    p.dns_suffix = base.dns_suffix.clone();
    p.overlay_v4 = base.overlay_v4;
    p.overlay_v6 = base.overlay_v6;
    p.alias_pool_v4 = base.alias_pool_v4;
    p.control = base.control.clone();
    if base.min_profile.requires_pq_auth() {
        p.min_profile = base.min_profile;
    }
    p.sites = base
        .sites
        .iter()
        .filter_map(|b| {
            let n = new.policy.site(&b.id)?;
            let mut s = b.clone();
            s.exports.retain(|e| n.exports.iter().any(|x| x.id == e.id));
            Some(s)
        })
        .collect();
    p.services = base
        .services
        .iter()
        .filter(|s| {
            new.policy.services.iter().any(|x| x.id == s.id)
                && p.sites
                    .iter()
                    .any(|site| site.id == s.site && site.exports.iter().any(|e| e.id == s.export))
        })
        .cloned()
        .collect();
    p.invites
        .retain(|i| base.invites.iter().any(|b| b.id == i.id));
    union(&mut p.revoked_nodes, &base.revoked_nodes);
    union(&mut p.revoked_operators, &base.revoked_operators);
    union(&mut p.retired_aliases, &base.retired_aliases);

    let revoked: HashSet<&String> = p.revoked_nodes.iter().collect();
    let nodes: HashMap<String, Node> = old
        .nodes
        .iter()
        .filter(|(id, _)| !revoked.contains(id))
        .filter_map(|(id, b)| {
            let n = new.nodes.get(id)?;
            let mut node = b.clone();
            node.groups.retain(|g| n.groups.contains(g));
            node.source_prefixes
                .retain(|x| n.source_prefixes.contains(x));
            Some((id.clone(), node))
        })
        .collect();
    p.nodes = base
        .nodes
        .iter()
        .chain(&new.policy.nodes)
        .map(|n| n.id.clone())
        .collect::<Vec<_>>()
        .iter()
        .fold(vec![], |mut list: Vec<Node>, id| {
            if let Some(n) = nodes.get(id) {
                if !list.iter().any(|x| &x.id == id) {
                    list.push(n.clone());
                }
            }
            list
        });

    // Names mean what the base says they are, even in the new policy's rules.
    let mut new_rules = new.rules.clone();
    for set in &mut new_rules {
        for s in &mut set.services {
            if let Some(b) = base.services.iter().find(|b| b.id == s.id) {
                *s = b.clone();
            }
        }
    }
    let mut rules = vec![];
    for mut set in new_rules.into_iter().chain(old.rules.iter().cloned()) {
        set.principals.retain(|id, _| nodes.contains_key(id));
        rules.push(set);
    }
    let mut c = Compiled::from_policy(p, &[], now);
    c.nodes = nodes;
    c.rules = rules;
    c.root_generation = new.root_generation;
    c.digest = format!("{}-fallback", new.digest);
    c
}

fn union<T: Clone + PartialEq>(into: &mut Vec<T>, from: &[T]) {
    for x in from {
        if !into.contains(x) {
            into.push(x.clone());
        }
    }
}
