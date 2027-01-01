//! Authorization from the same offline-signed policy the daemon enforces.
//!
//! A service here is a service in the policy: it has a site, an owner of the
//! grants, and the operator decides who may connect with the same `outsy`
//! tooling as for tunnels. The embedded node holds no rules of its own, and a
//! new signed snapshot takes effect for every later request without a restart.

use crate::Authorizer;
use outsy_model::Action;
use outsy_policy::{Compiled, Reject, Target};
use outsy_trust::{SignedPolicy, TrustBundle};
use std::sync::{Arc, Mutex, RwLock};

/// Answers "may this peer open this service" from a verified policy.
///
/// `site` is the site this node serves; a service name is looked up among that
/// site's services by name or id. Peers that are not in the policy, services
/// that do not exist and anything without an active grant are refused.
#[derive(Clone)]
pub struct PolicyAuthorizer {
    inner: Arc<Inner>,
}

struct Inner {
    site: String,
    bundle: TrustBundle,
    current: RwLock<Arc<Compiled>>,
    /// The envelope `current` came from, so that no verdict is ever lost.
    signed: Mutex<SignedPolicy>,
}

impl PolicyAuthorizer {
    /// Verify `signed` against the pinned bundle and start enforcing it.
    pub fn new(
        site: impl Into<String>,
        bundle: TrustBundle,
        signed: &SignedPolicy,
        now: u64,
    ) -> Result<Self, Reject> {
        let compiled = Compiled::accept(signed, &bundle, None, now)?;
        Ok(Self {
            inner: Arc::new(Inner {
                site: site.into(),
                bundle,
                current: RwLock::new(Arc::new(compiled)),
                signed: Mutex::new(signed.clone()),
            }),
        })
    }

    /// Replace the policy. Older generations, other tenants and bad signatures
    /// are rejected and the previous policy stays in force.
    pub fn update(&self, signed: &SignedPolicy, now: u64) -> Result<u64, Reject> {
        let current = self.snapshot();
        let have = (current.root_generation, current.policy.generation);
        let mut held = self.inner.signed.lock().unwrap_or_else(|e| e.into_inner());
        let mut signed = signed.clone();
        signed.merge_verdicts(&held);
        signed.prune_verdicts(&self.inner.bundle);
        let next = Compiled::accept(&signed, &self.inner.bundle, Some(have), now)?;
        *held = signed;
        let generation = next.policy.generation;
        *self
            .inner
            .current
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        Ok(generation)
    }

    pub fn generation(&self) -> u64 {
        self.snapshot().policy.generation
    }

    /// The policy in force now: temporary grants and unkept trials end on
    /// time even if no update ever arrives.
    fn snapshot(&self) -> Arc<Compiled> {
        let c = self.stored();
        let now = outsy_policy::wall_secs();
        if c.next_deadline().is_none_or(|t| t > now) {
            return c;
        }
        let mut current = self
            .inner
            .current
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut next = (**current).clone();
        if next.advance(now) {
            *current = Arc::new(next);
        }
        current.clone()
    }

    fn stored(&self) -> Arc<Compiled> {
        self.inner
            .current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The services `peer` may open, by name. Lets an application show a menu
    /// or pre-open flows without probing.
    pub fn services_for(&self, peer: &str) -> Vec<String> {
        let c = self.snapshot();
        if outsy_policy::wall_secs() > c.policy.expires_at {
            return Vec::new();
        }
        let Some(node) = c.nodes.get(peer) else {
            return Vec::new();
        };
        let mut out: Vec<String> = c
            .policy
            .services
            .iter()
            .filter(|s| s.site == self.inner.site)
            .filter(|s| {
                c.decide_for(&node.id, Action::Connect, &c.service_target(s))
                    .allow
            })
            .map(|s| s.name.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

impl Authorizer for PolicyAuthorizer {
    fn allow(&self, peer: &str, service: &str) -> bool {
        let c = self.snapshot();
        // A snapshot past its expiry grants nothing: stale authority fails closed.
        if outsy_policy::wall_secs() > c.policy.expires_at {
            return false;
        }
        let Some(node) = c.nodes.get(peer) else {
            return false;
        };
        c.policy
            .services
            .iter()
            .filter(|s| s.site == self.inner.site && (s.name == service || s.id == service))
            .any(|s| {
                let t: Target<'_> = c.service_target(s);
                c.decide_for(&node.id, Action::Connect, &t).allow
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use outsy_policy::fixture::{two_site_policy, WORKSHOP};
    use outsy_trust::TenantSecrets;

    fn far_future(mut p: outsy_model::Policy) -> outsy_model::Policy {
        p.issued_at = outsy_policy::wall_secs();
        p.expires_at = p.issued_at + 3600;
        p
    }

    #[test]
    fn grants_decide_and_unknown_peers_get_nothing() {
        let t = TenantSecrets::generate().unwrap();
        let p = far_future(two_site_policy(&t.tenant));
        let sp = t.sign_policy(&p).unwrap();
        let a =
            PolicyAuthorizer::new(WORKSHOP, t.bundle(), &sp, outsy_policy::wall_secs()).unwrap();
        assert!(a.allow("n-laptop", "printer"));
        assert!(a.allow("n-laptop", "svc-workshop-printer"));
        assert!(!a.allow("n-laptop", "missing"));
        assert!(!a.allow("n-stranger", "printer"));
        // the home gateway's LAN may connect; the workshop gateway was granted nothing
        assert!(!a.allow("n-gw-w", "printer"));
        assert_eq!(a.services_for("n-laptop"), vec!["printer".to_string()]);
        assert!(a.services_for("n-stranger").is_empty());
    }

    #[test]
    fn a_newer_snapshot_takes_effect_and_an_older_one_is_refused() {
        let t = TenantSecrets::generate().unwrap();
        let now = outsy_policy::wall_secs();
        let mut p = far_future(two_site_policy(&t.tenant));
        p.generation = 2;
        let a =
            PolicyAuthorizer::new(WORKSHOP, t.bundle(), &t.sign_policy(&p).unwrap(), now).unwrap();
        assert!(a.allow("n-laptop", "printer"));

        let mut revoked = p.clone();
        revoked.generation = 3;
        revoked.grants.retain(|g| g.id != "g-conn-w");
        assert_eq!(a.update(&t.sign_policy(&revoked).unwrap(), now).unwrap(), 3);
        assert!(!a.allow("n-laptop", "printer"));

        // replaying the old snapshot must not bring the access back
        assert!(a.update(&t.sign_policy(&p).unwrap(), now).is_err());
        assert!(!a.allow("n-laptop", "printer"));
        assert_eq!(a.generation(), 3);
    }

    #[test]
    fn another_tenants_signature_is_refused() {
        let t = TenantSecrets::generate().unwrap();
        let other = TenantSecrets::generate().unwrap();
        let p = far_future(two_site_policy(&t.tenant));
        let sp = other.sign_policy(&p).unwrap();
        assert!(
            PolicyAuthorizer::new(WORKSHOP, t.bundle(), &sp, outsy_policy::wall_secs()).is_err()
        );
    }
}
