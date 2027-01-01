//! Delegation: the offline root signs an *operator certificate* naming an
//! online key and what it may change. A policy signed with that key carries the
//! root-signed policy it started from, so any verifier can check, with no
//! history, that nothing outside the operator's scopes differs.

use crate::{pq, SignedPolicy, TrustBundle, TrustError, POLICY_DOMAIN, POLICY_TYPE};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use outsy_model::{Policy, Role};
use serde::{Deserialize, Serialize};

pub const OPERATOR_DOMAIN: &[u8] = b"outsy-operator-v1\0";

/// What an operator may change. Nothing here allows replacing the root,
/// changing address ranges, sites or services, or creating operators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Add, revoke and rename roaming members and their invites.
    Members,
    /// The same for site gateways, which can speak for a whole LAN.
    Gateways,
    Grants,
    /// Extend the policy lease.
    Lease,
    /// Change the coordinator addresses.
    Control,
}

impl std::str::FromStr for Scope {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim() {
            "members" => Ok(Scope::Members),
            "gateways" => Ok(Scope::Gateways),
            "grants" => Ok(Scope::Grants),
            "lease" => Ok(Scope::Lease),
            "control" => Ok(Scope::Control),
            other => Err(format!(
                "unknown scope '{other}' (members, gateways, grants, lease, control)"
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorCert {
    pub tenant: String,
    pub id: String,
    /// Hex Ed25519 verifying key.
    pub public_key: String,
    /// Hex ML-DSA-65 verifying key, on a hybrid network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    pub scopes: Vec<Scope>,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOperator {
    pub payload: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

/// The root-signed starting point of an operator-signed policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delegated {
    pub operator: SignedOperator,
    pub base: SignedPolicy,
}

/// What the server keeps: the certificate and the matching private key.
#[derive(Clone, Serialize, Deserialize)]
pub struct OperatorCredential {
    pub cert: SignedOperator,
    pub seed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_seed: Option<String>,
}

fn bad(e: impl std::fmt::Display) -> TrustError {
    TrustError::Encoding(e.to_string())
}

fn signing_bytes(domain: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut m = domain.to_vec();
    m.extend_from_slice(payload);
    m
}

pub(crate) fn check_signature(
    key: &VerifyingKey,
    domain: &[u8],
    payload: &[u8],
    signature_hex: &str,
) -> Result<(), TrustError> {
    let sig = hex::decode(signature_hex).map_err(bad)?;
    let sig = Signature::from_slice(&sig).map_err(|e| TrustError::Signature(e.to_string()))?;
    key.verify(&signing_bytes(domain, payload), &sig)
        .map_err(|e| TrustError::Signature(e.to_string()))
}

impl SignedOperator {
    pub(crate) fn sign(
        root: &SigningKey,
        root_pq: Option<&[u8; 32]>,
        cert: &OperatorCert,
    ) -> Result<Self, TrustError> {
        let payload = serde_json::to_vec(cert).map_err(bad)?;
        let sig: Signature = root.sign(&signing_bytes(OPERATOR_DOMAIN, &payload));
        Ok(Self {
            payload: hex::encode(&payload),
            signature: hex::encode(sig.to_bytes()),
            pq_signature: root_pq
                .map(|s| pq::sign(s, OPERATOR_DOMAIN, &payload))
                .transpose()?,
        })
    }

    /// Check the root's signature and the tenant.
    pub fn verify(&self, bundle: &TrustBundle) -> Result<OperatorCert, TrustError> {
        let payload = hex::decode(&self.payload).map_err(bad)?;
        check_signature(
            &bundle.policy_key()?,
            OPERATOR_DOMAIN,
            &payload,
            &self.signature,
        )?;
        if let Some(key) = &bundle.pq_signer {
            pq::verify(key, OPERATOR_DOMAIN, &payload, self.pq_signature.as_deref())?;
        }
        let c: OperatorCert = serde_json::from_slice(&payload).map_err(bad)?;
        if c.tenant != bundle.tenant {
            return Err(TrustError::Policy(
                "operator certificate belongs to another tenant".into(),
            ));
        }
        Ok(c)
    }
}

impl OperatorCredential {
    fn key(&self) -> Result<SigningKey, TrustError> {
        let seed: [u8; 32] = hex::decode(&self.seed)
            .map_err(bad)?
            .try_into()
            .map_err(|_| TrustError::Encoding("operator seed length".into()))?;
        Ok(SigningKey::from_bytes(&seed))
    }

    /// Sign `policy` as a change to the root-signed `base`. The result is
    /// verified before it is returned, so an operator cannot produce something
    /// every node would refuse.
    pub fn sign_policy(
        &self,
        bundle: &TrustBundle,
        base: &SignedPolicy,
        policy: &Policy,
    ) -> Result<SignedPolicy, TrustError> {
        let mut base = base.clone();
        base.memberships.clear();
        let pq_seed: Option<[u8; 32]> = self
            .pq_seed
            .as_ref()
            .map(|s| {
                hex::decode(s)
                    .map_err(bad)?
                    .try_into()
                    .map_err(|_| TrustError::Encoding("operator ML-DSA seed length".into()))
            })
            .transpose()?;
        let payload = serde_json::to_vec(policy).map_err(bad)?;
        let sig: Signature = self.key()?.sign(&signing_bytes(POLICY_DOMAIN, &payload));
        let signed = SignedPolicy {
            payload_type: POLICY_TYPE.into(),
            payload: hex::encode(&payload),
            signature: hex::encode(sig.to_bytes()),
            memberships: vec![],
            pq_signature: pq_seed
                .map(|s| pq::sign(&s, POLICY_DOMAIN, &payload))
                .transpose()?,
            base: None,
            verdicts: vec![],
            delegated: Some(Box::new(Delegated {
                operator: self.cert.clone(),
                base,
            })),
        };
        signed.verify(bundle)?;
        Ok(signed)
    }
}

/// Refuse any difference between `base` and `new` that `op` was not given.
pub(crate) fn check_scopes(
    op: &OperatorCert,
    base: &Policy,
    new: &Policy,
) -> Result<(), TrustError> {
    let no = |what: &str| {
        Err(TrustError::Policy(format!(
            "operator {} may not change {what}",
            op.id
        )))
    };
    let has = |s: Scope| op.scopes.contains(&s);
    if base.revoked_operators.contains(&op.id) {
        return Err(TrustError::Policy(format!(
            "operator {} was revoked",
            op.id
        )));
    }
    if new.expires_at > op.expires_at {
        return Err(TrustError::Policy(format!(
            "operator {} expires before this lease would",
            op.id
        )));
    }
    if new.generation <= base.generation {
        return no("the generation backwards");
    }
    if new.version != base.version || new.tenant != base.tenant {
        return no("the tenant");
    }
    if new.overlay_v4 != base.overlay_v4
        || new.overlay_v6 != base.overlay_v6
        || new.alias_pool_v4 != base.alias_pool_v4
        || new.dns_suffix != base.dns_suffix
        || new.min_profile != base.min_profile
    {
        return no("address ranges, names or the security profile");
    }
    if new.sites != base.sites
        || new.services != base.services
        || new.retired_aliases != base.retired_aliases
    {
        return no("sites or services");
    }
    if new.trial != base.trial {
        return no("the trial");
    }
    if new.pq_signer != base.pq_signer {
        return no("signing keys");
    }
    if new.revoked_operators != base.revoked_operators {
        return no("operators");
    }
    if new.expires_at > base.expires_at && !has(Scope::Lease) {
        return no("the lease");
    }
    if new.control != base.control && !has(Scope::Control) {
        return no("coordinator addresses");
    }
    if new.grants != base.grants && !has(Scope::Grants) {
        return no("grants");
    }
    for (role, scope, what) in [
        (Role::Roaming, Scope::Members, "members"),
        (Role::Gateway, Scope::Gateways, "gateways"),
    ] {
        let same = new
            .nodes
            .iter()
            .filter(|n| n.role == role)
            .eq(base.nodes.iter().filter(|n| n.role == role))
            && new
                .invites
                .iter()
                .filter(|i| i.role == role)
                .eq(base.invites.iter().filter(|i| i.role == role));
        if !same && !has(scope) {
            return no(what);
        }
    }
    // Extra source prefixes let a node speak for addresses it does not own.
    if new
        .nodes
        .iter()
        .any(|n| !n.source_prefixes.is_empty() && !base.nodes.contains(n))
    {
        return no("routed source prefixes");
    }
    if base
        .revoked_nodes
        .iter()
        .any(|r| !new.revoked_nodes.contains(r))
    {
        return no("a root revocation");
    }
    if new.revoked_nodes != base.revoked_nodes && !has(Scope::Members) && !has(Scope::Gateways) {
        return no("revocations");
    }
    Ok(())
}
