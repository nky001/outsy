//! The root key's answer to a policy on trial: keep it, or drop it.
//!
//! A verdict names the root-signed policy by the full digest of its payload, so
//! it is worthless for any other. Operator policies built on that root policy
//! carry the same trial and take the same verdict.

use crate::{operator::check_signature, pq, SignedPolicy, TenantSecrets, TrustBundle, TrustError};
use ed25519_dalek::{Signature, Signer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const VERDICT_DOMAIN: &[u8] = b"outsy-verdict-v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    pub tenant: String,
    /// `SignedPolicy::trial_subject` of the policy judged.
    pub policy: String,
    pub keep: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedVerdict {
    pub payload: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

impl SignedVerdict {
    pub fn verify(&self, bundle: &TrustBundle) -> Result<Verdict, TrustError> {
        let payload =
            hex::decode(&self.payload).map_err(|e| TrustError::Encoding(e.to_string()))?;
        check_signature(
            &bundle.policy_key()?,
            VERDICT_DOMAIN,
            &payload,
            &self.signature,
        )?;
        if let Some(key) = &bundle.pq_signer {
            pq::verify(key, VERDICT_DOMAIN, &payload, self.pq_signature.as_deref())?;
        }
        let v: Verdict =
            serde_json::from_slice(&payload).map_err(|e| TrustError::Encoding(e.to_string()))?;
        if v.tenant != bundle.tenant {
            return Err(TrustError::Policy(
                "verdict belongs to another tenant".into(),
            ));
        }
        Ok(v)
    }
}

impl TenantSecrets {
    pub fn sign_verdict(&self, policy: &str, keep: bool) -> Result<SignedVerdict, TrustError> {
        let payload = serde_json::to_vec(&Verdict {
            tenant: self.tenant.clone(),
            policy: policy.into(),
            keep,
        })
        .map_err(|e| TrustError::Encoding(e.to_string()))?;
        let mut msg = VERDICT_DOMAIN.to_vec();
        msg.extend_from_slice(&payload);
        let signature: Signature = self.policy_key().sign(&msg);
        Ok(SignedVerdict {
            pq_signature: self
                .pq_seed
                .as_ref()
                .map(|seed| pq::sign(seed, VERDICT_DOMAIN, &payload))
                .transpose()?,
            payload: hex::encode(payload),
            signature: hex::encode(signature.to_bytes()),
        })
    }
}

impl SignedPolicy {
    /// Full SHA-256 of the signed payload bytes (`digest` is only a short label).
    pub fn full_digest(&self) -> String {
        hex::encode(Sha256::digest(self.payload.as_bytes()))
    }

    /// What a verdict on this policy names: the root-signed policy it is, or
    /// starts from.
    pub fn trial_subject(&self) -> String {
        match &self.delegated {
            Some(d) => d.base.full_digest(),
            None => self.full_digest(),
        }
    }

    /// Put this policy on top of `base`, the policy in force before it, which
    /// the signed `trial` names by digest. The base's own history is dropped.
    pub fn attach_base(&mut self, base: &SignedPolicy) {
        let mut base = base.clone();
        base.base = None;
        base.verdicts.clear();
        self.base = Some(Box::new(base));
    }

    /// Drop what anyone passing this along could have added: verdicts that do
    /// not verify or judge something else, and repeats. At most one `keep` and
    /// one `drop` remain.
    pub fn prune_verdicts(&mut self, bundle: &TrustBundle) {
        if let Some(base) = &mut self.base {
            base.base = None;
            base.verdicts.clear();
        }
        let subject = self.trial_subject();
        let mut seen = [false; 2];
        self.verdicts.retain(|v| match v.verify(bundle) {
            Ok(v) if v.policy == subject => {
                !std::mem::replace(&mut seen[usize::from(v.keep)], true)
            }
            _ => false,
        });
    }

    /// Keep every verdict either copy has. A copy without a `drop` must not be
    /// able to make a node forget it.
    pub fn merge_verdicts(&mut self, held: &SignedPolicy) {
        if self.trial_subject() != held.trial_subject() {
            return;
        }
        for v in &held.verdicts {
            if !self.verdicts.contains(v) {
                self.verdicts.push(v.clone());
            }
        }
    }
}
