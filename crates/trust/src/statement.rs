//! Two signed statements of a trial besides the verdict: the root key asking
//! (how is it going, or which connections work now), and a device saying what
//! it could reach.

use crate::{
    node_id_from_spki, operator::check_signature, pq, tpm, DeviceKey, KeyKind, TenantSecrets,
    TrustBundle, TrustError,
};
use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1};
use ed25519_dalek::{Signature, Signer};
use rcgen::SigningKey as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::prelude::FromDer;

use outsy_model::TrialCheck;

const ASK_DOMAIN: &[u8] = b"outsy-ask-v1\0";
const REPORT_DOMAIN: &[u8] = b"outsy-report-v1\0";
/// How far an ask may be from the reader's clock.
const ASK_SKEW_SECS: u64 = 120;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ask {
    tenant: String,
    at: u64,
    /// Connections to try under the policy in force, before a trial.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    checks: Vec<TrialCheck>,
}

/// A request from the root key's holder, good for a couple of minutes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAsk {
    pub payload: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

impl SignedAsk {
    /// What a report on these checks names.
    pub fn id(&self) -> String {
        hex::encode(Sha256::digest(self.payload.as_bytes()))
    }

    /// The checks asked for, once signature, tenant and age hold.
    pub fn verify(&self, bundle: &TrustBundle, now: u64) -> Result<Vec<TrialCheck>, TrustError> {
        let payload = unhex(&self.payload)?;
        check_signature(&bundle.policy_key()?, ASK_DOMAIN, &payload, &self.signature)?;
        if let Some(key) = &bundle.pq_signer {
            pq::verify(key, ASK_DOMAIN, &payload, self.pq_signature.as_deref())?;
        }
        let ask: Ask = serde_json::from_slice(&payload).map_err(encoding)?;
        if ask.tenant != bundle.tenant || ask.at.abs_diff(now) > ASK_SKEW_SECS {
            return Err(TrustError::Policy(
                "the request is for another tenant or too old; check both clocks".into(),
            ));
        }
        Ok(ask.checks)
    }
}

impl TenantSecrets {
    pub fn sign_ask(&self, at: u64, checks: &[TrialCheck]) -> Result<SignedAsk, TrustError> {
        let payload = serde_json::to_vec(&Ask {
            tenant: self.tenant.clone(),
            at,
            checks: checks.to_vec(),
        })
        .map_err(encoding)?;
        let mut msg = ASK_DOMAIN.to_vec();
        msg.extend_from_slice(&payload);
        let signature: Signature = self.policy_key().sign(&msg);
        Ok(SignedAsk {
            pq_signature: self
                .pq_seed
                .as_ref()
                .map(|seed| pq::sign(seed, ASK_DOMAIN, &payload))
                .transpose()?,
            payload: hex::encode(payload),
            signature: hex::encode(signature.to_bytes()),
        })
    }
}

/// A statement signed with a device key. The signer's node id follows from the
/// key itself, and the signed policy is what says whose that id is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReport {
    pub payload: String,
    /// The device's SubjectPublicKeyInfo.
    pub key: String,
    pub signature: String,
}

impl DeviceKey {
    pub fn sign_report<T: Serialize>(&self, report: &T) -> Result<SignedReport, TrustError> {
        let payload = serde_json::to_vec(report).map_err(encoding)?;
        let mut msg = REPORT_DOMAIN.to_vec();
        msg.extend_from_slice(&payload);
        let signature = match &self.key {
            KeyKind::Software(k) => k.sign(&msg).map_err(|e| TrustError::Cert(e.to_string()))?,
            KeyKind::Tpm(k) => tpm::TpmKey::sign(k, &msg)?,
        };
        Ok(SignedReport {
            payload: hex::encode(payload),
            key: hex::encode(self.spki()),
            signature: hex::encode(signature),
        })
    }
}

impl SignedReport {
    /// The node that signed this, and what it said.
    pub fn verify<T: serde::de::DeserializeOwned>(&self) -> Result<(String, T), TrustError> {
        let spki = unhex(&self.key)?;
        let payload = unhex(&self.payload)?;
        let (rest, parsed) = x509_parser::x509::SubjectPublicKeyInfo::from_der(&spki)
            .map_err(|e| TrustError::Cert(e.to_string()))?;
        if !rest.is_empty() {
            return Err(TrustError::Cert("trailing bytes after the key".into()));
        }
        let mut msg = REPORT_DOMAIN.to_vec();
        msg.extend_from_slice(&payload);
        // Software device keys are P-384; a TPM holds P-256.
        let point = parsed.subject_public_key.data.as_ref();
        let algorithm = match point.len() {
            65 => &ECDSA_P256_SHA256_ASN1,
            97 => &ECDSA_P384_SHA384_ASN1,
            _ => return Err(TrustError::Cert("not a device key".into())),
        };
        UnparsedPublicKey::new(algorithm, point)
            .verify(&msg, &unhex(&self.signature)?)
            .map_err(|_| TrustError::Policy("the report's signature does not verify".into()))?;
        let report = serde_json::from_slice(&payload).map_err(encoding)?;
        Ok((node_id_from_spki(&spki), report))
    }
}

fn unhex(s: &str) -> Result<Vec<u8>, TrustError> {
    hex::decode(s).map_err(|e| TrustError::Encoding(e.to_string()))
}

fn encoding(e: serde_json::Error) -> TrustError {
    TrustError::Encoding(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_names_the_key_that_signed_it() {
        let key = DeviceKey::generate().unwrap();
        let signed = key.sign_report(&"reached").unwrap();
        let (node, said): (String, String) = signed.verify().unwrap();
        assert_eq!((node, said.as_str()), (key.node_id(), "reached"));

        let other = DeviceKey::generate().unwrap();
        let mut claimed = signed.clone();
        claimed.key = other.sign_report(&"x").unwrap().key;
        assert!(claimed.verify::<String>().is_err());
        let mut edited = signed;
        edited.payload = hex::encode("\"lost\"");
        assert!(edited.verify::<String>().is_err());
    }

    #[test]
    fn an_ask_is_short_lived_and_for_one_tenant() {
        let t = TenantSecrets::generate().unwrap();
        let ask = t.sign_ask(1_000, &[]).unwrap();
        assert!(ask.verify(&t.bundle(), 1_060).is_ok());
        assert!(ask.verify(&t.bundle(), 1_200).is_err());
        let other = TenantSecrets::generate().unwrap();
        assert!(ask.verify(&other.bundle(), 1_000).is_err());
    }
}
