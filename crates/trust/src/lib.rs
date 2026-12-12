//! Three distinct cryptographic roles live here and never share keys:
//!
//! 1. **Device authentication**: X.509 chain `root CA -> issuer CA -> device`
//!    (ECDSA P-256), checked by the TLS layer. The issuer key is the only
//!    online credential the coordinator holds; it cannot grant rights because
//!    rights come only from signed policy.
//! 2. **Policy signatures**: Ed25519 over `"outsy-policy-v1\0" || payload`,
//!    domain separated from every other signature in the system.
//! 3. **Tunnel key agreement**: TLS 1.3 X25519MLKEM768 in `outsy-transport`.
//!    Nothing here touches it.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use outsy_model::{Invite, Policy, POLICY_VERSION};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("certificate error: {0}")]
    Cert(String),
    #[error("signature invalid: {0}")]
    Signature(String),
    #[error("policy rejected: {0}")]
    Policy(String),
    #[error("encoding: {0}")]
    Encoding(String),
}

type Result<T> = std::result::Result<T, TrustError>;

fn cert_err<E: std::fmt::Display>(e: E) -> TrustError {
    TrustError::Cert(e.to_string())
}

pub const POLICY_DOMAIN: &[u8] = b"outsy-policy-v1\0";
pub const INVITE_DOMAIN: &[u8] = b"outsy-invite-v1\0";
pub const NODE_SAN_SUFFIX: &str = "node.outsy.internal";

pub fn random_bytes<const N: usize>() -> [u8; N] {
    rand::random::<[u8; N]>()
}

pub fn random_hex(n: usize) -> String {
    let mut v = vec![0u8; n];
    for chunk in v.chunks_mut(32) {
        let r = random_bytes::<32>();
        let l = chunk.len();
        chunk.copy_from_slice(&r[..l]);
    }
    hex::encode(v)
}

// ---------------------------------------------------------------- bundle

/// Public trust material operators pin: tenant id, root CA, policy signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBundle {
    pub tenant: String,
    pub root_ca_pem: String,
    /// Hex Ed25519 verifying key for policy signatures.
    pub policy_signer: String,
}

impl TrustBundle {
    /// Fingerprint carried over a trusted channel during enrollment. Covers
    /// both the device-auth root and the policy signer, so one comparison
    /// pins both roles.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"outsy-trust-bundle-v1\0");
        h.update(self.tenant.as_bytes());
        h.update([0]);
        h.update(self.root_ca_pem.trim().as_bytes());
        h.update([0]);
        h.update(self.policy_signer.as_bytes());
        let d = hex::encode(h.finalize());
        // 128 bits, grouped for reading aloud.
        d.as_bytes()[..32]
            .chunks(8)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("-")
    }

    pub fn root_der(&self) -> Result<Vec<u8>> {
        pem_to_der(&self.root_ca_pem)
    }

    pub fn policy_key(&self) -> Result<VerifyingKey> {
        let b =
            hex::decode(&self.policy_signer).map_err(|e| TrustError::Encoding(e.to_string()))?;
        let arr: [u8; 32] = b
            .try_into()
            .map_err(|_| TrustError::Encoding("signer key length".into()))?;
        VerifyingKey::from_bytes(&arr).map_err(|e| TrustError::Signature(e.to_string()))
    }
}

pub fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    match x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()).next() {
        Some(block) => Ok(block.map_err(cert_err)?.contents),
        None => Err(TrustError::Encoding("no PEM block".into())),
    }
}

/// Whole days until the first certificate in a PEM bundle (the leaf of a
/// chain) expires; negative once it has.
pub fn cert_days_left(pem: &str) -> Result<i64> {
    let der = pem_to_der(pem)?;
    let (_, c) = x509_parser::parse_x509_certificate(&der).map_err(cert_err)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    Ok((c.validity().not_after.timestamp() - now).div_euclid(86_400))
}

/// All certificates in a PEM bundle, in order.
pub fn pem_chain_to_der(pem: &str) -> Result<Vec<Vec<u8>>> {
    let mut out = vec![];
    for block in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()) {
        out.push(block.map_err(cert_err)?.contents);
    }
    if out.is_empty() {
        return Err(TrustError::Encoding("no PEM block".into()));
    }
    Ok(out)
}

pub fn der_to_pem(der: &[u8], label: &str) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for c in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(c).unwrap_or(""));
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

// ---------------------------------------------------------------- root

/// Passphrase encryption for secret files: PBKDF2-HMAC-SHA256 into AES-256-GCM.
#[derive(Serialize, Deserialize)]
struct Sealed {
    outsy_sealed: u8,
    iterations: u32,
    salt: String,
    nonce: String,
    data: String,
}

const SEAL_ITERATIONS: u32 = 600_000;

fn seal_key(
    passphrase: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<aws_lc_rs::aead::LessSafeKey> {
    use aws_lc_rs::{aead, pbkdf2};
    let rounds = std::num::NonZeroU32::new(iterations)
        .ok_or_else(|| TrustError::Encoding("zero iterations".into()))?;
    let mut key = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        rounds,
        salt,
        passphrase.as_bytes(),
        &mut key,
    );
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, &key)
        .map_err(|_| TrustError::Encoding("key".into()))?;
    Ok(aead::LessSafeKey::new(key))
}

pub fn is_sealed(text: &str) -> bool {
    serde_json::from_str::<Sealed>(text).is_ok()
}

pub fn seal(plain: &str, passphrase: &str) -> Result<String> {
    use aws_lc_rs::aead;
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<12>();
    let mut data = plain.as_bytes().to_vec();
    seal_key(passphrase, &salt, SEAL_ITERATIONS)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::empty(),
            &mut data,
        )
        .map_err(|_| TrustError::Encoding("encryption failed".into()))?;
    let s = Sealed {
        outsy_sealed: 1,
        iterations: SEAL_ITERATIONS,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        data: hex::encode(data),
    };
    serde_json::to_string_pretty(&s).map_err(|e| TrustError::Encoding(e.to_string()))
}

pub fn unseal(text: &str, passphrase: &str) -> Result<String> {
    use aws_lc_rs::aead;
    let enc = |e: &dyn std::fmt::Display| TrustError::Encoding(e.to_string());
    let s: Sealed = serde_json::from_str(text).map_err(|e| enc(&e))?;
    // A tampered file must not be able to make this run for hours.
    if s.outsy_sealed != 1 || s.iterations > 10_000_000 {
        return Err(TrustError::Encoding("unsupported sealed format".into()));
    }
    let salt = hex::decode(&s.salt).map_err(|e| enc(&e))?;
    let nonce: [u8; 12] = hex::decode(&s.nonce)
        .map_err(|e| enc(&e))?
        .try_into()
        .map_err(|_| TrustError::Encoding("nonce length".into()))?;
    let mut data = hex::decode(&s.data).map_err(|e| enc(&e))?;
    let plain = seal_key(passphrase, &salt, s.iterations)?
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::empty(),
            &mut data,
        )
        .map_err(|_| TrustError::Encoding("wrong passphrase or damaged file".into()))?;
    String::from_utf8(plain.to_vec()).map_err(|e| enc(&e))
}

/// Offline tenant secrets. The root CA key signs only the issuer CA; the
/// policy key signs only policies and invites.
pub struct TenantSecrets {
    pub tenant: String,
    pub root_ca_pem: String,
    pub root_key_pem: String,
    pub policy_seed: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct SecretsFile {
    tenant: String,
    root_ca_pem: String,
    root_key_pem: String,
    policy_seed: String,
}

impl TenantSecrets {
    pub fn generate() -> Result<Self> {
        let key = KeyPair::generate().map_err(cert_err)?;
        let mut p = CertificateParams::new(Vec::<String>::new()).map_err(cert_err)?;
        p.distinguished_name = dn("outsy tenant root");
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.not_before = rcgen::date_time_ymd(2024, 1, 1);
        p.not_after = rcgen::date_time_ymd(2054, 1, 1);
        let cert = p.self_signed(&key).map_err(cert_err)?;
        Ok(Self {
            tenant: format!("t-{}", random_hex(6)),
            root_ca_pem: cert.pem(),
            root_key_pem: key.serialize_pem(),
            policy_seed: random_bytes::<32>(),
        })
    }

    pub fn bundle(&self) -> TrustBundle {
        TrustBundle {
            tenant: self.tenant.clone(),
            root_ca_pem: self.root_ca_pem.clone(),
            policy_signer: hex::encode(self.policy_key().verifying_key().to_bytes()),
        }
    }

    pub fn policy_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.policy_seed)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&SecretsFile {
            tenant: self.tenant.clone(),
            root_ca_pem: self.root_ca_pem.clone(),
            root_key_pem: self.root_key_pem.clone(),
            policy_seed: hex::encode(self.policy_seed),
        })
        .unwrap_or_default()
    }

    pub fn from_json(s: &str) -> Result<Self> {
        let f: SecretsFile =
            serde_json::from_str(s).map_err(|e| TrustError::Encoding(e.to_string()))?;
        let seed = hex::decode(&f.policy_seed).map_err(|e| TrustError::Encoding(e.to_string()))?;
        Ok(Self {
            tenant: f.tenant,
            root_ca_pem: f.root_ca_pem,
            root_key_pem: f.root_key_pem,
            policy_seed: seed
                .try_into()
                .map_err(|_| TrustError::Encoding("seed length".into()))?,
        })
    }

    /// Mint the online issuer credential for a coordinator. It is a CA with
    /// path length 0 and can only issue device and service leaf certificates.
    pub fn issue_issuer(&self, valid_days: i64) -> Result<IssuerCredential> {
        let root_key = KeyPair::from_pem(&self.root_key_pem).map_err(cert_err)?;
        let root = Issuer::from_ca_cert_pem(&self.root_ca_pem, root_key).map_err(cert_err)?;
        let key = KeyPair::generate().map_err(cert_err)?;
        let mut p = CertificateParams::new(Vec::<String>::new()).map_err(cert_err)?;
        p.distinguished_name = dn("outsy issuer");
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let (nb, na) = validity(valid_days);
        p.not_before = nb;
        p.not_after = na;
        let cert = p.signed_by(&key, &root).map_err(cert_err)?;
        Ok(IssuerCredential {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        })
    }

    pub fn sign_policy(&self, policy: &Policy) -> Result<SignedPolicy> {
        sign_policy(&self.policy_key(), policy)
    }
}

fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::CommonName, cn);
    d
}

fn validity(days: i64) -> (time::OffsetDateTime, time::OffsetDateTime) {
    let now = time::OffsetDateTime::now_utc();
    (
        now - time::Duration::hours(1),
        now + time::Duration::days(days),
    )
}

// ---------------------------------------------------------------- issuer

#[derive(Clone, Serialize, Deserialize)]
pub struct IssuerCredential {
    pub cert_pem: String,
    pub key_pem: String,
}

/// A device's private identity. The key never leaves the device; enrollment
/// sends only a CSR.
pub struct DeviceKey {
    key: KeyPair,
}

pub fn node_id_from_spki(spki_der: &[u8]) -> String {
    let d = Sha256::digest(spki_der);
    format!("n-{}", hex::encode(&d[..10]))
}

impl DeviceKey {
    pub fn generate() -> Result<Self> {
        Ok(Self {
            key: KeyPair::generate().map_err(cert_err)?,
        })
    }
    pub fn from_pem(pem: &str) -> Result<Self> {
        Ok(Self {
            key: KeyPair::from_pem(pem).map_err(cert_err)?,
        })
    }
    pub fn to_pem(&self) -> String {
        self.key.serialize_pem()
    }
    pub fn pkcs8_der(&self) -> Vec<u8> {
        self.key.serialize_der()
    }
    /// Node ids are derived from the public key, so an id cannot be claimed
    /// without the key.
    pub fn node_id(&self) -> String {
        node_id_from_spki(&self.key.subject_public_key_info())
    }
    pub fn csr_pem(&self) -> Result<String> {
        let id = self.node_id();
        let mut p = CertificateParams::new(vec![node_san(&id)]).map_err(cert_err)?;
        p.distinguished_name = dn(&id);
        let csr = p.serialize_request(&self.key).map_err(cert_err)?;
        csr.pem().map_err(cert_err)
    }
}

pub fn node_san(node_id: &str) -> String {
    format!("{node_id}.{NODE_SAN_SUFFIX}")
}

impl IssuerCredential {
    fn issuer(&self) -> Result<Issuer<'static, KeyPair>> {
        let key = KeyPair::from_pem(&self.key_pem).map_err(cert_err)?;
        Issuer::from_ca_cert_pem(&self.cert_pem, key).map_err(cert_err)
    }

    /// Sign a device CSR. The node id is recomputed from the CSR's public key;
    /// the SAN in the CSR is ignored and replaced, so a device cannot request
    /// another node's name.
    pub fn sign_csr(&self, csr_pem: &str, valid_days: i64) -> Result<String> {
        let mut csr = CertificateSigningRequestParams::from_pem(csr_pem).map_err(cert_err)?;
        let id = node_id_from_spki(&csr.public_key.subject_public_key_info());
        csr.params.subject_alt_names = vec![rcgen::SanType::DnsName(
            node_san(&id).try_into().map_err(cert_err)?,
        )];
        csr.params.distinguished_name = dn(&id);
        csr.params.is_ca = IsCa::NoCa;
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let (nb, na) = validity(valid_days);
        csr.params.not_before = nb;
        csr.params.not_after = na;
        let cert = csr.signed_by(&self.issuer()?).map_err(cert_err)?;
        Ok(cert.pem())
    }

    /// A leaf for a service (coordinator, relay) rather than a node. Clients
    /// reach it by the given DNS name or IP.
    pub fn issue_service(
        &self,
        name: &str,
        sans: Vec<String>,
        valid_days: i64,
    ) -> Result<(String, String)> {
        let key = KeyPair::generate().map_err(cert_err)?;
        let mut p = CertificateParams::new(sans).map_err(cert_err)?;
        p.distinguished_name = dn(name);
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let (nb, na) = validity(valid_days);
        p.not_before = nb;
        p.not_after = na;
        let cert = p.signed_by(&key, &self.issuer()?).map_err(cert_err)?;
        Ok((cert.pem(), key.serialize_pem()))
    }
}

/// Extract the node id from a presented leaf certificate (DER). The caller has
/// already validated the chain; this only reads the identity.
pub fn node_id_from_cert(der: &[u8]) -> Result<String> {
    let (_, c) = x509_parser::parse_x509_certificate(der).map_err(cert_err)?;
    let id = node_id_from_spki(c.public_key().raw);
    let want = node_san(&id);
    let ok = c
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value.general_names.iter().any(
                |g| matches!(g, x509_parser::extensions::GeneralName::DNSName(n) if *n == want),
            )
        })
        .unwrap_or(false);
    if ok {
        Ok(id)
    } else {
        Err(TrustError::Cert(
            "certificate is not a node certificate for its own key".into(),
        ))
    }
}

// ---------------------------------------------------------------- policy

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicy {
    /// Always `outsy.policy.v1`; part of the envelope so unknown types fail.
    pub payload_type: String,
    /// Exact signed bytes, hex. Verifiers parse these bytes, never a re-encoding.
    pub payload: String,
    pub signature: String,
    /// Membership proofs the coordinator collected (see `MembershipProof`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memberships: Vec<MembershipProof>,
}

pub const POLICY_TYPE: &str = "outsy.policy.v1";

pub fn sign_policy(key: &SigningKey, policy: &Policy) -> Result<SignedPolicy> {
    let payload = serde_json::to_vec(policy).map_err(|e| TrustError::Encoding(e.to_string()))?;
    let mut msg = POLICY_DOMAIN.to_vec();
    msg.extend_from_slice(&payload);
    let sig: Signature = key.sign(&msg);
    Ok(SignedPolicy {
        payload_type: POLICY_TYPE.into(),
        payload: hex::encode(payload),
        signature: hex::encode(sig.to_bytes()),
        memberships: vec![],
    })
}

impl SignedPolicy {
    /// Verify the signature and tenant and parse. Expiry, generation and
    /// structure are checked by `outsy-policy`, which owns those rules.
    pub fn verify(&self, bundle: &TrustBundle) -> Result<Policy> {
        if self.payload_type != POLICY_TYPE {
            return Err(TrustError::Policy(format!(
                "unknown payload type {}",
                self.payload_type
            )));
        }
        let payload =
            hex::decode(&self.payload).map_err(|e| TrustError::Encoding(e.to_string()))?;
        let sig = hex::decode(&self.signature).map_err(|e| TrustError::Encoding(e.to_string()))?;
        let sig = Signature::from_slice(&sig).map_err(|e| TrustError::Signature(e.to_string()))?;
        let mut msg = POLICY_DOMAIN.to_vec();
        msg.extend_from_slice(&payload);
        bundle
            .policy_key()?
            .verify(&msg, &sig)
            .map_err(|e| TrustError::Signature(e.to_string()))?;
        let p: Policy =
            serde_json::from_slice(&payload).map_err(|e| TrustError::Encoding(e.to_string()))?;
        if p.version != POLICY_VERSION {
            return Err(TrustError::Policy(format!(
                "unsupported policy version {}",
                p.version
            )));
        }
        if p.tenant != bundle.tenant {
            return Err(TrustError::Policy(
                "policy belongs to another tenant".into(),
            ));
        }
        Ok(p)
    }

    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.payload.as_bytes());
        hex::encode(&h.finalize()[..8])
    }
}

// ---------------------------------------------------------------- invites

/// An invite secret as the operator carries it: `<invite id>.<hex seed>`.
pub struct InviteSecret {
    pub id: String,
    seed: [u8; 32],
}

impl InviteSecret {
    pub fn generate() -> Self {
        Self {
            id: format!("i-{}", random_hex(5)),
            seed: random_bytes::<32>(),
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        let (id, seed) = s
            .trim()
            .split_once('.')
            .ok_or_else(|| TrustError::Encoding("invite format".into()))?;
        let seed = hex::decode(seed).map_err(|e| TrustError::Encoding(e.to_string()))?;
        Ok(Self {
            id: id.to_string(),
            seed: seed
                .try_into()
                .map_err(|_| TrustError::Encoding("invite length".into()))?,
        })
    }
    pub fn encode(&self) -> String {
        format!("{}.{}", self.id, hex::encode(self.seed))
    }
    pub fn public_key(&self) -> String {
        hex::encode(
            SigningKey::from_bytes(&self.seed)
                .verifying_key()
                .to_bytes(),
        )
    }
    /// What the coordinator stores to authenticate redemption without ever
    /// seeing the secret (it sees a signature, not the seed).
    pub fn prove(&self, tenant: &str, node_id: &str) -> MembershipProof {
        let sig = SigningKey::from_bytes(&self.seed).sign(&proof_msg(tenant, &self.id, node_id));
        MembershipProof {
            invite: self.id.clone(),
            node_id: node_id.to_string(),
            signature: hex::encode(sig.to_bytes()),
        }
    }
}

fn proof_msg(tenant: &str, invite: &str, node_id: &str) -> Vec<u8> {
    let mut m = INVITE_DOMAIN.to_vec();
    m.extend_from_slice(format!("{tenant}\0{invite}\0{node_id}").as_bytes());
    m
}

/// Proof that the holder of an invite secret bound `node_id` to the invite.
/// Anyone with the signed policy can verify it offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipProof {
    pub invite: String,
    pub node_id: String,
    pub signature: String,
}

impl MembershipProof {
    pub fn verify(&self, tenant: &str, invite: &Invite) -> bool {
        if invite.id != self.invite {
            return false;
        }
        let (Ok(pk), Ok(sig)) = (
            hex::decode(&invite.public_key),
            hex::decode(&self.signature),
        ) else {
            return false;
        };
        let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk), Signature::from_slice(&sig)) else {
            return false;
        };
        VerifyingKey::from_bytes(&pk)
            .and_then(|k| k.verify(&proof_msg(tenant, &self.invite, &self.node_id), &sig))
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use outsy_model::*;

    fn tiny_policy(tenant: &str) -> Policy {
        Policy {
            version: POLICY_VERSION,
            tenant: tenant.into(),
            generation: 1,
            issued_at: 1,
            expires_at: 2,
            dns_suffix: "outsy.internal".into(),
            overlay_v4: "198.18.0.0/16".parse().unwrap(),
            alias_pool_v4: "198.19.0.0/16".parse().unwrap(),
            overlay_v6: "fd00:1::/48".parse().unwrap(),
            min_profile: SecurityProfile::HybridStrict,
            sites: vec![],
            nodes: vec![],
            invites: vec![],
            grants: vec![],
            services: vec![],
            retired_aliases: vec![],
            revoked_nodes: vec![],
        }
    }

    #[test]
    fn policy_roundtrip_and_tamper() {
        let t = TenantSecrets::generate().unwrap();
        let b = t.bundle();
        let sp = t.sign_policy(&tiny_policy(&t.tenant)).unwrap();
        assert!(sp.verify(&b).is_ok());
        let mut bad = sp.clone();
        bad.payload = bad.payload.replacen("22", "23", 1);
        assert!(bad.verify(&b).is_err());
        // another tenant's signer is rejected
        let other = TenantSecrets::generate().unwrap();
        assert!(sp.verify(&other.bundle()).is_err());
    }

    #[test]
    fn policy_signature_is_domain_separated() {
        let t = TenantSecrets::generate().unwrap();
        let p = tiny_policy(&t.tenant);
        let payload = serde_json::to_vec(&p).unwrap();
        // a signature over the bare payload (no domain) must not verify
        let sig = t.policy_key().sign(&payload);
        let sp = SignedPolicy {
            payload_type: POLICY_TYPE.into(),
            payload: hex::encode(payload),
            signature: hex::encode(sig.to_bytes()),
            memberships: vec![],
        };
        assert!(sp.verify(&t.bundle()).is_err());
    }

    #[test]
    fn device_cert_binds_node_id_to_key() {
        let t = TenantSecrets::generate().unwrap();
        let issuer = t.issue_issuer(30).unwrap();
        let dev = DeviceKey::generate().unwrap();
        let cert = issuer.sign_csr(&dev.csr_pem().unwrap(), 30).unwrap();
        let id = node_id_from_cert(&pem_to_der(&cert).unwrap()).unwrap();
        assert_eq!(id, dev.node_id());
    }

    #[test]
    fn invite_proof() {
        let inv = InviteSecret::generate();
        let rec = Invite {
            id: inv.id.clone(),
            public_key: inv.public_key(),
            role: Role::Roaming,
            site: None,
            name: "laptop".into(),
            groups: vec![],
            expires_at: 0,
            overlay_v4: std::net::Ipv4Addr::new(198, 18, 0, 9),
            overlay_v6: std::net::Ipv6Addr::UNSPECIFIED,
        };
        let proof = inv.prove("t-1", "n-abc");
        assert!(proof.verify("t-1", &rec));
        assert!(!proof.verify("t-2", &rec));
        let mut forged = proof.clone();
        forged.node_id = "n-evil".into();
        assert!(!forged.verify("t-1", &rec));
        let parsed = InviteSecret::parse(&inv.encode()).unwrap();
        assert_eq!(parsed.public_key(), inv.public_key());
    }

    #[test]
    fn sealed_secrets_need_the_right_passphrase() {
        let sealed = seal("root key material", "correct horse").unwrap();
        assert!(is_sealed(&sealed) && !is_sealed("{\"tenant\":\"t\"}"));
        assert!(!sealed.contains("root key"));
        assert_eq!(
            unseal(&sealed, "correct horse").unwrap(),
            "root key material"
        );
        assert!(unseal(&sealed, "wrong").is_err());
    }

    #[test]
    fn days_left_reports_certificate_lifetime() {
        let t = TenantSecrets::generate().unwrap();
        let issuer = t.issue_issuer(30).unwrap();
        assert!((29..=30).contains(&cert_days_left(&issuer.cert_pem).unwrap()));
        assert!(cert_days_left(&t.issue_issuer(-2).unwrap().cert_pem).unwrap() < 0);
    }
}
