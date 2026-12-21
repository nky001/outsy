//! Hybrid certificates. Every certificate stays a classical X.509 certificate
//! that any TLS stack can read, and also carries an ML-DSA-65 public key in a
//! non-critical extension. The issuer vouches for that key with its own
//! ML-DSA-65 key, and so on up to the tenant root:
//!
//! ```text
//! root    classical key + ML-DSA key (the network's `pq_signer`)
//! issuer  classical cert by root, ML-DSA key vouched for by root's ML-DSA key
//! leaf    classical cert by issuer, ML-DSA key vouched for by issuer's ML-DSA key
//! ```
//!
//! In the handshake the leaf signs with both keys (see `outsy_transport`), so
//! forging an identity needs both a classical and a post-quantum break.

use crate::TrustError;
use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, TrustError>;

/// Object identifier of the extension, in the `2.25` arc, which needs no
/// registration.
pub const HYBRID_EXTENSION: &[u64] = &[2, 25, 998_978_253_574_842_796];
const EXTENSION_VERSION: u8 = 1;
const VOUCH_DOMAIN: &[u8] = b"outsy.hybrid-cert.v1\0";
/// What the leaf signs with its ML-DSA key in a handshake, before the message.
pub const HANDSHAKE_DOMAIN: &[u8] = b"outsy.hybrid-handshake.v1\0";
const CSR_DOMAIN: &[u8] = b"outsy.hybrid-csr.v1\0";
/// PEM label of a device's ML-DSA-65 seed, kept beside its classical key.
pub const SEED_PEM_LABEL: &str = "OUTSY ML-DSA-65 SEED";

pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;

/// What a certificate is: the vouching message says so, so a leaf's voucher
/// can never pass for an issuer's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Issuer = b'C' as isize,
    Leaf = b'L' as isize,
}

fn bad(what: impl std::fmt::Display) -> TrustError {
    TrustError::Signature(format!("hybrid certificate: {what}"))
}

fn key(seed: &[u8; 32]) -> Result<PqdsaKeyPair> {
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).map_err(|_| bad("unusable ML-DSA key"))
}

pub fn public_key(seed: &[u8; 32]) -> Result<Vec<u8>> {
    Ok(key(seed)?.public_key().as_ref().to_vec())
}

pub fn sign(seed: &[u8; 32], domain: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let mut m = domain.to_vec();
    m.extend_from_slice(message);
    let mut out = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
    let n = key(seed)?
        .sign(&m, &mut out)
        .map_err(|_| bad("signing failed"))?;
    out.truncate(n);
    Ok(out)
}

pub fn verify(public_key: &[u8], domain: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let mut m = domain.to_vec();
    m.extend_from_slice(message);
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(&m, signature)
        .is_ok()
}

fn vouch_message(kind: Kind, spki: &[u8], pq_key: &[u8], not_after: i64) -> Vec<u8> {
    let mut m = vec![kind as u8];
    m.extend_from_slice(&Sha256::digest(spki));
    m.extend_from_slice(pq_key);
    m.extend_from_slice(&not_after.to_be_bytes());
    m
}

/// The extension for a certificate with classical key `spki` and ML-DSA key
/// `pq_key`, vouched for by the issuer's seed. `not_after` must be the
/// certificate's own, in whole seconds.
pub fn extension(
    kind: Kind,
    issuer_seed: &[u8; 32],
    spki: &[u8],
    pq_key: &[u8],
    not_after: i64,
) -> Result<rcgen::CustomExtension> {
    let voucher = sign(
        issuer_seed,
        VOUCH_DOMAIN,
        &vouch_message(kind, spki, pq_key, not_after),
    )?;
    let mut content = vec![EXTENSION_VERSION];
    content.extend_from_slice(pq_key);
    content.extend_from_slice(&voucher);
    Ok(rcgen::CustomExtension::from_oid_content(
        HYBRID_EXTENSION,
        content,
    ))
}

/// The parts of a certificate the hybrid checks need.
pub struct HybridCert {
    pub spki: Vec<u8>,
    pub not_after: i64,
    /// ML-DSA-65 public key and the issuer's voucher, if the certificate has them.
    pub pq: Option<(Vec<u8>, Vec<u8>)>,
    pub subject: Vec<u8>,
    pub issuer: Vec<u8>,
}

impl HybridCert {
    pub fn parse(der: &[u8]) -> Result<Self> {
        let (_, c) = x509_parser::parse_x509_certificate(der).map_err(bad)?;
        let oid: Vec<u64> = HYBRID_EXTENSION.to_vec();
        let mut pq = None;
        for ext in c.extensions() {
            let here: Option<Vec<u64>> = ext.oid.iter().map(|i| i.collect());
            if here.as_deref() != Some(oid.as_slice()) {
                continue;
            }
            let v = ext.value;
            if v.len() != 1 + PUBLIC_KEY_LEN + SIGNATURE_LEN || v[0] != EXTENSION_VERSION {
                return Err(bad("malformed ML-DSA extension"));
            }
            let (k, s) = v[1..].split_at(PUBLIC_KEY_LEN);
            pq = Some((k.to_vec(), s.to_vec()));
        }
        Ok(Self {
            spki: c.public_key().raw.to_vec(),
            not_after: c.validity().not_after.timestamp(),
            pq,
            subject: c.subject().as_raw().to_vec(),
            issuer: c.issuer().as_raw().to_vec(),
        })
    }

    /// The classical public key (the bit string inside the SPKI).
    pub fn classical_key(der: &[u8]) -> Result<Vec<u8>> {
        let (_, c) = x509_parser::parse_x509_certificate(der).map_err(bad)?;
        Ok(c.public_key().subject_public_key.data.to_vec())
    }

    fn vouched_by(&self, kind: Kind, issuer_key: &[u8]) -> bool {
        let Some((k, voucher)) = &self.pq else {
            return false;
        };
        verify(
            issuer_key,
            VOUCH_DOMAIN,
            &vouch_message(kind, &self.spki, k, self.not_after),
            voucher,
        )
    }
}

/// Check the ML-DSA half of a chain the classical checks already accepted.
/// Returns the leaf's ML-DSA key, or `None` for a classical leaf. A leaf
/// that claims a key which does not chain to `root_key` is an error.
pub fn check_chain(
    leaf_der: &[u8],
    intermediates: &[&[u8]],
    root_key: &[u8],
) -> Result<Option<Vec<u8>>> {
    let leaf = HybridCert::parse(leaf_der)?;
    let Some((leaf_key, _)) = leaf.pq.clone() else {
        return Ok(None);
    };
    let mut parent = None;
    for der in intermediates {
        let c = HybridCert::parse(der)?;
        if c.subject == leaf.issuer {
            parent = Some(c);
            break;
        }
    }
    let issuer_key = match parent {
        // Signed by the root itself.
        None => root_key.to_vec(),
        Some(issuer) => {
            if !issuer.vouched_by(Kind::Issuer, root_key) {
                return Err(bad(
                    "the issuer's ML-DSA key is not vouched for by the root",
                ));
            }
            issuer.pq.map(|(k, _)| k).unwrap_or_default()
        }
    };
    if !leaf.vouched_by(Kind::Leaf, &issuer_key) {
        return Err(bad("the ML-DSA key is not vouched for by its issuer"));
    }
    Ok(Some(leaf_key))
}

/// What a device sends with its CSR: its ML-DSA key and proof that it holds it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PqRequest {
    pub public_key: String,
    pub proof: String,
}

impl PqRequest {
    pub fn new(seed: &[u8; 32], csr_pem: &str) -> Result<Self> {
        Ok(Self {
            public_key: hex::encode(public_key(seed)?),
            proof: hex::encode(sign(seed, CSR_DOMAIN, csr_pem.as_bytes())?),
        })
    }

    /// The key, if the proof over this CSR holds.
    pub fn checked(&self, csr_pem: &str) -> Result<Vec<u8>> {
        let k = hex::decode(&self.public_key).map_err(bad)?;
        let p = hex::decode(&self.proof).map_err(bad)?;
        if k.len() != PUBLIC_KEY_LEN || !verify(&k, CSR_DOMAIN, csr_pem.as_bytes(), &p) {
            return Err(bad("the device did not prove it holds its ML-DSA key"));
        }
        Ok(k)
    }
}

/// What a device sends for a certificate: the CSR for its classical key and,
/// on a hybrid network, its ML-DSA key, made now if the key file has none.
/// Returns the key file to keep (with the seed), the CSR and the request.
pub fn request(key_pem: &str, hybrid_network: bool) -> Result<(String, String, Option<PqRequest>)> {
    let (classical, seed) = split_key_pem(key_pem)?;
    let csr_pem = crate::DeviceKey::from_pem(&classical)?.csr_pem()?;
    let seed = match seed {
        Some(s) => Some(s),
        None if hybrid_network => Some(crate::random_bytes::<32>()),
        None => None,
    };
    match seed {
        Some(seed) => Ok((
            format!("{}\n{}", classical.trim_end(), seed_pem(&seed)),
            csr_pem.clone(),
            Some(PqRequest::new(&seed, &csr_pem)?),
        )),
        None => Ok((key_pem.to_string(), csr_pem, None)),
    }
}

/// Whether the leaf of a PEM chain carries an ML-DSA key.
pub fn chain_is_hybrid(chain_pem: &str) -> bool {
    crate::pem_to_der(chain_pem)
        .and_then(|d| HybridCert::parse(&d))
        .is_ok_and(|c| c.pq.is_some())
}

pub fn seed_pem(seed: &[u8; 32]) -> String {
    crate::der_to_pem(seed, SEED_PEM_LABEL)
}

/// Split a key file into its classical PEM and the ML-DSA seed, if any.
pub fn split_key_pem(pem: &str) -> Result<(String, Option<[u8; 32]>)> {
    let begin = format!("-----BEGIN {SEED_PEM_LABEL}-----");
    let end = format!("-----END {SEED_PEM_LABEL}-----");
    let Some(a) = pem.find(&begin) else {
        return Ok((pem.to_string(), None));
    };
    let b = pem[a..]
        .find(&end)
        .map(|i| a + i + end.len())
        .ok_or_else(|| bad("unterminated seed block"))?;
    let block = &pem[a..b];
    let der = crate::pem_to_der(block)?;
    let seed: [u8; 32] = der.try_into().map_err(|_| bad("seed length"))?;
    let rest = format!("{}{}", &pem[..a], &pem[b..]);
    Ok((rest.trim().to_string() + "\n", Some(seed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_voucher_binds_kind_key_and_expiry() {
        let root = [1u8; 32];
        let device = [2u8; 32];
        let k = public_key(&device).unwrap();
        let m = vouch_message(Kind::Leaf, b"spki", &k, 100);
        let s = sign(&root, VOUCH_DOMAIN, &m).unwrap();
        let rk = public_key(&root).unwrap();
        assert!(verify(&rk, VOUCH_DOMAIN, &m, &s));
        for other in [
            vouch_message(Kind::Issuer, b"spki", &k, 100),
            vouch_message(Kind::Leaf, b"spkj", &k, 100),
            vouch_message(Kind::Leaf, b"spki", &k, 101),
        ] {
            assert!(!verify(&rk, VOUCH_DOMAIN, &other, &s));
        }
    }

    #[test]
    fn a_csr_proof_is_tied_to_its_csr() {
        let seed = [3u8; 32];
        let r = PqRequest::new(&seed, "csr one").unwrap();
        assert!(r.checked("csr one").is_ok());
        assert!(r.checked("csr two").is_err());
    }

    #[test]
    fn the_seed_rides_in_the_key_file() {
        let seed = [4u8; 32];
        let file = format!(
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n{}",
            seed_pem(&seed)
        );
        let (classical, got) = split_key_pem(&file).unwrap();
        assert_eq!(got, Some(seed));
        assert!(!classical.contains(SEED_PEM_LABEL));
        assert!(classical.contains("PRIVATE KEY"));
        let (same, none) = split_key_pem(&classical).unwrap();
        assert_eq!((same.as_str(), none), (classical.as_str(), None));
    }
}
