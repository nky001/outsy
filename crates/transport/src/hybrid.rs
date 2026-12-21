//! Hybrid handshake signatures: ECDSA P-256 and ML-DSA-65 over the same TLS
//! 1.3 handshake, under a signature scheme from the range TLS reserves for
//! private use. Both ends are Outsy, so nothing outside needs to know it.
//!
//! Signature layout: `u16 classical scheme || u16 length of the ECDSA
//! signature || ECDSA (DER) || ML-DSA-65`. The classical half is ECDSA P-384
//! (software keys) or P-256 (TPM keys). The ML-DSA half signs `HANDSHAKE_DOMAIN || message`, so it
//! cannot be lifted into any other protocol.
//!
//! A certificate that carries an ML-DSA key (see `outsy_trust::hybrid`) must
//! sign this way; a classical signature from it is refused, so the second key
//! cannot be stripped off. Once `require` is set, certificates without one are
//! refused too.

use outsy_trust::hybrid::{self, HybridCert};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// ECDSA (P-384 or P-256) together with ML-DSA-65.
pub const HYBRID_SCHEME: SignatureScheme = SignatureScheme::Unknown(0xFE65);

const CLASSICAL: [SignatureScheme; 2] = [
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

/// How to check peers' ML-DSA keys.
#[derive(Clone, Debug)]
pub struct PqTrust {
    /// The tenant root's ML-DSA-65 public key.
    pub root_key: Vec<u8>,
    /// Refuse peers whose certificate has no ML-DSA key.
    pub require: Arc<AtomicBool>,
}

impl PqTrust {
    /// From the hex key a trust bundle names as `pq_signer`.
    pub fn from_hex(root_key: &str, require: Arc<AtomicBool>) -> Option<Self> {
        Some(Self {
            root_key: hex::decode(root_key).ok()?,
            require,
        })
    }

    pub fn required(&self) -> bool {
        self.require.load(Ordering::Relaxed)
    }
}

/// The node's classical key and its ML-DSA seed, signing together whenever
/// the peer offers the hybrid scheme.
#[derive(Debug)]
pub struct HybridKey {
    classical: Arc<dyn SigningKey>,
    pq: Arc<Seed>,
}

struct Seed([u8; 32]);
impl std::fmt::Debug for Seed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ML-DSA-65 seed")
    }
}

impl HybridKey {
    pub fn new(classical: Arc<dyn SigningKey>, seed: [u8; 32]) -> Self {
        Self {
            classical,
            pq: Arc::new(Seed(seed)),
        }
    }
}

impl SigningKey for HybridKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&HYBRID_SCHEME) {
            let classical = self.classical.choose_scheme(&CLASSICAL)?;
            return Some(Box::new(HybridSigner {
                classical,
                pq: self.pq.clone(),
            }));
        }
        self.classical.choose_scheme(offered)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.classical.algorithm()
    }
}

#[derive(Debug)]
struct HybridSigner {
    classical: Box<dyn Signer>,
    pq: Arc<Seed>,
}

impl Signer for HybridSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let ecdsa = self.classical.sign(message)?;
        let pq = hybrid::sign(&self.pq.0, hybrid::HANDSHAKE_DOMAIN, message)
            .map_err(|e| Error::General(e.to_string()))?;
        let len = u16::try_from(ecdsa.len()).map_err(|_| Error::General("signature".into()))?;
        let mut out = u16::from(self.classical.scheme()).to_be_bytes().to_vec();
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&ecdsa);
        out.extend_from_slice(&pq);
        Ok(out)
    }

    fn scheme(&self) -> SignatureScheme {
        HYBRID_SCHEME
    }
}

fn refuse(why: impl Into<String>) -> Error {
    Error::General(why.into())
}

/// The ML-DSA half of the certificate checks, after the classical chain passed.
pub fn check_certificate(
    trust: &PqTrust,
    end_entity: &[u8],
    intermediates: &[&[u8]],
) -> Result<(), Error> {
    match hybrid::check_chain(end_entity, intermediates, &trust.root_key) {
        Err(e) => Err(refuse(e.to_string())),
        Ok(None) if trust.required() => Err(refuse(
            "this network requires hybrid certificates and the peer's has no ML-DSA key",
        )),
        Ok(_) => Ok(()),
    }
}

/// Whether a certificate carries an ML-DSA key, in which case it must sign
/// with both.
pub fn is_hybrid(end_entity: &[u8]) -> bool {
    HybridCert::parse(end_entity).is_ok_and(|c| c.pq.is_some())
}

pub fn verify_signature(end_entity: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let cert = HybridCert::parse(end_entity).map_err(|e| refuse(e.to_string()))?;
    let (pq_key, _) = cert
        .pq
        .ok_or_else(|| refuse("a hybrid signature from a certificate without an ML-DSA key"))?;
    let bad = || Error::InvalidCertificate(rustls::CertificateError::BadSignature);
    let (head, rest) = signature.split_at_checked(4).ok_or_else(bad)?;
    let scheme = SignatureScheme::from(u16::from_be_bytes([head[0], head[1]]));
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    let (ecdsa, pq) = rest.split_at_checked(len).ok_or_else(bad)?;
    let alg = match scheme {
        SignatureScheme::ECDSA_NISTP384_SHA384 => &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1,
        SignatureScheme::ECDSA_NISTP256_SHA256 => &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
        _ => return Err(bad()),
    };
    let classical = HybridCert::classical_key(end_entity).map_err(|e| refuse(e.to_string()))?;
    aws_lc_rs::signature::UnparsedPublicKey::new(alg, &classical)
        .verify(message, ecdsa)
        .map_err(|_| bad())?;
    if !hybrid::verify(&pq_key, hybrid::HANDSHAKE_DOMAIN, message, pq) {
        return Err(bad());
    }
    Ok(())
}

/// The device's leaf carries the ML-DSA key of `seed`.
pub fn leaf_matches(end_entity: &[u8], seed: &[u8; 32]) -> bool {
    let Ok(c) = HybridCert::parse(end_entity) else {
        return false;
    };
    match (c.pq, hybrid::public_key(seed)) {
        (Some((k, _)), Ok(mine)) => k == mine,
        _ => false,
    }
}
