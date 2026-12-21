//! ML-DSA-65 beside Ed25519. A network that has this key needs both
//! signatures to be right: breaking either algorithm alone forges nothing.

use crate::TrustError;
use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};

fn bad(what: &str) -> TrustError {
    TrustError::Signature(format!("ML-DSA: {what}"))
}

fn key(seed: &[u8; 32]) -> Result<PqdsaKeyPair, TrustError> {
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).map_err(|_| bad("unusable key"))
}

/// Hex public key of a seed.
pub(crate) fn public_key(seed: &[u8; 32]) -> Result<String, TrustError> {
    Ok(hex::encode(key(seed)?.public_key().as_ref()))
}

pub(crate) fn sign(seed: &[u8; 32], domain: &[u8], payload: &[u8]) -> Result<String, TrustError> {
    let mut message = domain.to_vec();
    message.extend_from_slice(payload);
    let mut signature = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
    let n = key(seed)?
        .sign(&message, &mut signature)
        .map_err(|_| bad("signing failed"))?;
    signature.truncate(n);
    Ok(hex::encode(signature))
}

pub(crate) fn verify(
    public_key: &str,
    domain: &[u8],
    payload: &[u8],
    signature: Option<&str>,
) -> Result<(), TrustError> {
    let signature = signature.ok_or_else(|| bad("this network requires it and it is missing"))?;
    let public_key = hex::decode(public_key).map_err(|_| bad("public key encoding"))?;
    let signature = hex::decode(signature).map_err(|_| bad("signature encoding"))?;
    let mut message = domain.to_vec();
    message.extend_from_slice(payload);
    UnparsedPublicKey::new(&ML_DSA_65, &public_key)
        .verify(&message, &signature)
        .map_err(|_| bad("signature does not verify"))
}
