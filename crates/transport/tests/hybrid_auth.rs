//! Hybrid device authentication: certificates with ML-DSA-65 keys, handshakes
//! signed with ECDSA and ML-DSA together.

use outsy_transport::hybrid::{verify_signature, HybridKey, HYBRID_SCHEME};
use outsy_transport::*;
use outsy_trust::hybrid::{seed_pem, PqRequest};
use outsy_trust::*;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

struct Tenant {
    secrets: TenantSecrets,
    issuer: IssuerCredential,
}

fn tenant() -> Tenant {
    let mut secrets = TenantSecrets::generate().unwrap();
    secrets.add_pq();
    let issuer = secrets.issue_issuer(30).unwrap();
    assert!(issuer.is_hybrid());
    Tenant { secrets, issuer }
}

struct Node {
    id: String,
    ident: Identity,
    key: DeviceKey,
    seed: [u8; 32],
}

/// `hybrid`: whether the certificate carries an ML-DSA key; `holds_seed`:
/// whether the node can sign with it.
fn node(t: &Tenant, hybrid: bool, holds_seed: bool, require: bool) -> Node {
    let key = DeviceKey::generate().unwrap();
    let seed = random_bytes::<32>();
    let csr = key.csr_pem().unwrap();
    let pq = PqRequest::new(&seed, &csr).unwrap();
    let cert = t
        .issuer
        .sign_csr_hybrid(&csr, 30, hybrid.then_some(&pq))
        .unwrap();
    let chain = format!("{cert}{}", t.issuer.cert_pem);
    let mut key_pem = key.to_pem();
    if holds_seed {
        key_pem.push_str(&seed_pem(&seed));
    }
    let trust = PqTrust::from_hex(
        t.secrets.bundle().pq_signer.as_deref().unwrap(),
        Arc::new(AtomicBool::new(require)),
    );
    Node {
        id: key.node_id(),
        ident: Identity::from_pem(&chain, &key_pem)
            .unwrap()
            .with_pq_trust(trust),
        key,
        seed,
    }
}

fn root(t: &Tenant) -> Vec<u8> {
    t.secrets.bundle().root_der().unwrap()
}

fn ep(tls: TlsPair, server: bool) -> quinn::Endpoint {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    endpoint(
        addr,
        if server { Some(tls.server) } else { None },
        Some(tls.client),
    )
    .unwrap()
}

/// Connect `client` to `server`; true only if both sides accept.
async fn connects(t: &Tenant, server: &Identity, server_id: &str, client: &Identity) -> bool {
    let allow: Admit = Arc::new(|_| Ok(()));
    let tuning = Tuning::default();
    let s = ep(
        tls_pair(&root(t), server, allow.clone(), &tuning, None).unwrap(),
        true,
    );
    let addr = s.local_addr().unwrap();
    let accepted = tokio::spawn(async move {
        let c = s.accept().await?.await.ok()?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        Some(c)
    });
    let c = ep(
        tls_pair(&root(t), client, allow, &tuning, None).unwrap(),
        false,
    );
    let Ok(conn) = dial(&c, addr, server_id).await else {
        return false;
    };
    // The client may finish before the server's verdict arrives.
    let server_ok = matches!(
        tokio::time::timeout(Duration::from_secs(3), accepted).await,
        Ok(Ok(Some(_)))
    );
    server_ok && conn.close_reason().is_none()
}

#[tokio::test]
async fn two_hybrid_nodes_connect() {
    let t = tenant();
    let (a, b) = (node(&t, true, true, true), node(&t, true, true, true));
    assert!(a.ident.is_hybrid() && b.ident.is_hybrid());
    assert!(connects(&t, &a.ident, &a.id, &b.ident).await);
}

#[tokio::test]
async fn a_classical_node_is_refused_only_once_hybrid_is_required() {
    let t = tenant();
    let classical = node(&t, false, false, false);
    let lenient = node(&t, true, true, false);
    let strict = node(&t, true, true, true);
    assert!(connects(&t, &lenient.ident, &lenient.id, &classical.ident).await);
    assert!(!connects(&t, &strict.ident, &strict.id, &classical.ident).await);
    assert!(!connects(&t, &classical.ident, &classical.id, &strict.ident).await);
}

#[tokio::test]
async fn the_ml_dsa_key_cannot_be_stripped_off() {
    // A certificate that names an ML-DSA key, used by someone with the
    // classical key alone: the signature it can make is refused.
    let t = tenant();
    let stolen = node(&t, true, false, false);
    assert!(!stolen.ident.is_hybrid());
    let verifier = node(&t, true, true, false);
    assert!(!connects(&t, &verifier.ident, &verifier.id, &stolen.ident).await);
    assert!(!connects(&t, &stolen.ident, &stolen.id, &verifier.ident).await);
}

#[tokio::test]
async fn a_chain_vouched_for_by_another_ml_dsa_root_is_refused() {
    let t = tenant();
    let a = node(&t, true, true, false);
    let mut b = node(&t, true, true, false);
    let mut other = TenantSecrets::generate().unwrap();
    other.add_pq();
    b.ident = b.ident.with_pq_trust(PqTrust::from_hex(
        other.bundle().pq_signer.as_deref().unwrap(),
        Arc::new(AtomicBool::new(false)),
    ));
    assert!(!connects(&t, &a.ident, &a.id, &b.ident).await);
}

#[tokio::test]
async fn an_older_node_still_talks_to_a_hybrid_one() {
    let t = tenant();
    let hybrid = node(&t, true, true, false);
    let mut old = node(&t, false, false, false);
    old.ident = old.ident.with_pq_trust(None);
    assert!(connects(&t, &hybrid.ident, &hybrid.id, &old.ident).await);
    assert!(connects(&t, &old.ident, &old.id, &hybrid.ident).await);
}

#[test]
fn a_right_ecdsa_half_does_not_rescue_a_wrong_ml_dsa_half() {
    let t = tenant();
    let n = node(&t, true, true, false);
    let der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(n.key.pkcs8_der()));
    let classical = rustls::crypto::aws_lc_rs::sign::any_supported_type(&der).unwrap();
    let signer = rustls::sign::SigningKey::choose_scheme(
        &HybridKey::new(classical, n.seed),
        &[HYBRID_SCHEME],
    )
    .unwrap();
    assert_eq!(signer.scheme(), HYBRID_SCHEME);
    let message = b"transcript hash";
    let good = signer.sign(message).unwrap();
    let leaf = n.ident.chain[0].as_ref();
    assert!(verify_signature(leaf, message, &good).is_ok());
    assert!(verify_signature(leaf, b"another transcript", &good).is_err());

    let ecdsa_len = usize::from(u16::from_be_bytes([good[2], good[3]]));
    let mut wrong_pq = good.clone();
    let last = wrong_pq.len() - 1;
    wrong_pq[last] ^= 1;
    assert!(verify_signature(leaf, message, &wrong_pq).is_err());
    let mut wrong_ecdsa = good.clone();
    wrong_ecdsa[4 + ecdsa_len / 2] ^= 1;
    assert!(verify_signature(leaf, message, &wrong_ecdsa).is_err());
}
