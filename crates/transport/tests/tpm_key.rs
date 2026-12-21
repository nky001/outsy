//! Device keys inside a TPM. These run only when `OUTSY_TEST_TPM` names one
//! (e.g. `unix:/run/swtpm/sock`); `OUTSY_TEST_TPM_OTHER` names a second TPM
//! for the checks that a key cannot move.

use outsy_transport::*;
use outsy_trust::hybrid::{seed_pem, PqRequest};
use outsy_trust::tpm::{seal, unseal_on, TpmKey};
use outsy_trust::*;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

fn tpm() -> Option<String> {
    std::env::var("OUTSY_TEST_TPM").ok()
}

fn other_tpm() -> Option<String> {
    std::env::var("OUTSY_TEST_TPM_OTHER").ok()
}

struct Net {
    secrets: TenantSecrets,
    issuer: IssuerCredential,
}

fn net() -> Net {
    let mut secrets = TenantSecrets::generate().unwrap();
    secrets.add_pq();
    let issuer = secrets.issue_issuer(30).unwrap();
    Net { secrets, issuer }
}

/// An identity for `key`, hybrid when `hybrid`.
fn identity(n: &Net, key: &DeviceKey, hybrid: bool) -> Identity {
    let csr = key.csr_pem().unwrap();
    let seed = random_bytes::<32>();
    let pq = PqRequest::new(&seed, &csr).unwrap();
    let cert = n
        .issuer
        .sign_csr_hybrid(&csr, 30, hybrid.then_some(&pq))
        .unwrap();
    let mut key_pem = key.to_pem();
    if hybrid {
        key_pem.push_str(&seed_pem(&seed));
    }
    let trust = PqTrust::from_hex(
        n.secrets.bundle().pq_signer.as_deref().unwrap(),
        Arc::new(AtomicBool::new(hybrid)),
    );
    Identity::from_pem(&format!("{cert}{}", n.issuer.cert_pem), &key_pem)
        .unwrap()
        .with_pq_trust(trust)
}

async fn connects(n: &Net, server: &Identity, server_id: &str, client: &Identity) -> bool {
    let root = n.secrets.bundle().root_der().unwrap();
    let allow: Admit = Arc::new(|_| Ok(()));
    let tuning = Tuning::default();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let st = tls_pair(&root, server, allow.clone(), &tuning, None).unwrap();
    let s = endpoint(any, Some(st.server), None).unwrap();
    let addr = s.local_addr().unwrap();
    let accepted = tokio::spawn(async move {
        let c = s.accept().await?.await.ok()?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        Some(c)
    });
    let ct = tls_pair(&root, client, allow, &tuning, None).unwrap();
    let c = endpoint(any, None, Some(ct.client)).unwrap();
    let Ok(conn) = dial(&c, addr, server_id).await else {
        return false;
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(10), accepted).await,
        Ok(Ok(Some(_)))
    ) && conn.close_reason().is_none()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tpm_key_authenticates_both_ways() {
    let Some(dev) = tpm() else { return };
    let n = net();
    let held = DeviceKey::generate_tpm(&dev).unwrap();
    assert!(held.pkcs8_der().is_empty());
    let soft = DeviceKey::generate().unwrap();
    for hybrid in [false, true] {
        let (a, b) = (identity(&n, &held, hybrid), identity(&n, &soft, hybrid));
        assert!(
            connects(&n, &a, &held.node_id(), &b).await,
            "server in TPM, hybrid={hybrid}"
        );
        assert!(
            connects(&n, &b, &soft.node_id(), &a).await,
            "client in TPM, hybrid={hybrid}"
        );
    }
}

#[test]
fn the_key_file_names_the_same_node_after_a_reload() {
    let Some(dev) = tpm() else { return };
    let key = DeviceKey::generate_tpm(&dev).unwrap();
    let again = DeviceKey::from_pem(&key.to_pem()).unwrap();
    assert_eq!(key.node_id(), again.node_id());
    assert!(!key.to_pem().contains("PRIVATE KEY"));
}

#[test]
fn a_copied_key_file_is_useless_without_its_tpm() {
    let (Some(dev), Some(other)) = (tpm(), other_tpm()) else {
        return;
    };
    let key = TpmKey::generate(&dev).unwrap();
    assert!(key.sign(b"here").is_ok());
    let moved = TpmKey::from_pem(&key.to_pem()).unwrap().on_device(&other);
    let e = moved.sign(b"elsewhere").unwrap_err().to_string();
    assert!(e.contains("another TPM"), "{e}");
}

#[test]
fn sealed_data_opens_only_on_its_tpm() {
    let (Some(dev), Some(other)) = (tpm(), other_tpm()) else {
        return;
    };
    let secret = b"operator key material longer than one TPM seal holds, so it is enveloped: 0123456789abcdef0123456789abcdef0123456789abcdef";
    let sealed = seal(&dev, secret).unwrap();
    assert!(!sealed.contains("operator key"));
    assert_eq!(unseal_on(&sealed, Some(&dev)).unwrap(), secret);
    let e = unseal_on(&sealed, Some(&other)).unwrap_err().to_string();
    assert!(e.contains("another TPM"), "{e}");
}
