//! The ML-DSA seed is stored apart from the classical key, and comes back
//! with it.

use outsy_node::state::Store;
use outsy_trust::hybrid::{request, SEED_PEM_LABEL};
use outsy_trust::DeviceKey;

#[test]
fn the_seed_has_its_own_file_and_returns_with_the_key() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("outsy-hybrid-id-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Store::new(&dir);
    let key = DeviceKey::generate()?;
    let (with_seed, _, pq) = request(&key.to_pem(), true)?;
    assert!(pq.is_some());
    store.save_identity(&with_seed, "chain", &key.node_id())?;

    let on_disk = std::fs::read_to_string(dir.join("identity/key.pem"))?;
    assert!(!on_disk.contains(SEED_PEM_LABEL));
    assert!(std::fs::read_to_string(dir.join("identity/pq.pem"))?.contains(SEED_PEM_LABEL));

    let (back, _, _) = store.identity()?;
    let (_, again, pq_again) = request(&back, true)?;
    assert_eq!(pq_again.map(|p| p.public_key), pq.map(|p| p.public_key));
    assert!(!again.is_empty());

    // A classical identity written over it takes the seed away.
    store.save_identity(&key.to_pem(), "chain", &key.node_id())?;
    assert!(!dir.join("identity/pq.pem").exists());
    assert!(!store.identity()?.0.contains(SEED_PEM_LABEL));
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
