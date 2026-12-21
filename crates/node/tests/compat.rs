//! State directories and signed policy written by 0.2.0 must stay readable.
//! The fixtures were produced by the 0.2.0 `outsy` binary.

use outsy_node::state::{PolicyState, Store};
use outsy_trust::SignedPolicy;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/v0.2.0");

#[test]
fn reads_trust_and_policy_written_by_0_2_0() -> Result<(), Box<dyn std::error::Error>> {
    let bundle = Store::new(FIXTURES).trust()?;
    let signed: SignedPolicy = serde_json::from_str(&std::fs::read_to_string(format!(
        "{FIXTURES}/policy.signed.json"
    ))?)?;
    let policy = signed.verify(&bundle)?;
    assert_eq!(policy.tenant, bundle.tenant);
    assert_eq!(policy.sites.len(), 1);
    Ok(())
}

#[test]
fn reads_policy_state_written_by_0_2_0() -> Result<(), serde_json::Error> {
    let state: PolicyState = serde_json::from_str(
        r#"{"generation":7,"tenant":"t","accepted_wall":10,"last_wall_seen":11,"needs_fresh":false}"#,
    )?;
    assert_eq!((state.generation, state.root_generation), (7, 0));
    Ok(())
}
