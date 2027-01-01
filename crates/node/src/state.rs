//! On-disk state: identity, pinned trust, the accepted policy and the
//! monotonic bookkeeping that defends against rollback and clock abuse.
//!
//! Every write is atomic (temp file, fsync, rename, fsync of the directory).
//! Secrets are created with mode 0600.

use outsy_model::Code;
use outsy_policy::{wall_secs, Compiled, Reject, TrialStatus, MAX_SKEW_SECS};
use outsy_trust::{SignedPolicy, TrustBundle};
use serde::{Deserialize, Serialize};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Paths {
    pub config: PathBuf,
    pub state: PathBuf,
    pub run: PathBuf,
}

impl Paths {
    /// Defaults follow the FHS; `OUTSY_CONFIG`, `OUTSY_STATE_DIR` and
    /// `OUTSY_RUN_DIR` override them (used by the lab and by non-root runs).
    pub fn from_env() -> Self {
        let g = |k: &str, d: &str| {
            std::env::var(k)
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from(d))
        };
        Self {
            config: g("OUTSY_CONFIG", "/etc/outsy/node.toml"),
            state: g("OUTSY_STATE_DIR", "/var/lib/outsy"),
            run: g("OUTSY_RUN_DIR", "/run/outsy"),
        }
    }
    pub fn helper_socket(&self) -> PathBuf {
        self.run.join("helper.sock")
    }
    pub fn ipc_socket(&self) -> PathBuf {
        self.run.join("outsyd.sock")
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PolicyState {
    /// Highest generation ever accepted.
    pub generation: u64,
    /// Highest root-signed generation seen; orders before `generation`.
    #[serde(default)]
    pub root_generation: u64,
    pub tenant: String,
    pub accepted_wall: u64,
    /// Highest wall-clock reading ever persisted; a lower reading later means
    /// the clock moved backwards (or the disk was restored).
    pub last_wall_seen: u64,
    /// Set by `outsy state mark-restored` or by checkpoint mismatch.
    pub needs_fresh: bool,
    /// The trial this node last fell back from (its verdict subject), so a
    /// clock that restarts in the past cannot reopen it.
    #[serde(default)]
    pub reverted: Option<String>,
}

/// An operator-retained note of the newest generation they know exists. It
/// lives outside this disk, which is the only way to detect a full rollback.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Checkpoint {
    pub tenant: String,
    pub generation: u64,
}

/// Stay off a trial already given up on, and say which one this snapshot is
/// now off, if any.
fn settle(c: &mut Compiled, reverted: Option<&str>) -> Option<String> {
    if c.trial
        .as_ref()
        .is_some_and(|t| reverted == Some(t.subject.as_str()))
    {
        c.end_trial();
    }
    c.trial
        .as_ref()
        .filter(|t| t.status == TrialStatus::Reverted)
        .map(|t| t.subject.clone())
}

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("io {0}: {1}")]
    Io(String, String),
    #[error("{0}")]
    Reject(#[from] Reject),
    #[error("not enrolled: {0} is missing")]
    NotEnrolled(String),
    #[error("bad data in {0}: {1}")]
    Bad(String, String),
}

/// Says how far this machine's clock is from the coordinator's, when that is
/// more than verifiers tolerate.
pub fn clock_note(server_now: u64) -> Option<String> {
    let here = wall_secs();
    let off = here.abs_diff(server_now);
    if server_now == 0 || off <= MAX_SKEW_SECS {
        return None;
    }
    let amount = match off {
        0..=5_399 => format!("{} minutes", off / 60),
        5_400..=172_799 => format!("{} hours", (off + 1_800) / 3_600),
        _ => format!("{} days", off / 86_400),
    };
    let side = if here < server_now {
        "behind"
    } else {
        "ahead of"
    };
    Some(format!(
        "this clock is {amount} {side} the server; fix the clock"
    ))
}

pub struct Store {
    pub root: PathBuf,
    /// Serializes read-modify-write of policy state: a peer pull and an
    /// operator install can race, and the loser must see the winner's state.
    gate: std::sync::Mutex<()>,
}

/// The device key passed by systemd (`LoadCredential=outsy-device-key:...`),
/// which `systemd-creds` can seal to the machine's TPM.
fn credential_key() -> Option<String> {
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY")?;
    std::fs::read_to_string(Path::new(&dir).join("outsy-device-key")).ok()
}

pub fn write_atomic(path: &Path, data: &[u8], secret: bool) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "tmp{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut oo = std::fs::OpenOptions::new();
    oo.write(true).create(true).truncate(true);
    // Windows has no mode bits: secrets there rely on the user-profile ACL.
    #[cfg(unix)]
    oo.mode(if secret { 0o600 } else { 0o644 });
    #[cfg(not(unix))]
    let _ = secret;
    let mut f = oo.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            gate: std::sync::Mutex::new(()),
        }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn read(&self, rel: &str) -> Result<String, StateError> {
        std::fs::read_to_string(self.p(rel)).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StateError::NotEnrolled(rel.into())
            } else {
                StateError::Io(rel.into(), e.to_string())
            }
        })
    }

    fn write(&self, rel: &str, data: &[u8], secret: bool) -> Result<(), StateError> {
        write_atomic(&self.p(rel), data, secret)
            .map_err(|e| StateError::Io(rel.into(), e.to_string()))
    }

    pub fn trust(&self) -> Result<TrustBundle, StateError> {
        serde_json::from_str(&self.read("trust.json")?)
            .map_err(|e| StateError::Bad("trust.json".into(), e.to_string()))
    }

    pub fn save_trust(&self, b: &TrustBundle) -> Result<(), StateError> {
        self.write(
            "trust.json",
            serde_json::to_string_pretty(b)
                .unwrap_or_default()
                .as_bytes(),
            false,
        )
    }

    pub fn save_identity(
        &self,
        key_pem: &str,
        chain_pem: &str,
        node_id: &str,
    ) -> Result<(), StateError> {
        // The ML-DSA seed lives in its own file, so a classical key handed
        // over by the service manager still stays off the disk.
        let (classical, seed) = outsy_trust::hybrid::split_key_pem(key_pem)
            .map_err(|e| StateError::Io("identity/key.pem".into(), e.to_string()))?;
        if credential_key().is_none_or(|k| {
            outsy_trust::hybrid::split_key_pem(&k)
                .map(|(c, _)| c.trim().to_string())
                .unwrap_or(k)
                .trim()
                != classical.trim()
        }) {
            self.write("identity/key.pem", classical.as_bytes(), true)?;
        }
        match seed {
            Some(seed) => {
                let pem = outsy_trust::hybrid::seed_pem(&seed);
                // Beside a TPM key the seed is sealed to the same TPM, so a
                // copy of the disk holds neither key in usable form.
                let stored = match outsy_trust::tpm::is_tpm_key(&classical) {
                    true => outsy_trust::tpm::TpmKey::from_pem(&classical)
                        .and_then(|k| outsy_trust::tpm::seal(k.device(), pem.as_bytes()))
                        .map_err(|e| StateError::Io("identity/pq.pem".into(), e.to_string()))?,
                    false => pem,
                };
                self.write("identity/pq.pem", stored.as_bytes(), true)?
            }
            None => match std::fs::remove_file(self.p("identity/pq.pem")) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(StateError::Io("identity/pq.pem".into(), e.to_string()))
                }
                _ => {}
            },
        }
        self.write("identity/chain.pem", chain_pem.as_bytes(), false)?;
        self.write("identity/node_id", node_id.as_bytes(), false)
    }

    pub fn identity(&self) -> Result<(String, String, String), StateError> {
        let mut key = match credential_key() {
            Some(key) => key,
            None => self.read("identity/key.pem")?,
        };
        if !key.contains(outsy_trust::hybrid::SEED_PEM_LABEL) {
            if let Ok(mut seed) = self.read("identity/pq.pem") {
                if outsy_trust::tpm::is_sealed(&seed) {
                    let plain = outsy_trust::tpm::unseal(&seed)
                        .map_err(|e| StateError::Io("identity/pq.pem".into(), e.to_string()))?;
                    seed = String::from_utf8(plain)
                        .map_err(|e| StateError::Io("identity/pq.pem".into(), e.to_string()))?;
                }
                key = format!("{}\n{}", key.trim_end(), seed);
            }
        }
        Ok((
            key,
            self.read("identity/chain.pem")?,
            self.read("identity/node_id")?.trim().to_string(),
        ))
    }

    /// The certificate chain alone, without opening any key.
    pub fn chain(&self) -> Result<String, StateError> {
        self.read("identity/chain.pem")
    }

    /// Whether the device key lives in a TPM.
    pub fn key_in_tpm(&self) -> bool {
        credential_key()
            .or_else(|| self.read("identity/key.pem").ok())
            .is_some_and(|k| outsy_trust::tpm::is_tpm_key(&k))
    }

    pub fn node_id(&self) -> Result<String, StateError> {
        Ok(self.read("identity/node_id")?.trim().to_string())
    }

    pub fn policy_state(&self) -> PolicyState {
        self.read("policy/state.json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_policy_state(&self, s: &PolicyState) -> Result<(), StateError> {
        self.write(
            "policy/state.json",
            serde_json::to_string_pretty(s)
                .unwrap_or_default()
                .as_bytes(),
            false,
        )
    }

    pub fn checkpoint(&self) -> Option<Checkpoint> {
        self.read("checkpoint.json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    }

    pub fn save_checkpoint(&self, c: &Checkpoint) -> Result<(), StateError> {
        self.write(
            "checkpoint.json",
            serde_json::to_string_pretty(c)
                .unwrap_or_default()
                .as_bytes(),
            false,
        )
    }

    /// Record a wall-clock reading so a later backward jump is detectable.
    pub fn touch_clock(&self, now: u64) {
        let _g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = self.policy_state();
        if now > s.last_wall_seen {
            s.last_wall_seen = now;
            let _ = self.save_policy_state(&s);
        }
    }

    pub fn mark_restored(&self) -> Result<(), StateError> {
        let _g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = self.policy_state();
        s.needs_fresh = true;
        self.save_policy_state(&s)
    }

    /// Remember that the trial `subject` has been given up on here. Only a
    /// `keep` verdict brings the node forward again.
    pub fn mark_reverted(&self, subject: &str) -> Result<(), StateError> {
        let _g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = self.policy_state();
        if s.reverted.as_deref() == Some(subject) {
            return Ok(());
        }
        s.reverted = Some(subject.into());
        self.save_policy_state(&s)
    }

    /// Accept a snapshot received from a peer or coordinator. Persists it only
    /// if it is valid, fresh and not older than anything accepted before.
    pub fn accept_policy(&self, signed: &SignedPolicy) -> Result<Compiled, StateError> {
        let _g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let bundle = self.trust()?;
        let st = self.policy_state();
        let now = wall_secs();
        self.check_clock(&st, now)?;
        // Whatever verdicts either copy has are kept: a `drop` must not be
        // lost to a copy that predates it.
        let mut signed = signed.clone();
        if let Some(held) = self.load_signed() {
            signed.merge_verdicts(&held);
        }
        signed.prune_verdicts(&bundle);
        let mut c = Compiled::accept(
            &signed,
            &bundle,
            Some((st.root_generation, st.generation)),
            now,
        )?;
        let reverted = settle(&mut c, st.reverted.as_deref());
        let gen = c.policy.generation;
        let newer = (c.root_generation, gen) > (st.root_generation, st.generation);
        // A restored disk must see strictly newer authority before it forwards.
        if st.needs_fresh && !newer && st.generation > 0 {
            return Err(Reject { code: Code::Stale, reason: "state was restored from backup; waiting for a newer signed policy from the operator".into() }.into());
        }
        self.write(
            "policy/current.json",
            serde_json::to_string_pretty(&signed)
                .unwrap_or_default()
                .as_bytes(),
            false,
        )?;
        // The first policy naming a second key pins it for good.
        if bundle.pq_signer.is_none() && c.policy.pq_signer.is_some() {
            let mut hybrid = bundle.clone();
            hybrid.pq_signer = c.policy.pq_signer.clone();
            self.save_trust(&hybrid)?;
        }
        let new = PolicyState {
            generation: gen,
            root_generation: c.root_generation,
            tenant: c.policy.tenant.clone(),
            accepted_wall: now,
            last_wall_seen: now.max(st.last_wall_seen),
            needs_fresh: if newer { false } else { st.needs_fresh },
            reverted: reverted.or(st.reverted),
        };
        self.save_policy_state(&new)?;
        Ok(c)
    }

    fn check_clock(&self, st: &PolicyState, now: u64) -> Result<(), Reject> {
        if st.last_wall_seen > 0 && now + MAX_SKEW_SECS < st.last_wall_seen {
            return Err(Reject {
                code: Code::Stale,
                reason: format!(
                    "wall clock is {}s behind the last time this node saw; fix the clock (or run `outsy state mark-restored` after restoring a backup)",
                    st.last_wall_seen - now
                ),
            });
        }
        Ok(())
    }

    /// Load the cached policy at startup, applying the restart rules: the
    /// signature and tenant must verify, the lease must still be valid on the
    /// wall clock, the clock must not have gone backwards, and neither the
    /// operator checkpoint nor a restore marker may show the state is stale.
    pub fn load_policy(&self) -> Result<Compiled, StateError> {
        let bundle = self.trust()?;
        let raw = self.read("policy/current.json")?;
        let signed: SignedPolicy = serde_json::from_str(&raw)
            .map_err(|e| StateError::Bad("policy/current.json".into(), e.to_string()))?;
        let st = self.policy_state();
        let now = wall_secs();
        self.check_clock(&st, now)?;
        if st.needs_fresh {
            return Err(Reject {
                code: Code::Stale,
                reason: "state is marked as restored: forwarding stays closed until a newer signed policy arrives".into(),
            }
            .into());
        }
        if let Some(cp) = self.checkpoint() {
            if cp.tenant == bundle.tenant && st.generation < cp.generation {
                return Err(Reject {
                    code: Code::Stale,
                    reason: format!(
                        "local policy generation {} is older than the operator checkpoint {}; this node was likely restored from an old backup",
                        st.generation, cp.generation
                    ),
                }
                .into());
            }
        }
        // Do not re-apply the "highest generation" rule here: this *is* the
        // highest generation we have.
        let mut c = Compiled::accept(&signed, &bundle, None, now)?;
        settle(&mut c, st.reverted.as_deref());
        if (c.root_generation, c.policy.generation) < (st.root_generation, st.generation) {
            return Err(Reject {
                code: Code::Stale,
                reason: "cached policy is older than recorded state".into(),
            }
            .into());
        }
        Ok(c)
    }

    pub fn load_signed(&self) -> Option<SignedPolicy> {
        self.read("policy/current.json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn a_wrong_clock_names_the_difference() {
        let now = wall_secs();
        let behind = clock_note(now + 7_200).unwrap_or_default();
        assert!(behind.contains("2 hours behind"), "{behind}");
        let ahead = clock_note(now - 7_200).unwrap_or_default();
        assert!(ahead.contains("2 hours ahead of"), "{ahead}");
        assert!(clock_note(now).is_none());
    }
}
