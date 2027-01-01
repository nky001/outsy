//! State shared by every daemon task.

use crate::helperc::HelperClient;
use outsy_model::Code;
use outsy_net::Engine;
use outsy_node::{NodeConfig, Store};
use outsy_policy::{wall_secs, Compiled, Lease, Reject};
use outsy_trust::{SignedPolicy, TrustBundle};
use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;
use tokio::io::unix::AsyncFd;
use tokio::sync::Notify;

pub struct PeerConn {
    pub id: String,
    pub conn: outsy_transport::quinn::Connection,
    /// True when this node dialed.
    pub dialed: bool,
    pub since: Instant,
    pub via_relay: bool,
}

pub struct Shared {
    pub cfg: NodeConfig,
    pub store: Store,
    pub node_id: String,
    pub bundle: TrustBundle,
    pub engine: Arc<Engine>,
    pub conns: RwLock<HashMap<String, Arc<PeerConn>>>,
    pub endpoint: outsy_transport::quinn::Endpoint,
    pub tun: OnceLock<Arc<AsyncFd<OwnedFd>>>,
    pub helper: HelperClient,
    pub signed: Mutex<Option<SignedPolicy>>,
    /// Wakes the dial loop and the plan applier when policy changes.
    pub changed: Notify,
    pub state_note: Mutex<String>,
    pub conflicts: Mutex<Vec<String>>,
    pub applied_generation: AtomicU64,
    /// The generation last given to the helper, and whether it took it.
    /// `applied_generation` moves on either way, so that a failing plan is not
    /// retried in a tight loop: it does not say the rules are in place.
    pub host: Mutex<Option<(u64, Result<(), String>)>>,
    pub closed_by_expiry: AtomicBool,
    /// The trial whose connections were last tried.
    pub checked: Mutex<String>,
    pub uid: u32,
    /// Client configs built from the current device certificate.
    pub clients: RwLock<crate::identity::Clients>,
    /// Port of this node's relay allocation (0 = none).
    pub relay_port: std::sync::atomic::AtomicU16,
    pub control_state: Mutex<String>,
    pub ipc_gid: Option<u32>,
    /// Set while the policy requires ML-DSA device authentication.
    pub pq_required: Arc<AtomicBool>,
}

impl Shared {
    pub fn note(&self, s: impl Into<String>) {
        *self.state_note.lock().unwrap_or_else(|e| e.into_inner()) = s.into();
    }

    pub fn current_note(&self) -> String {
        self.state_note
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn policy(&self) -> Arc<Compiled> {
        self.engine.policy()
    }

    pub fn conn(&self, id: &str) -> Option<Arc<PeerConn>> {
        self.conns
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    /// Install a new snapshot: verify, persist, switch the engine over, drop
    /// sessions of nodes that lost membership and queue a host reconcile.
    pub fn install_policy(self: &Arc<Self>, signed: SignedPolicy) -> Result<u64, Reject> {
        let before = self.engine.policy();
        let c = self.store.accept_policy(&signed).map_err(|e| match e {
            outsy_node::state::StateError::Reject(r) => r,
            other => Reject {
                code: Code::Invalid,
                reason: other.to_string(),
            },
        })?;
        let gen = c.policy.generation;
        let lease = Lease::new(c.policy.expires_at, wall_secs());
        let c = Arc::new(c);
        self.engine.set_policy(c.clone(), lease);
        // The stored copy carries every verdict seen, which peers need too.
        *self.signed.lock().unwrap_or_else(|e| e.into_inner()) =
            self.store.load_signed().or(Some(signed));
        self.closed_by_expiry.store(false, Ordering::Relaxed);
        self.switched(&before, &c);
        crate::checks::after(self, &c);
        self.note("ok");
        self.changed.notify_waiters();
        Ok(gen)
    }

    /// What has to follow the engine moving to a new snapshot, whether a new
    /// policy arrived or the one in force changed by itself.
    pub fn switched(self: &Arc<Self>, before: &Compiled, c: &Compiled) {
        let pq_required = c.policy.min_profile.requires_pq_auth();
        self.pq_required.store(pq_required, Ordering::Relaxed);
        // Authority shrank? Then no older plan may ever be restored by a rollback.
        if c.narrowed_since(before) {
            let _ = self.helper.floor(c.policy.generation);
        }
        if let Some(t) = &c.trial {
            if t.status == outsy_policy::TrialStatus::Reverted {
                if let Err(e) = self.store.mark_reverted(&t.subject) {
                    tracing::warn!(error = %e, "could not record that the trial was given up");
                }
            }
        }
        // A verdict changes what is in force without changing the generation:
        // the host plan is rebuilt whenever what is in force changed.
        if c.digest != before.digest {
            self.applied_generation.store(0, Ordering::Relaxed);
        }
        // Revocation takes effect on live sessions immediately.
        let conns: Vec<Arc<PeerConn>> = self
            .conns
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for pc in conns {
            if !c.is_member(&pc.id) {
                tracing::warn!(peer = %pc.id, "peer no longer in policy: closing session");
                pc.conn.close(1u32.into(), b"revoked");
            } else if pq_required
                && !outsy_transport::peer_certificate(&pc.conn)
                    .is_some_and(|d| outsy_transport::hybrid::is_hybrid(&d))
            {
                tracing::warn!(peer = %pc.id, "the policy now requires ML-DSA authentication and this peer has none: closing session");
                pc.conn.close(1u32.into(), b"hybrid required");
            }
        }
    }
}
