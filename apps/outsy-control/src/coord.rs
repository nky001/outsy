//! The coordinator's state: the policy held, the redemptions recorded, and the
//! changes an operator key is allowed to make.

use crate::limit::Limiter;
use outsy_model::{Code, Invite, Policy, Role, SecurityProfile, TrialReport, CLAIM_GRACE_SECS};
use outsy_node::adminproto::Status;
use outsy_node::ctlproto::CtlResp;
use outsy_node::state::write_atomic;
use outsy_policy::{
    adopt_claims, trial_refusal, validate, wall_secs, Compiled, TrialStatus, MAX_TRIAL_CHECKS,
};
use outsy_transport::{ctl, quinn};
use outsy_trust::hybrid::PqRequest;
use outsy_trust::{
    IssuerCredential, MembershipProof, OperatorCert, OperatorCredential, Scope, SignedAsk,
    SignedPolicy, SignedReport, SignedVerdict, TrustBundle,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use tokio::sync::{broadcast, mpsc, watch};

/// A member holding a watch stream: where it is and how to reach it.
struct Presence {
    seq: u64,
    candidates: Vec<String>,
    punch: mpsc::Sender<Vec<String>>,
}

/// What a watching node says it already holds.
#[derive(Clone, Copy)]
pub struct Held {
    pub root: u64,
    pub generation: u64,
    pub memberships: usize,
    pub verdicts: usize,
}

pub struct Inner {
    base: Option<SignedPolicy>,
    claims: Vec<MembershipProof>,
    /// What each node last reported on the held policy's trial.
    reports: BTreeMap<String, SignedReport>,
    /// The latest request to test connections, and what came back.
    probe: Option<(SignedAsk, BTreeMap<String, SignedReport>)>,
}

/// The held policy as watchers are sent it. Worked out once for each change:
/// checking its signature again for every watcher is most of the time a push
/// to a large network takes.
struct Latest {
    signed: SignedPolicy,
    root: Option<u64>,
    generation: Option<u64>,
}

pub struct Coord {
    dir: PathBuf,
    bundle: TrustBundle,
    operator: Option<(OperatorCredential, OperatorCert)>,
    issuer: RwLock<IssuerCredential>,
    /// The issuer file as last read, sealed or not.
    issuer_file: Mutex<String>,
    certificate: RwLock<String>,
    inner: Mutex<Inner>,
    compiled: RwLock<Option<Arc<Compiled>>>,
    latest: RwLock<Option<Arc<Latest>>>,
    /// Bumped whenever the policy or its memberships change.
    changed: watch::Sender<u64>,
    claimed: broadcast::Sender<MembershipProof>,
    watching: AtomicUsize,
    failed_enrollments: Limiter,
    handshakes: AtomicUsize,
    refused: Mutex<BTreeMap<&'static str, u64>>,
    present: Mutex<HashMap<String, Presence>>,
    /// What each member last said it holds: root generation, generation and
    /// verdicts. Its own word, not what was sent to it.
    holds: Mutex<HashMap<String, (u64, u64, usize)>>,
    seq: AtomicU64,
    /// Set while the policy requires ML-DSA device authentication.
    pub pq_required: Arc<AtomicBool>,
}

pub fn err(code: Code, message: impl Into<String>) -> CtlResp {
    CtlResp::Err {
        code,
        message: message.into(),
    }
}

/// The first free overlay address pair of a policy.
fn free_overlay(p: &Policy) -> Option<(Ipv4Addr, Ipv6Addr)> {
    let base4 = u32::from(p.overlay_v4.network());
    let base6 = u128::from(p.overlay_v6.network());
    (1u32..=u32::from(u16::MAX)).find_map(|n| {
        let v4 = Ipv4Addr::from(base4.checked_add(n)?);
        let used = p.nodes.iter().any(|x| x.overlay_v4 == v4)
            || p.invites.iter().any(|x| x.overlay_v4 == v4);
        (p.overlay_v4.contains(&v4) && !used).then(|| (v4, Ipv6Addr::from(base6 + u128::from(n))))
    })
}

impl Coord {
    pub fn load(
        dir: PathBuf,
        bundle: TrustBundle,
        issuer: IssuerCredential,
        operator: Option<(OperatorCredential, OperatorCert)>,
    ) -> Coord {
        let base = std::fs::read_to_string(dir.join("policy.signed.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        let claims = std::fs::read_dir(dir.join("claims"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| std::fs::read_to_string(e.path()).ok())
            .filter_map(|s| serde_json::from_str::<MembershipProof>(&s).ok())
            .collect();
        let co = Coord {
            dir,
            bundle,
            operator,
            issuer: RwLock::new(issuer),
            issuer_file: Mutex::new(String::new()),
            certificate: RwLock::new(String::new()),
            inner: Mutex::new(Inner {
                base,
                claims,
                reports: BTreeMap::new(),
                probe: None,
            }),
            compiled: RwLock::new(None),
            latest: RwLock::new(None),
            changed: watch::Sender::new(0),
            claimed: broadcast::Sender::new(256),
            watching: AtomicUsize::new(0),
            failed_enrollments: Limiter::new(0.2, 20.0),
            handshakes: AtomicUsize::new(0),
            refused: Mutex::new(BTreeMap::new()),
            present: Mutex::new(HashMap::new()),
            holds: Mutex::new(HashMap::new()),
            seq: AtomicU64::new(0),
            pq_required: Arc::new(AtomicBool::new(false)),
        };
        co.recompute(&co.lock());
        co
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Held across any change, so several coordinators can share one state
    /// directory: an invite is redeemed once and generations do not collide.
    fn exclusive(&self) -> Option<std::fs::File> {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join("state.lock"))
            .ok()?;
        f.lock().ok()?;
        Some(f)
    }

    /// Take in what another coordinator wrote to the shared directory.
    fn refresh(&self, i: &mut Inner) {
        let mut changed = false;
        let stored = std::fs::read_to_string(self.dir.join("policy.signed.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<SignedPolicy>(&s).ok());
        if let Some(stored) = stored {
            if i.base.as_ref() != Some(&stored) && stored.verify(&self.bundle).is_ok() {
                i.base = Some(stored);
                changed = true;
            }
        }
        for entry in std::fs::read_dir(self.dir.join("claims"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = entry.file_name();
            let known = i
                .claims
                .iter()
                .any(|c| name.to_str() == Some(format!("{}.json", c.invite).as_str()));
            if known {
                continue;
            }
            let claim = std::fs::read_to_string(entry.path())
                .ok()
                .and_then(|s| serde_json::from_str::<MembershipProof>(&s).ok());
            if let Some(claim) = claim {
                i.claims.push(claim.clone());
                let _ = self.claimed.send(claim);
                changed = true;
            }
        }
        if changed {
            self.recompute(i);
        }
    }

    pub fn sync(&self) {
        let mut i = self.lock();
        self.refresh(&mut i);
        // A trial nobody kept ends here too, and takes members with it.
        let due = self
            .compiled()
            .and_then(|c| c.next_deadline())
            .is_some_and(|t| t <= wall_secs());
        if due {
            self.recompute(&i);
        }
    }

    fn trial_status(&self) -> Option<TrialStatus> {
        Some(self.compiled()?.trial.as_ref()?.status)
    }

    /// Whether anything may be added on top of the held policy. While a trial
    /// is open, or after one was dropped, only taking away is safe.
    fn may_add(&self) -> bool {
        matches!(self.trial_status(), None | Some(TrialStatus::Kept))
    }

    fn note_holds(&self, id: &str, root: u64, generation: u64, verdicts: usize) {
        self.holds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), (root, generation, verdicts));
    }

    /// Members that have not said they hold what is held here.
    fn unconfirmed(&self, held: Option<&SignedPolicy>) -> Vec<String> {
        let (Some(c), Some(held)) = (self.compiled(), held) else {
            return Vec::new();
        };
        let ours = (c.root_generation, c.policy.generation, held.verdicts.len());
        let holds = self.holds.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = c
            .nodes
            .keys()
            .filter(|id| holds.get(*id).is_none_or(|theirs| *theirs < ours))
            .cloned()
            .collect();
        out.sort_unstable();
        out
    }

    /// Members that have said they can follow a trial.
    fn capable(&self) -> BTreeSet<String> {
        std::fs::read_to_string(self.dir.join("capable.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn note_capable(&self, id: &str, trials: bool) {
        if self.capable().contains(id) == trials {
            return;
        }
        let _shared = self.exclusive();
        let mut set = self.capable();
        if trials {
            set.insert(id.to_string());
        } else {
            set.remove(id);
        }
        let text = serde_json::to_string(&set).unwrap_or_default();
        if let Err(e) = write_atomic(&self.dir.join("capable.json"), text.as_bytes(), false) {
            tracing::warn!("cannot write capable.json: {e}");
        }
    }

    /// Why a policy on trial cannot be published over what is held.
    fn refuse_trial(
        &self,
        held: Option<&SignedPolicy>,
        signed: &SignedPolicy,
        p: &Policy,
    ) -> Option<(Code, String)> {
        let trial = p.trial.as_ref()?;
        let Some(held) = held else {
            return Some((
                Code::Invalid,
                "the first policy of a network cannot be on trial".into(),
            ));
        };
        if held.payload == signed.payload {
            return None;
        }
        // The last kept policy: the held one, unless its own trial was dropped.
        let kept = match self.trial_status() {
            Some(TrialStatus::OnTrial) => {
                return Some((
                    Code::Stale,
                    "a trial is already open: keep or drop it first".into(),
                ))
            }
            Some(TrialStatus::Reverted) => match &held.base {
                Some(b) => b.as_ref(),
                None => return Some((Code::Invalid, "the held trial has no base".into())),
            },
            _ => held,
        };
        if trial.base != kept.full_digest() {
            return Some((
                Code::Stale,
                "this trial was drafted over a different policy than the one held here".into(),
            ));
        }
        let old = match kept.verify(&self.bundle) {
            Ok(old) => old,
            Err(e) => return Some((Code::AuthFailed, e.to_string())),
        };
        if let Some(why) = trial_refusal(&old, p) {
            return Some((Code::Invalid, why));
        }
        let next = match Compiled::resolve(signed, &self.bundle, wall_secs()) {
            Ok(next) => next,
            Err(e) => return Some((e.code, e.reason)),
        };
        // A node that predates trials would refuse the whole policy and keep
        // the access this one takes away.
        let capable = self.capable();
        let mut old_nodes: Vec<&str> = next
            .nodes
            .values()
            .filter(|n| !capable.contains(&n.id))
            .map(|n| n.name.as_str())
            .collect();
        old_nodes.sort_unstable();
        (!old_nodes.is_empty()).then(|| {
            (
                Code::Invalid,
                format!(
                    "these members have not shown that they can follow a trial: {}. Upgrade and connect them, or revoke them",
                    old_nodes.join(", ")
                ),
            )
        })
    }

    pub fn verdict(&self, verdict: SignedVerdict) -> CtlResp {
        let v = match verdict.verify(&self.bundle) {
            Ok(v) => v,
            Err(e) => return err(Code::AuthFailed, format!("verdict rejected: {e}")),
        };
        let _shared = self.exclusive();
        let mut i = self.lock();
        self.refresh(&mut i);
        let Some(mut held) = i.base.clone() else {
            return err(Code::NotFound, "no policy published yet");
        };
        if held.trial_subject() != v.policy {
            return err(
                Code::Stale,
                "that verdict is for a policy no longer held here",
            );
        }
        if !held.verdicts.contains(&verdict) {
            held.verdicts.push(verdict);
            if let Err(e) = self.store(&mut i, held) {
                return err(Code::Invalid, e);
            }
        }
        let word = if v.keep { "kept" } else { "dropped" };
        tracing::info!("trial {word}");
        CtlResp::Ok {
            message: format!("trial {word}"),
        }
    }

    pub fn report(&self, who: Option<String>, report: SignedReport) -> CtlResp {
        let Some(id) = who else {
            return err(Code::AuthFailed, "node certificate required");
        };
        let (node, said) = match report.verify::<TrialReport>() {
            Ok(x) => x,
            Err(e) => return err(Code::AuthFailed, e.to_string()),
        };
        if node != id || !self.is_member(&id) {
            return err(Code::AuthFailed, "not this member's report");
        }
        // One more than the connections: a gateway adds its own host rules.
        if said.checks.len() > MAX_TRIAL_CHECKS + 1 {
            return err(Code::Invalid, "too many checks");
        }
        let mut i = self.lock();
        let on_held = i.base.as_ref().map(SignedPolicy::trial_subject) == Some(said.policy.clone());
        match &mut i.probe {
            Some((ask, reports)) if ask.id() == said.policy => {
                reports.insert(id, report);
            }
            _ if on_held => {
                i.reports.insert(id, report);
            }
            _ => {
                return err(
                    Code::Stale,
                    "that report is for nothing this coordinator is waiting on",
                )
            }
        }
        CtlResp::Ok {
            message: "report held".into(),
        }
    }

    pub fn trial(&self, ask: SignedAsk) -> CtlResp {
        if let Err(e) = ask.verify(&self.bundle, wall_secs()) {
            return err(Code::AuthFailed, e.to_string());
        }
        let mut i = self.lock();
        self.refresh(&mut i);
        let probed = i.probe.iter().flat_map(|(_, r)| r.values());
        let signed = self.snapshot(&i);
        CtlResp::Trial {
            unconfirmed: self.unconfirmed(signed.as_ref()),
            signed,
            capable: self.capable().into_iter().collect(),
            reports: i.reports.values().chain(probed).cloned().collect(),
        }
    }

    pub fn probe(&self, ask: SignedAsk) -> CtlResp {
        match ask.verify(&self.bundle, wall_secs()) {
            Ok(checks) if checks.len() <= MAX_TRIAL_CHECKS => {}
            Ok(_) => return err(Code::Invalid, "too many checks"),
            Err(e) => return err(Code::AuthFailed, e.to_string()),
        }
        self.lock().probe = Some((ask, BTreeMap::new()));
        self.changed.send_modify(|v| *v += 1);
        CtlResp::Ok {
            message: "asked".into(),
        }
    }

    fn probe_request(&self) -> Option<SignedAsk> {
        self.lock().probe.as_ref().map(|(ask, _)| ask.clone())
    }

    /// Where `peer` is, telling it to expect the caller.
    pub fn find(&self, who: Option<String>, from: SocketAddr, peer: &str) -> CtlResp {
        let Some(id) = who else {
            return err(Code::AuthFailed, "node certificate required");
        };
        if !self.is_member(&id) || !self.is_member(peer) {
            return err(Code::AuthFailed, "not a member of the current policy");
        }
        let present = self.present.lock().unwrap_or_else(|e| e.into_inner());
        let Some(p) = present.get(peer) else {
            return CtlResp::Found { candidates: vec![] };
        };
        // Only the address the caller really sent from: nobody can aim a
        // member's packets at a third party.
        let _ = p.punch.try_send(vec![from.to_string()]);
        CtlResp::Found {
            candidates: p.candidates.clone(),
        }
    }

    fn compiled(&self) -> Option<Arc<Compiled>> {
        self.compiled
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// How this coordinator checks members' ML-DSA keys.
    pub fn pq_trust(&self) -> Option<outsy_transport::PqTrust> {
        // The trust file may predate the second key; the policy names it then.
        let key = match &self.bundle.pq_signer {
            Some(k) => k.clone(),
            None => self.compiled()?.policy.pq_signer.clone()?,
        };
        outsy_transport::PqTrust::from_hex(&key, self.pq_required.clone())
    }

    pub fn issuer(&self) -> IssuerCredential {
        self.issuer
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn reload_issuer(&self) {
        // Unsealing takes the TPM: only when the file changed.
        let Ok(raw) = std::fs::read_to_string(self.dir.join("issuer.json")) else {
            return;
        };
        {
            let mut seen = self.issuer_file.lock().unwrap_or_else(|e| e.into_inner());
            if *seen == raw {
                return;
            }
            *seen = raw.clone();
        }
        let next = outsy_trust::tpm::open_secret(&raw)
            .map_err(|e| tracing::warn!("issuer.json: {e}"))
            .ok()
            .and_then(|s| serde_json::from_str::<IssuerCredential>(&s).ok());
        if let Some(next) = next {
            if next.cert_pem != self.issuer().cert_pem {
                *self.issuer.write().unwrap_or_else(|e| e.into_inner()) = next;
                tracing::info!("issuer reloaded");
            }
        }
    }

    pub fn set_certificate(&self, pem: &str) {
        *self.certificate.write().unwrap_or_else(|e| e.into_inner()) = pem.to_string();
        if self.pq_required.load(Ordering::Relaxed) {
            self.warn_if_classical();
        }
    }

    /// Members refuse a classical coordinator once the policy requires ML-DSA.
    fn warn_if_classical(&self) {
        let served = self.certificate.read().unwrap_or_else(|e| e.into_inner());
        if !served.is_empty() && !outsy_trust::hybrid::chain_is_hybrid(&served) {
            tracing::warn!("the policy requires hybrid certificates and this coordinator's is classical: members will refuse it; reissue it with `outsy service issue`");
        }
        if !self.issuer().is_hybrid() {
            tracing::warn!("the policy requires hybrid certificates and this coordinator's issuer has no ML-DSA key: copy a new issuer.json from `outsy network export-control`");
        }
    }

    pub fn count_handshake(&self) {
        self.handshakes.fetch_add(1, Ordering::Relaxed);
    }

    pub fn count_refused(&self, reason: &'static str) {
        *self
            .refused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(reason)
            .or_insert(0) += 1;
    }

    /// The held policy with the proofs of invites it still lists.
    fn snapshot(&self, i: &Inner) -> Option<SignedPolicy> {
        let mut s = i.base.clone()?;
        let open: Vec<String> = s
            .verify(&self.bundle)
            .map(|p| p.invites.into_iter().map(|x| x.id).collect())
            .unwrap_or_default();
        s.memberships = i
            .claims
            .iter()
            .filter(|c| open.contains(&c.invite))
            .cloned()
            .collect();
        Some(s)
    }

    fn latest(&self) -> Option<Arc<Latest>> {
        self.latest
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn current(&self) -> Option<SignedPolicy> {
        self.latest().map(|l| l.signed.clone())
    }

    /// Rebuild the membership view used to admit refresh connections, and tell
    /// every watcher.
    fn recompute(&self, i: &Inner) {
        let c = self.snapshot(i).and_then(|mut s| {
            // Every claim: those of invites already dropped change nothing.
            s.memberships = i.claims.clone();
            Compiled::resolve(&s, &self.bundle, wall_secs())
                .map_err(|e| tracing::warn!("the held policy: {e}"))
                .ok()
                .map(Arc::new)
        });
        if let Some(c) = &c {
            let required = c.policy.min_profile.requires_pq_auth();
            if required && !self.pq_required.swap(true, Ordering::Relaxed) {
                self.warn_if_classical();
            }
            self.pq_required.store(required, Ordering::Relaxed);
        }
        *self.compiled.write().unwrap_or_else(|e| e.into_inner()) = c;
        // Snapshot with membership proofs, for a relay (or backup) that reads files.
        let latest = self.snapshot(i).map(|s| {
            let text = serde_json::to_string_pretty(&s).unwrap_or_default();
            if let Err(e) = write_atomic(&self.dir.join("current.json"), text.as_bytes(), false) {
                tracing::warn!("cannot write current.json: {e}");
            }
            Arc::new(Latest {
                root: s.root_generation(&self.bundle).ok(),
                generation: s.verify(&self.bundle).ok().map(|p| p.generation),
                signed: s,
            })
        });
        *self.latest.write().unwrap_or_else(|e| e.into_inner()) = latest;
        self.changed.send_modify(|v| *v += 1);
    }

    pub fn is_member(&self, id: &str) -> bool {
        self.compiled().is_some_and(|c| c.is_member(id))
    }

    fn store(&self, i: &mut Inner, mut signed: SignedPolicy) -> Result<(), String> {
        signed.memberships.clear();
        let text = serde_json::to_string_pretty(&signed).unwrap_or_default();
        write_atomic(&self.dir.join("policy.signed.json"), text.as_bytes(), false)
            .map_err(|e| format!("cannot store policy: {e}"))?;
        i.base = Some(signed);
        self.recompute(i);
        Ok(())
    }

    pub fn publish(&self, signed: SignedPolicy) -> CtlResp {
        let checked = signed
            .verify(&self.bundle)
            .and_then(|p| Ok((p, signed.root_generation(&self.bundle)?)));
        let (p, root) = match checked {
            Ok(x) => x,
            Err(e) => return err(Code::AuthFailed, format!("policy rejected: {e}")),
        };
        let _shared = self.exclusive();
        let mut i = self.lock();
        self.refresh(&mut i);
        if let Some(cur) = self.compiled() {
            // Once a network signs with a second key, there is no way back.
            if cur.policy.pq_signer.is_some() && p.pq_signer != cur.policy.pq_signer {
                return err(
                    Code::AuthFailed,
                    "policy rejected: this network signs with ML-DSA-65 as well",
                );
            }
            if (root, p.generation) < (cur.root_generation, cur.policy.generation) {
                return err(
                    Code::Stale,
                    format!(
                        "generation {} is older than the held {}",
                        p.generation, cur.policy.generation
                    ),
                );
            }
            // A root policy drafted before a device joined must not drop it.
            if signed.delegated.is_none() {
                let next = Compiled::from_policy(p.clone(), &i.claims, wall_secs());
                let lost: Vec<&str> = cur
                    .nodes
                    .values()
                    .filter(|n| n.invited.is_some())
                    .filter(|n| !next.is_member(&n.id) && !p.revoked_nodes.contains(&n.id))
                    .map(|n| n.name.as_str())
                    .collect();
                if !lost.is_empty() {
                    return err(
                        Code::Stale,
                        format!(
                            "this policy would drop members that joined since it was drafted ({}): run `outsy policy pull` and sign again, or revoke them",
                            lost.join(", ")
                        ),
                    );
                }
            }
        }
        if let Some((code, why)) = self.refuse_trial(i.base.as_ref(), &signed, &p) {
            return err(code, format!("policy rejected: {why}"));
        }
        let generation = p.generation;
        // Publishing the same policy again keeps the verdicts on it.
        let mut signed = signed;
        if let Some(held) = &i.base {
            signed.merge_verdicts(held);
        }
        if i.base.as_ref().map(SignedPolicy::trial_subject) != Some(signed.trial_subject()) {
            i.reports.clear();
        }
        if let Err(e) = self.store(&mut i, signed) {
            return err(Code::Invalid, e);
        }
        tracing::info!(generation, "policy published");
        CtlResp::Ok {
            message: format!("generation {generation} stored"),
        }
    }

    /// Apply a change with the operator key. `change` returns false when there
    /// is nothing to do; the lease is renewed along the way once it is half
    /// used.
    fn operate(
        &self,
        i: &mut Inner,
        change: impl FnOnce(&mut Policy) -> Result<bool, String>,
    ) -> Result<bool, String> {
        let Some((op, cert)) = &self.operator else {
            return Err("the coordinator holds no operator key (see --operator)".into());
        };
        let Some(current) = i.base.clone() else {
            return Err("no policy published yet".into());
        };
        let mut p = current.verify(&self.bundle).map_err(|e| e.to_string())?;
        // A trial's base and verdicts travel with every policy built on it.
        let (trial_base, verdicts) = (current.base.clone(), current.verdicts.clone());
        let base = match &current.delegated {
            Some(d) => d.base.clone(),
            None => {
                let mut root = current;
                root.base = None;
                root.verdicts.clear();
                root
            }
        };
        let root = base.verify(&self.bundle).map_err(|e| e.to_string())?;
        if root.revoked_operators.contains(&cert.id) {
            return Err(format!("operator {} was revoked", cert.id));
        }
        let now = wall_secs();
        let mut changed = change(&mut p)?;
        let span = root.expires_at.saturating_sub(root.issued_at);
        let extended = now.saturating_add(span).min(cert.expires_at);
        if cert.scopes.contains(&Scope::Lease)
            && self.trial_status() != Some(TrialStatus::OnTrial)
            && p.expires_at.saturating_sub(now) < span / 2
            && extended > p.expires_at
        {
            p.expires_at = extended;
            changed = true;
        }
        if !changed {
            return Ok(false);
        }
        if p.expires_at <= now {
            return Err("the lease has run out and this operator may not extend it".into());
        }
        p.generation += 1;
        p.issued_at = now;
        if let Some(issue) = validate(&p, now).first() {
            return Err(issue.to_string());
        }
        let generation = p.generation;
        let mut signed = op
            .sign_policy(&self.bundle, &base, &p)
            .map_err(|e| e.to_string())?;
        signed.base = trial_base;
        signed.verdicts = verdicts;
        self.store(i, signed)?;
        tracing::info!(generation, "policy signed with the operator key");
        Ok(true)
    }

    /// List redeemed devices as members and keep the lease alive.
    pub fn maintain(&self) -> Result<(), String> {
        let _shared = self.exclusive();
        let mut i = self.lock();
        self.refresh(&mut i);
        if self.operator.is_none() {
            // Grace periods still end with time.
            let ended = i.claims.iter().any(|c| {
                c.redeemed_at
                    .is_some_and(|t| t.saturating_add(CLAIM_GRACE_SECS) <= wall_secs())
            });
            if ended {
                self.recompute(&i);
            }
            return Ok(());
        }
        if i.base.is_none() {
            return Ok(());
        }
        if self.trial_status() == Some(TrialStatus::OnTrial) {
            return Ok(());
        }
        let claims = i.claims.clone();
        let may_add = self.may_add();
        self.operate(&mut i, |p| {
            Ok(may_add && !adopt_claims(p, &claims, wall_secs()).is_empty())
        })
        .map(|_| ())
    }

    pub fn invite(
        &self,
        name: &str,
        role: Role,
        groups: Vec<String>,
        site: Option<String>,
        valid_secs: u64,
    ) -> Result<(String, u64), String> {
        if !outsy_model::valid_label(name) {
            return Err(format!("'{name}' is not a valid node name"));
        }
        let secret = outsy_trust::InviteSecret::generate();
        let expires_at = wall_secs().saturating_add(valid_secs.clamp(1, CLAIM_GRACE_SECS));
        let _shared = self.exclusive();
        let mut i = self.lock();
        self.refresh(&mut i);
        if !self.may_add() {
            return Err("the last change is on trial or was dropped: nothing can be added until a policy is kept".into());
        }
        self.operate(&mut i, |p| {
            if p.nodes.iter().any(|n| n.name == name) || p.invites.iter().any(|x| x.name == name) {
                return Err(format!("the name '{name}' is already taken"));
            }
            let now = wall_secs();
            p.invites
                .retain(|x| x.expires_at.saturating_add(CLAIM_GRACE_SECS) > now);
            let (overlay_v4, overlay_v6) =
                free_overlay(p).ok_or_else(|| "overlay pool exhausted".to_string())?;
            p.invites.push(Invite {
                id: secret.id.clone(),
                public_key: secret.public_key(),
                role,
                site: site.clone(),
                name: name.to_string(),
                groups: groups.clone(),
                expires_at,
                overlay_v4,
                overlay_v6,
            });
            Ok(true)
        })?;
        Ok((secret.encode(), expires_at))
    }

    pub fn revoke(&self, who: &str) -> Result<String, String> {
        let _shared = self.exclusive();
        let mut i = self.lock();
        self.refresh(&mut i);
        let listed = self
            .compiled()
            .and_then(|c| {
                c.nodes
                    .values()
                    .find(|n| n.id == who || n.name == who)
                    .cloned()
            })
            .ok_or_else(|| format!("no member '{who}'"))?;
        let claims = i.claims.clone();
        let may_add = self.may_add();
        self.operate(&mut i, |p| {
            if may_add {
                adopt_claims(p, &claims, wall_secs());
            }
            p.nodes.retain(|n| n.id != listed.id);
            if !p.revoked_nodes.contains(&listed.id) {
                p.revoked_nodes.push(listed.id.clone());
            }
            Ok(true)
        })?;
        Ok(format!("{} ({}) revoked", listed.name, listed.id))
    }

    pub fn claims_since(&self, since: u64) -> Vec<MembershipProof> {
        self.lock()
            .claims
            .iter()
            .filter(|c| c.redeemed_at.unwrap_or(0) >= since)
            .cloned()
            .collect()
    }

    pub fn subscribe_claims(&self) -> broadcast::Receiver<MembershipProof> {
        self.claimed.subscribe()
    }

    pub fn status(&self) -> Status {
        let c = self.compiled();
        let c = c.as_deref();
        let days = |pem: &str| outsy_trust::cert_days_left(pem).unwrap_or(0);
        let now = wall_secs();
        Status {
            tenant: self.bundle.tenant.clone(),
            generation: c.map_or(0, |c| c.policy.generation),
            root_generation: c.map_or(0, |c| c.root_generation),
            lease_secs_left: c.map_or(0, |c| c.policy.expires_at.saturating_sub(now)),
            issuer_days_left: days(&self.issuer().cert_pem),
            certificate_days_left: days(
                &self.certificate.read().unwrap_or_else(|e| e.into_inner()),
            ),
            members: c.map_or(0, |c| c.nodes.len()),
            invites_open: c.map_or(0, |c| {
                c.policy
                    .invites
                    .iter()
                    .filter(|i| i.expires_at > now)
                    .count()
            }),
            watching: self.watching.load(Ordering::Relaxed),
            operator_days_left: self
                .operator
                .as_ref()
                .map(|(_, c)| (c.expires_at.saturating_sub(now) / 86_400) as i64),
        }
    }

    pub fn metrics(&self) -> String {
        let s = self.status();
        let mut out = String::new();
        for (name, value) in [
            ("outsy_policy_generation", s.generation as i64),
            ("outsy_lease_seconds_left", s.lease_secs_left as i64),
            ("outsy_issuer_days_left", s.issuer_days_left),
            ("outsy_certificate_days_left", s.certificate_days_left),
            ("outsy_members", s.members as i64),
            ("outsy_invites_open", s.invites_open as i64),
            ("outsy_peers_watching", s.watching as i64),
            (
                "outsy_handshakes_total",
                self.handshakes.load(Ordering::Relaxed) as i64,
            ),
        ] {
            out.push_str(&format!("{name} {value}\n"));
        }
        for (reason, n) in self
            .refused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            out.push_str(&format!("outsy_refused_total{{reason=\"{reason}\"}} {n}\n"));
        }
        out
    }

    /// `enroll`, with a budget of failures per source address.
    pub fn enroll_from(
        &self,
        from: IpAddr,
        invite: &str,
        csr_pem: &str,
        proof: MembershipProof,
        pq: Option<PqRequest>,
    ) -> CtlResp {
        if !self.failed_enrollments.open(from) {
            self.count_refused("enroll_rate_limited");
            return err(
                Code::AuthFailed,
                "too many failed attempts; try again later",
            );
        }
        let resp = self.enroll(invite, csr_pem, proof, pq.as_ref());
        if let CtlResp::Err { code, message } = &resp {
            self.failed_enrollments.allow(from);
            self.count_refused("enroll");
            tracing::warn!(%from, %code, "enrollment refused: {message}");
        }
        resp
    }

    fn enroll(
        &self,
        invite: &str,
        csr_pem: &str,
        mut proof: MembershipProof,
        pq: Option<&PqRequest>,
    ) -> CtlResp {
        let _shared = self.exclusive();
        let mut i = self.lock();
        self.refresh(&mut i);
        let Some(base) = i.base.clone() else {
            return err(Code::NotFound, "no policy published yet");
        };
        let Ok(p) = base.verify(&self.bundle) else {
            return err(Code::AuthFailed, "stored policy does not verify");
        };
        let issuer = self.issuer();
        let leaf = match self.leaf_for(&issuer, p.min_profile, csr_pem, pq) {
            Ok(l) => l,
            Err((code, why)) => return err(code, why),
        };
        let node_id =
            match outsy_trust::pem_to_der(&leaf).and_then(|d| outsy_trust::node_id_from_cert(&d)) {
                Ok(n) => n,
                Err(e) => return err(Code::Invalid, e.to_string()),
            };
        if p.revoked_nodes.contains(&node_id) {
            return err(Code::AuthFailed, "this device was revoked");
        }
        let now = wall_secs();
        let enrolled = |signed: SignedPolicy| CtlResp::Enrolled {
            chain_pem: format!("{leaf}{}", issuer.cert_pem),
            signed,
            now,
        };
        let held = i.claims.iter().find(|c| c.invite == invite).cloned();
        // The same device may retry (lost response); anyone else is refused.
        if held.as_ref().is_some_and(|h| h.node_id != node_id) {
            return err(
                Code::AuthFailed,
                "invite already redeemed by another device",
            );
        }
        let Some(inv) = p.invites.iter().find(|x| x.id == invite) else {
            // Already turned into a listed member.
            let joined = p
                .nodes
                .iter()
                .any(|n| n.id == node_id && n.invited.as_ref().is_some_and(|x| x.invite == invite));
            return match self.snapshot(&i) {
                Some(s) if held.is_some() && joined => enrolled(s),
                _ => err(Code::NotFound, "unknown invite"),
            };
        };
        if proof.node_id != node_id || !proof.verify(&p.tenant, inv) {
            return err(Code::AuthFailed, "invite proof does not match this device");
        }
        if held.is_none() {
            if inv.expires_at <= now {
                return err(
                    Code::PolicyExpired,
                    "invite expired; ask the operator for a new one",
                );
            }
            proof.redeemed_at = Some(now);
            // Single use: O_EXCL on the claim file is the atomic decision.
            let path = self.dir.join("claims").join(format!("{}.json", inv.id));
            let _ = std::fs::create_dir_all(self.dir.join("claims"));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut f) => {
                    let body = serde_json::to_vec(&proof).unwrap_or_default();
                    if f.write_all(&body).and_then(|_| f.sync_all()).is_err() {
                        let _ = std::fs::remove_file(&path);
                        return err(Code::Invalid, "cannot record the claim");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return err(
                        Code::AuthFailed,
                        "invite already redeemed by another device",
                    )
                }
                Err(e) => return err(Code::Invalid, format!("claim store: {e}")),
            }
            i.claims.push(proof.clone());
            let _ = self.claimed.send(proof);
            tracing::info!(invite, node = %node_id, "invite redeemed");
        }
        self.recompute(&i);
        if self.operator.is_some() && self.may_add() {
            let claims = i.claims.clone();
            if let Err(e) = self.operate(&mut i, |p| {
                Ok(!adopt_claims(p, &claims, wall_secs()).is_empty())
            }) {
                tracing::warn!("cannot list the new member yet: {e}");
            }
        }
        match self.snapshot(&i) {
            Some(s) => enrolled(s),
            None => err(Code::NotFound, "no policy published yet"),
        }
    }

    /// Members renew their own certificate; revoked or unknown nodes cannot.
    pub fn renew(&self, who: Option<String>, csr_pem: &str, pq: Option<&PqRequest>) -> CtlResp {
        let Some(id) = who else {
            return err(Code::AuthFailed, "node certificate required");
        };
        let Some(c) = self.compiled() else {
            return err(Code::NotFound, "no policy published yet");
        };
        if !c.is_member(&id) {
            return err(Code::AuthFailed, "not a member of the current policy");
        }
        let issuer = self.issuer();
        let leaf = match self.leaf_for(&issuer, c.policy.min_profile, csr_pem, pq) {
            Ok(l) => l,
            Err((code, why)) => return err(code, why),
        };
        match outsy_trust::pem_to_der(&leaf).and_then(|d| outsy_trust::node_id_from_cert(&d)) {
            Ok(n) if n == id => {}
            _ => return err(Code::AuthFailed, "the request is not for this node's key"),
        }
        tracing::info!(node = %id, "certificate renewed");
        CtlResp::Renewed {
            chain_pem: format!("{leaf}{}", issuer.cert_pem),
        }
    }

    /// A device certificate: hybrid when the issuer and the device both have
    /// an ML-DSA key, refused when the policy requires that and either lacks one.
    fn leaf_for(
        &self,
        issuer: &IssuerCredential,
        profile: SecurityProfile,
        csr_pem: &str,
        pq: Option<&PqRequest>,
    ) -> Result<String, (Code, String)> {
        if profile.requires_pq_auth() {
            if !issuer.is_hybrid() {
                return Err((
                    Code::Invalid,
                    "the policy requires hybrid certificates but this coordinator's issuer has no ML-DSA key; export it again with `outsy network export-control`".into(),
                ));
            }
            if pq.is_none() {
                return Err((
                    Code::AuthFailed,
                    "this network requires hybrid (ECDSA + ML-DSA-65) certificates; update this device's Outsy".into(),
                ));
            }
        }
        issuer
            .sign_csr_hybrid(csr_pem, 90, pq)
            .map_err(|e| (Code::Invalid, format!("bad CSR: {e}")))
    }

    /// The policy, if it is newer than what the node says it holds.
    fn newer_than(
        &self,
        root: Option<u64>,
        generation: u64,
        memberships: usize,
        verdicts: usize,
    ) -> Option<Arc<Latest>> {
        let held = self.compiled()?;
        let ours = (held.root_generation, held.policy.generation);
        // A node that does not say which root it holds is compared by number.
        let theirs = (root.unwrap_or(ours.0), generation);
        let cur = self.latest()?;
        let more =
            cur.signed.memberships.len() != memberships || cur.signed.verdicts.len() > verdicts;
        (ours > theirs || (ours == theirs && more)).then_some(cur)
    }

    pub fn policy_for(
        &self,
        who: Option<String>,
        have_root: Option<u64>,
        have_generation: u64,
        (have_memberships, have_verdicts): (usize, usize),
        trials: bool,
    ) -> CtlResp {
        let Some(id) = who else {
            return err(Code::AuthFailed, "node certificate required");
        };
        if !self.is_member(&id) {
            return err(Code::AuthFailed, "not a member of the current policy");
        }
        self.note_capable(&id, trials);
        let root = have_root.or_else(|| self.compiled().map(|c| c.root_generation));
        self.note_holds(&id, root.unwrap_or(0), have_generation, have_verdicts);
        CtlResp::Policy {
            signed: self
                .newer_than(have_root, have_generation, have_memberships, have_verdicts)
                .map(|l| l.signed.clone()),
            now: wall_secs(),
        }
    }

    /// Send every newer policy down `tx` for as long as the node is a member.
    pub async fn watch(
        &self,
        who: Option<String>,
        from: SocketAddr,
        mut candidates: Vec<String>,
        mut have: Held,
        trials: bool,
        mut tx: quinn::SendStream,
    ) {
        let Some(id) = who else {
            let refusal = err(Code::AuthFailed, "node certificate required");
            let _ = ctl::write_msg(&mut tx, &refusal).await;
            let _ = tx.finish();
            return;
        };
        self.note_capable(&id, trials);
        self.note_holds(&id, have.root, have.generation, have.verdicts);
        let mut changed = self.changed.subscribe();
        self.watching.fetch_add(1, Ordering::Relaxed);
        candidates.truncate(4);
        candidates.retain(|c| c.parse::<SocketAddr>().is_ok());
        if !candidates.contains(&from.to_string()) {
            candidates.push(from.to_string());
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let (punch, mut punches) = mpsc::channel(16);
        self.present
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                id.clone(),
                Presence {
                    seq,
                    candidates,
                    punch,
                },
            );
        let mut probed = String::new();
        loop {
            changed.borrow_and_update();
            if !self.is_member(&id) {
                let refusal = err(Code::AuthFailed, "not a member of the current policy");
                let _ = ctl::write_msg(&mut tx, &refusal).await;
                let _ = tx.finish();
                break;
            }
            if let Some(latest) = self.newer_than(
                Some(have.root),
                have.generation,
                have.memberships,
                have.verdicts,
            ) {
                have = Held {
                    root: latest.root.unwrap_or(have.root),
                    generation: latest.generation.unwrap_or(have.generation),
                    memberships: latest.signed.memberships.len(),
                    verdicts: latest.signed.verdicts.len(),
                };
                let msg = CtlResp::Policy {
                    signed: Some(latest.signed.clone()),
                    now: wall_secs(),
                };
                if ctl::write_msg(&mut tx, &msg).await.is_err() {
                    break;
                }
            }
            let asked = self.probe_request().filter(|a| trials && a.id() != probed);
            if let Some(ask) = asked {
                probed = ask.id();
                if ask.verify(&self.bundle, wall_secs()).is_ok()
                    && ctl::write_msg(&mut tx, &CtlResp::Probe { ask })
                        .await
                        .is_err()
                {
                    break;
                }
            }
            tokio::select! {
                r = changed.changed() => if r.is_err() { break },
                Some(to) = punches.recv() => {
                    if ctl::write_msg(&mut tx, &CtlResp::Punch { to }).await.is_err() {
                        break;
                    }
                }
                _ = tx.stopped() => break,
            }
        }
        let mut present = self.present.lock().unwrap_or_else(|e| e.into_inner());
        if present.get(&id).is_some_and(|p| p.seq == seq) {
            present.remove(&id);
        }
        drop(present);
        self.watching.fetch_sub(1, Ordering::Relaxed);
    }
}
