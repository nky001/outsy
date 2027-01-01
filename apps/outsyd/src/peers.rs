//! Peer sessions: accept, dial, tie-break, lifetime, and the peer control
//! protocol (policy exchange, reachability probes).

use crate::shared::{PeerConn, Shared};
use crate::tunnel;
use outsy_model::*;
use outsy_transport::{ctl, dial_with, peer_node_id, quinn};
use outsy_trust::SignedPolicy;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const CLOSE_REVOKED: u32 = 1;
pub const CLOSE_DUPLICATE: u32 = 2;
pub const CLOSE_AGED: u32 = 3;
pub const CLOSE_EXPIRED: u32 = 4;
pub const CLOSE_MOVED: u32 = 5;

/// How long a session that lost to a better one keeps carrying what is
/// already in flight on it.
const MOVE_GRACE: Duration = Duration::from_secs(2);
/// How long all direct candidates together get before the relay is tried.
const DIRECT_PATIENCE: Duration = Duration::from_secs(3);

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "req", rename_all = "snake_case")]
pub enum PeerReq {
    /// Send me your policy if it is newer than `have`, or carries more
    /// verdicts on its trial.
    Policy {
        have: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        have_root: Option<u64>,
        #[serde(default)]
        have_verdicts: usize,
    },
    /// "I have a newer policy": prompts the receiver to pull.
    Hint {
        generation: u64,
        #[serde(default)]
        root: u64,
        #[serde(default)]
        verdicts: usize,
    },
    /// Bounded reachability probe of a service in the receiver's site.
    Probe { service: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "snake_case")]
pub enum PeerResp {
    Policy { signed: Option<SignedPolicy> },
    Ack,
    Probe { ok: bool, detail: String },
    Err { code: Code, message: String },
}

/// Admission callback for the TLS layer, bound to the live engine so it sees
/// every policy update and the lease state.
pub fn admit(engine: Arc<outsy_net::Engine>) -> outsy_transport::Admit {
    Arc::new(move |id: &str| {
        if !engine.live() {
            return Err("local policy lease expired".into());
        }
        if engine.policy().is_member(id) {
            Ok(())
        } else {
            Err("not a member in the current signed policy".into())
        }
    })
}

pub async fn accept_loop(sh: Arc<Shared>) {
    let ep = sh.endpoint.clone();
    while let Some(inc) = ep.accept().await {
        let sh = sh.clone();
        tokio::spawn(async move {
            let conn = match inc.await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!("inbound handshake failed: {e}");
                    return;
                }
            };
            let Some(id) = peer_node_id(&conn) else {
                conn.close(CLOSE_REVOKED.into(), b"no node identity");
                return;
            };
            run_conn(sh, conn, id, false).await;
        });
    }
}

fn register(sh: &Arc<Shared>, pc: Arc<PeerConn>) -> bool {
    let mut w = sh.conns.write().unwrap_or_else(|e| e.into_inner());
    if let Some(old) = w.get(&pc.id) {
        if old.conn.close_reason().is_none() {
            let init = |p: &PeerConn| {
                if p.dialed {
                    sh.node_id.clone()
                } else {
                    p.id.clone()
                }
            };
            let (a, b) = (init(&pc), init(old));
            // Both ends apply the same rules: a direct session beats a
            // relayed one; otherwise the session started by the smaller node
            // id wins, and ties (same initiator) prefer the newer.
            let moved = old.via_relay && !pc.via_relay;
            let keep_new = match (old.via_relay, pc.via_relay) {
                (true, false) => true,
                (false, true) => false,
                _ => a <= b,
            };
            if keep_new && moved {
                // Make before break: the new session carries traffic from now
                // on, the old one drains what it already had.
                tracing::info!(peer = %pc.id, remote = %pc.conn.remote_address(), "moved from the relay to a direct path");
                let old = old.conn.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(MOVE_GRACE).await;
                    old.close(CLOSE_MOVED.into(), b"moved to a direct path");
                });
            } else if keep_new {
                old.conn.close(CLOSE_DUPLICATE.into(), b"duplicate session");
            } else {
                pc.conn.close(CLOSE_DUPLICATE.into(), b"duplicate session");
                return false;
            }
        }
    }
    w.insert(pc.id.clone(), pc);
    true
}

fn unregister(sh: &Arc<Shared>, pc: &Arc<PeerConn>) {
    let mut w = sh.conns.write().unwrap_or_else(|e| e.into_inner());
    if let Some(cur) = w.get(&pc.id) {
        if cur.conn.stable_id() == pc.conn.stable_id() {
            w.remove(&pc.id);
        }
    }
}

pub async fn run_conn(sh: Arc<Shared>, conn: quinn::Connection, id: String, dialed: bool) {
    if !sh.engine.live() || !sh.policy().is_member(&id) {
        conn.close(CLOSE_REVOKED.into(), b"not authorized");
        return;
    }
    let pc = Arc::new(PeerConn {
        id: id.clone(),
        conn: conn.clone(),
        dialed,
        since: Instant::now(),
        via_relay: sh
            .cfg
            .relay
            .as_ref()
            .map(|r| r.addr.ip() == conn.remote_address().ip())
            .unwrap_or(false),
    });
    if !register(&sh, pc.clone()) {
        return;
    }
    tracing::info!(peer = %id, dialed, remote = %conn.remote_address(), "session up (X25519MLKEM768)");
    let Some(tun) = sh.tun.get().cloned() else {
        conn.close(CLOSE_EXPIRED.into(), b"not ready");
        unregister(&sh, &pc);
        return;
    };
    let rx = tokio::spawn(tunnel::recv_loop(sh.clone(), tun, id.clone(), conn.clone()));
    let streams = tokio::spawn(serve_streams(sh.clone(), conn.clone(), id.clone()));
    // Exchange policy right away (either side may hold the newer one).
    let pull = tokio::spawn(pull_policy(sh.clone(), conn.clone()));
    let max_age = Duration::from_secs(sh.cfg.net.max_session_secs.max(30));
    // Randomized renewal so peers do not re-handshake in lockstep.
    let jitter = Duration::from_millis(rand_ms(max_age.as_millis() as u64 / 10));
    tokio::select! {
        _ = conn.closed() => {}
        _ = tokio::time::sleep(max_age + jitter) => {
            conn.close(CLOSE_AGED.into(), b"session renewal");
        }
    }
    rx.abort();
    streams.abort();
    pull.abort();
    unregister(&sh, &pc);
    // A session that moved hands its flows to the one that replaced it.
    if sh.conn(&id).is_none() {
        sh.engine.forget_peer(&id);
    }
    tracing::info!(peer = %id, "session closed");
}

fn rand_ms(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    outsy_trust::random_bytes::<8>()
        .iter()
        .fold(0u64, |a, b| (a << 8) | *b as u64)
        % n
}

async fn serve_streams(sh: Arc<Shared>, conn: quinn::Connection, peer: String) {
    while let Ok((mut tx, mut rx)) = conn.accept_bi().await {
        let sh = sh.clone();
        let peer = peer.clone();
        let conn = conn.clone();
        tokio::spawn(async move {
            let req: PeerReq = match ctl::read_msg(&mut rx).await {
                Ok(r) => r,
                Err(_) => return,
            };
            let resp = handle_req(&sh, &conn, &peer, req).await;
            let _ = ctl::write_msg(&mut tx, &resp).await;
            let _ = tx.finish();
        });
    }
}

async fn handle_req(
    sh: &Arc<Shared>,
    conn: &quinn::Connection,
    peer: &str,
    req: PeerReq,
) -> PeerResp {
    if !sh.engine.live() {
        return PeerResp::Err {
            code: Code::PolicyExpired,
            message: "policy lease expired".into(),
        };
    }
    match req {
        PeerReq::Policy {
            have,
            have_root,
            have_verdicts,
        } => {
            let signed = sh.signed.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let c = sh.policy();
            let ours = (c.root_generation, c.policy.generation);
            let theirs = (have_root.unwrap_or(c.root_generation), have);
            let more = ours == theirs && verdicts_held(sh) > have_verdicts;
            PeerResp::Policy {
                signed: if ours > theirs || more { signed } else { None },
            }
        }
        PeerReq::Hint {
            generation,
            root,
            verdicts,
        } => {
            let c = sh.policy();
            let root = if root == 0 { c.root_generation } else { root };
            let theirs = (root, generation, verdicts);
            if theirs > (c.root_generation, c.policy.generation, verdicts_held(sh)) {
                tokio::spawn(pull_policy(sh.clone(), conn.clone()));
            }
            PeerResp::Ack
        }
        PeerReq::Probe { service } => {
            let c = sh.policy();
            let Some(node) = c.nodes.get(peer) else {
                return PeerResp::Err {
                    code: Code::AuthFailed,
                    message: "unknown peer".into(),
                };
            };
            let Some(me) = c.nodes.get(&sh.node_id) else {
                return PeerResp::Err {
                    code: Code::NotFound,
                    message: "this node is not in policy".into(),
                };
            };
            let Some(svc) = c
                .policy
                .services
                .iter()
                .find(|s| s.id == service && Some(s.site.as_str()) == me.site.as_deref())
            else {
                return PeerResp::Err {
                    code: Code::NotFound,
                    message: "no such service at this site".into(),
                };
            };
            if !c
                .decide_for(&node.id, Action::Connect, &c.service_target(svc))
                .allow
            {
                return PeerResp::Err {
                    code: Code::TrafficDenied,
                    message: "not authorized to probe this service".into(),
                };
            }
            let addr = SocketAddr::new(svc.addr, svc.port);
            let r =
                tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr))
                    .await;
            match r {
                Ok(Ok(_)) => PeerResp::Probe {
                    ok: true,
                    detail: format!("tcp connect to {addr} succeeded"),
                },
                Ok(Err(e)) => PeerResp::Probe {
                    ok: false,
                    detail: format!("tcp connect to {addr} failed: {e}"),
                },
                Err(_) => PeerResp::Probe {
                    ok: false,
                    detail: format!("tcp connect to {addr} timed out"),
                },
            }
        }
    }
}

fn verdicts_held(sh: &Shared) -> usize {
    sh.signed
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(0, |s| s.verdicts.len())
}

pub async fn pull_policy(sh: Arc<Shared>, conn: quinn::Connection) {
    let c = sh.policy();
    let ask = PeerReq::Policy {
        have: c.policy.generation,
        have_root: Some(c.root_generation),
        have_verdicts: verdicts_held(&sh),
    };
    let r: Result<PeerResp, _> = ctl::call(&conn, &ask).await;
    if let Ok(PeerResp::Policy { signed: Some(sp) }) = r {
        match sh.install_policy(sp) {
            Ok(g) => {
                tracing::info!(generation = g, "accepted newer policy from peer");
                announce(&sh).await;
            }
            Err(e) => tracing::warn!("peer policy rejected: {e}"),
        }
    }
}

/// Tell every connected peer that a newer policy is available.
pub async fn announce(sh: &Arc<Shared>) {
    let current = sh.policy();
    let (generation, root) = (current.policy.generation, current.root_generation);
    let conns: Vec<Arc<PeerConn>> = sh
        .conns
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .cloned()
        .collect();
    for pc in conns {
        let c = pc.conn.clone();
        let hint = PeerReq::Hint {
            generation,
            root,
            verdicts: verdicts_held(sh),
        };
        tokio::spawn(async move {
            let _: Result<PeerResp, _> = ctl::call(&c, &hint).await;
        });
    }
}

pub async fn probe(
    sh: &Arc<Shared>,
    gw: &str,
    service: &str,
) -> Result<(bool, String), (Code, String)> {
    let Some(pc) = sh.conn(gw) else {
        return Err((
            Code::PathUnavailable,
            "no session to the site gateway".into(),
        ));
    };
    let r: Result<PeerResp, _> = tokio::time::timeout(
        Duration::from_secs(5),
        ctl::call(
            &pc.conn,
            &PeerReq::Probe {
                service: service.into(),
            },
        ),
    )
    .await
    .map_err(|_| {
        (
            Code::PathUnavailable,
            "probe timed out waiting for the gateway".to_string(),
        )
    })?;
    match r {
        Ok(PeerResp::Probe { ok, detail }) => Ok((ok, detail)),
        Ok(PeerResp::Err { code, message }) => Err((code, message)),
        Ok(_) => Err((Code::Invalid, "unexpected response".into())),
        Err(e) => Err((Code::PathUnavailable, e.to_string())),
    }
}

// ------------------------------------------------------------------ dialing

/// Peers this node is expected to connect to, with their known addresses.
pub fn desired(sh: &Shared) -> Vec<(String, Vec<SocketAddr>)> {
    let c = sh.policy();
    let mut out: HashMap<String, Vec<SocketAddr>> = HashMap::new();
    for n in c.nodes.values() {
        if n.id == sh.node_id {
            continue;
        }
        let mut addrs: Vec<SocketAddr> = vec![];
        if let Some(s) = n.site.as_ref().and_then(|s| c.policy.site(s)) {
            addrs.extend(s.endpoints.iter().copied());
        }
        for sp in sh.cfg.peers.iter().filter(|p| p.node_id == n.id) {
            addrs.extend(sp.endpoints.iter().copied());
        }
        // A gateway can also be found through the coordinator or the relay.
        let findable = sh.cfg.control.is_some() || sh.cfg.relay.is_some();
        if !addrs.is_empty() || (findable && n.role == Role::Gateway) {
            addrs.dedup();
            out.insert(n.id.clone(), addrs);
        }
    }
    out.into_iter().collect()
}

type DialState = Arc<Mutex<HashMap<String, (Instant, Duration, bool)>>>;

pub async fn dial_loop(sh: Arc<Shared>) {
    let state: DialState = Arc::new(Mutex::new(HashMap::new()));
    loop {
        tokio::select! {
            _ = sh.changed.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        if !sh.engine.live() {
            continue;
        }
        for (id, addrs) in desired(&sh) {
            if sh
                .conn(&id)
                .map(|c| c.conn.close_reason().is_none())
                .unwrap_or(false)
            {
                continue;
            }
            {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                let e = st.entry(id.clone()).or_insert((
                    Instant::now(),
                    Duration::from_millis(500),
                    false,
                ));
                if e.2 || Instant::now() < e.0 {
                    continue;
                }
                e.2 = true;
            }
            let (sh, state) = (sh.clone(), state.clone());
            tokio::spawn(async move {
                let mut ok = false;
                let force = sh.cfg.relay.as_ref().map(|r| r.force).unwrap_or(false);
                let direct = if force {
                    None
                } else {
                    dial_direct(&sh, &id, addrs).await
                };
                let conn = match direct {
                    Some(c) => Some(c),
                    None => dial_relayed(&sh, &id).await,
                };
                if let Some(conn) = conn {
                    ok = true;
                    {
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(e) = st.get_mut(&id) {
                            e.1 = Duration::from_millis(500);
                        }
                    }
                    run_conn(sh.clone(), conn, id.clone(), true).await;
                }
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(e) = st.get_mut(&id) {
                    e.2 = false;
                    if !ok {
                        e.1 = (e.1 * 2).min(Duration::from_secs(30));
                    }
                    e.0 = Instant::now() + e.1;
                }
            });
        }
    }
}

fn peer_client(sh: &Shared) -> quinn::ClientConfig {
    sh.clients
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .peer
        .clone()
}

/// Every direct address of `id` at once: the configured ones, and those the
/// coordinator knows (which also has the peer open its NAT toward us). The
/// first handshake to finish wins.
async fn dial_direct(
    sh: &Arc<Shared>,
    id: &str,
    mut cands: Vec<SocketAddr>,
) -> Option<quinn::Connection> {
    if sh.cfg.control.is_some() {
        cands.extend(crate::svc::find(sh, id).await);
    }
    let mut seen = std::collections::HashSet::new();
    cands.retain(|a| seen.insert(*a));
    // The relay is not a direct path, whatever the coordinator saw.
    if let Some(r) = &sh.cfg.relay {
        cands.retain(|a| a.ip() != r.addr.ip());
    }
    if cands.is_empty() {
        return None;
    }
    let mut attempts = tokio::task::JoinSet::new();
    for a in cands {
        let (ep, cfg, id) = (sh.endpoint.clone(), peer_client(sh), id.to_string());
        attempts.spawn(async move { (a, dial_with(&ep, cfg, a, &id).await) });
    }
    let deadline = tokio::time::Instant::now() + DIRECT_PATIENCE;
    while let Ok(Some(done)) = tokio::time::timeout_at(deadline, attempts.join_next()).await {
        match done {
            Ok((a, Ok(conn))) => {
                tracing::debug!(peer = %id, %a, "direct path");
                // Later winners are not needed; dropping them closes them.
                attempts.abort_all();
                return Some(conn);
            }
            Ok((a, Err(e))) => tracing::debug!(peer = %id, %a, "dial failed: {e}"),
            Err(_) => {}
        }
    }
    None
}

/// Through the relay, when one is configured and holds a place for `id`.
async fn dial_relayed(sh: &Arc<Shared>, id: &str) -> Option<quinn::Connection> {
    sh.cfg.relay.as_ref()?;
    let a = crate::svc::relay_resolve(sh, id).await?;
    match tokio::time::timeout(
        Duration::from_secs(4),
        dial_with(&sh.endpoint, peer_client(sh), a, id),
    )
    .await
    {
        Ok(Ok(conn)) => Some(conn),
        Ok(Err(e)) => {
            tracing::debug!(peer = %id, %a, "relayed dial failed: {e}");
            None
        }
        Err(_) => {
            tracing::debug!(peer = %id, %a, "relayed dial timed out");
            None
        }
    }
}

/// Sessions on the relay keep looking for a direct path; one that answers
/// replaces the relayed session (see `register`). `OUTSY_PATH_CHECK_SECS`
/// sets how often, 20 seconds by default.
pub async fn upgrade_loop(sh: Arc<Shared>) {
    if sh.cfg.relay.as_ref().is_none_or(|r| r.force) {
        return;
    }
    let every = std::env::var("OUTSY_PATH_CHECK_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20u64)
        .max(1);
    loop {
        tokio::time::sleep(Duration::from_secs(every)).await;
        if !sh.engine.live() {
            continue;
        }
        let relayed: Vec<String> = sh
            .conns
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|c| c.via_relay && c.dialed && c.conn.close_reason().is_none())
            .map(|c| c.id.clone())
            .collect();
        let known: HashMap<String, Vec<SocketAddr>> = desired(&sh).into_iter().collect();
        for id in relayed {
            let addrs = known.get(&id).cloned().unwrap_or_default();
            if let Some(conn) = dial_direct(&sh, &id, addrs).await {
                tokio::spawn(run_conn(sh.clone(), conn, id, true));
            }
        }
    }
}
