//! Coordinator refresh and relay allocation/lookup. Both are optional: a node
//! on the static-peer profile runs neither, and a node that loses either keeps
//! forwarding until its signed policy lease runs out.

use crate::peers;
use crate::shared::Shared;
use outsy_model::Code;
use outsy_node::ctlproto::{CtlReq, CtlResp, RelayReq, RelayResp};
use outsy_node::state::clock_note;
use outsy_transport::{ctl, quinn};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

pub async fn connect(
    sh: &Shared,
    cfg: &quinn::ClientConfig,
    addr: SocketAddr,
    name: &str,
) -> Result<quinn::Connection, String> {
    let c = sh
        .endpoint
        .connect_with(cfg.clone(), addr, name)
        .map_err(|e| e.to_string())?;
    match tokio::time::timeout(Duration::from_secs(5), c).await {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timed out".into()),
    }
}

/// Where to look for the coordinator: the addresses the signed policy lists, in
/// order and resolved afresh, then the one in `node.toml`.
async fn coordinator_addrs(sh: &Shared) -> Vec<SocketAddr> {
    let mut out = vec![];
    for host in &sh.policy().policy.control {
        if let Ok(found) = tokio::net::lookup_host(host.as_str()).await {
            out.extend(found);
        }
    }
    out.extend(sh.cfg.control.as_ref().map(|c| c.addr));
    let mut seen = std::collections::HashSet::new();
    out.retain(|a| seen.insert(*a));
    out
}

pub async fn connect_coordinator(sh: &Shared) -> Result<quinn::Connection, String> {
    let cc = sh
        .clients
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .control
        .clone();
    let (Some(cc), Some(cfg)) = (cc, sh.cfg.control.as_ref()) else {
        return Err("no coordinator configured".into());
    };
    let mut last = "no coordinator address".to_string();
    for addr in coordinator_addrs(sh).await {
        match connect(sh, &cc, addr, &cfg.server_name).await {
            Ok(c) => return Ok(c),
            Err(e) => last = format!("{addr}: {e}"),
        }
    }
    Err(last)
}

/// Root generation, generation, memberships and verdicts held.
fn held(sh: &Shared) -> (u64, u64, usize, usize) {
    let c = sh.policy();
    let (memberships, verdicts) = sh
        .signed
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or((0, 0), |s| (s.memberships.len(), s.verdicts.len()));
    (
        c.root_generation,
        c.policy.generation,
        memberships,
        verdicts,
    )
}

/// Take in one answer from the coordinator.
async fn apply(sh: &Arc<Shared>, r: CtlResp) -> Result<(), String> {
    match r {
        CtlResp::Policy {
            signed: Some(s),
            now,
        } => match sh.install_policy(s) {
            Ok(g) => {
                tracing::info!(generation = g, "policy from coordinator");
                if sh.engine.policy().trial.is_some() {
                    confirm_held(sh).await;
                }
                peers::announce(sh).await;
                Ok(())
            }
            Err(e) => Err(match clock_note(now) {
                Some(n) => format!("coordinator policy rejected: {e} ({n})"),
                None => format!("coordinator policy rejected: {e}"),
            }),
        },
        CtlResp::Policy { signed: None, now } => clock_note(now).map_or(Ok(()), Err),
        CtlResp::Probe { ask } => {
            crate::checks::probe(sh, ask);
            Ok(())
        }
        // A peer is about to dial: open this side's NAT toward it.
        CtlResp::Punch { to } => {
            for addr in to.iter().filter_map(|a| a.parse::<SocketAddr>().ok()) {
                punch(sh, addr);
            }
            Ok(())
        }
        CtlResp::Err { code, message } => Err(format!("{code}: {message}")),
        _ => Err("unexpected coordinator response".into()),
    }
}

/// Tell the coordinator what is now held, so `policy status` can name the
/// devices a change has not reached. The periodic refresh repeats it.
async fn confirm_held(sh: &Arc<Shared>) {
    let Ok(conn) = connect_coordinator(sh).await else {
        return;
    };
    let (root, have_generation, have_memberships, have_verdicts) = held(sh);
    let _: Result<CtlResp, _> = ctl::call(
        &conn,
        &CtlReq::Policy {
            have_generation,
            have_memberships,
            have_root: Some(root),
            have_verdicts,
            trials: true,
        },
    )
    .await;
    conn.close(0u32.into(), b"done");
}

async fn refresh(sh: &Arc<Shared>) -> Result<(), String> {
    let conn = connect_coordinator(sh).await?;
    let (root, have_generation, have_memberships, have_verdicts) = held(sh);
    let r: Result<CtlResp, _> = ctl::call(
        &conn,
        &CtlReq::Policy {
            have_generation,
            have_memberships,
            have_root: Some(root),
            have_verdicts,
            trials: true,
        },
    )
    .await;
    conn.close(0u32.into(), b"done");
    apply(sh, r.map_err(|e| e.to_string())?).await
}

/// Hold one stream open and install every policy as the coordinator sends it.
async fn follow(sh: &Arc<Shared>) -> Result<(), String> {
    let conn = connect_coordinator(sh).await?;
    let (have_root, have_generation, have_memberships, have_verdicts) = held(sh);
    let (mut tx, mut rx) = conn.open_bi().await.map_err(|e| e.to_string())?;
    let req = CtlReq::Watch {
        have_root,
        have_generation,
        have_memberships,
        candidates: local_candidate(sh, conn.remote_address())
            .into_iter()
            .collect(),
        have_verdicts,
        trials: true,
    };
    ctl::write_msg(&mut tx, &req)
        .await
        .map_err(|e| e.to_string())?;
    let _ = tx.finish();
    loop {
        let r: CtlResp = ctl::read_msg(&mut rx).await.map_err(|e| e.to_string())?;
        apply(sh, r).await?;
    }
}

/// Pushed updates, with a timer behind them for a coordinator that cannot push.
pub async fn control_loop(sh: Arc<Shared>) {
    let secs = sh
        .cfg
        .control
        .as_ref()
        .map(|c| c.refresh_secs.max(1))
        .unwrap_or(60);
    let watcher = sh.clone();
    tokio::spawn(async move {
        let mut wait = Duration::from_millis(500);
        loop {
            let started = std::time::Instant::now();
            if let Err(e) = follow(&watcher).await {
                tracing::debug!("policy stream ended: {e}");
            }
            if started.elapsed() > Duration::from_secs(30) {
                wait = Duration::from_millis(500);
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(Duration::from_secs(5));
        }
    });
    loop {
        match refresh(&sh).await {
            Ok(()) => *sh.control_state.lock().unwrap_or_else(|e| e.into_inner()) = String::new(),
            Err(e) => {
                tracing::debug!("coordinator refresh failed: {e}");
                *sh.control_state.lock().unwrap_or_else(|e| e.into_inner()) = format!(
                    "coordinator unreachable ({e}); policy stays valid until its lease ends"
                );
            }
        }
        tokio::time::sleep(Duration::from_secs(secs)).await;
    }
}

/// Where peers can reach this node on its own network: the address it would
/// use toward the coordinator, with the port it listens on. Only a node that
/// accepts sessions has one.
fn local_candidate(sh: &Shared, toward: SocketAddr) -> Option<String> {
    sh.cfg.net.listen?;
    let bound = sh.endpoint.local_addr().ok()?;
    if !bound.ip().is_unspecified() {
        return Some(bound.to_string());
    }
    // Connecting a UDP socket sends nothing; it only picks the source address.
    let probe = std::net::UdpSocket::bind(SocketAddr::new(bound.ip(), 0)).ok()?;
    probe.connect(toward).ok()?;
    Some(SocketAddr::new(probe.local_addr().ok()?.ip(), bound.port()).to_string())
}

/// A few packets toward `to`, so this side's NAT lets its answer in. The name
/// matches no certificate: nothing is ever established.
fn punch(sh: &Shared, to: SocketAddr) {
    let cfg = sh
        .clients
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .peer
        .clone();
    if let Ok(attempt) = sh.endpoint.connect_with(cfg, to, "punch.invalid") {
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(1), attempt).await;
        });
    }
}

/// Addresses the coordinator knows for `peer`; it also asks the peer to open
/// its NAT toward the address this request came from.
pub async fn find(sh: &Arc<Shared>, peer: &str) -> Vec<SocketAddr> {
    let Ok(conn) = connect_coordinator(sh).await else {
        return vec![];
    };
    let r: Result<CtlResp, _> = ctl::call(
        &conn,
        &CtlReq::Find {
            peer: peer.to_string(),
        },
    )
    .await;
    // Keep the coordinator's connection (and so our NAT mapping) a moment
    // longer: the peer's punch and our dial follow right away.
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        conn.close(0u32.into(), b"done");
    });
    match r {
        Ok(CtlResp::Found { candidates }) => {
            candidates.iter().filter_map(|a| a.parse().ok()).collect()
        }
        _ => vec![],
    }
}

/// Keep a relay allocation alive so peers without a direct path can reach this node.
pub async fn relay_alloc_loop(sh: Arc<Shared>) {
    let Some(rc) = sh.cfg.relay.clone() else {
        return;
    };
    loop {
        let cc = sh
            .clients
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .relay
            .clone();
        let Some(cc) = cc else { return };
        if sh.engine.live() {
            match connect(&sh, &cc, rc.addr, &rc.server_name).await {
                Ok(conn) => {
                    let r: Result<RelayResp, _> = ctl::call(&conn, &RelayReq::Allocate).await;
                    match r {
                        Ok(RelayResp::Allocated { port }) => {
                            tracing::info!(port, "relay allocation");
                            sh.relay_port.store(port, Ordering::Relaxed);
                            conn.closed().await;
                            sh.relay_port.store(0, Ordering::Relaxed);
                        }
                        Ok(RelayResp::Err { message, .. }) => {
                            tracing::warn!("relay refused allocation: {message}")
                        }
                        other => tracing::warn!("relay allocation failed: {other:?}"),
                    }
                }
                Err(e) => tracing::debug!("relay unreachable: {e}"),
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Where can `node` be reached through the relay right now?
pub async fn relay_resolve(sh: &Arc<Shared>, node: &str) -> Option<SocketAddr> {
    let cc = sh
        .clients
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .relay
        .clone()?;
    let rc = sh.cfg.relay.as_ref()?;
    let conn = connect(sh, &cc, rc.addr, &rc.server_name).await.ok()?;
    let r: Result<RelayResp, _> = ctl::call(
        &conn,
        &RelayReq::Resolve {
            node: node.to_string(),
        },
    )
    .await;
    conn.close(0u32.into(), b"done");
    match r {
        Ok(RelayResp::Port { port: Some(p) }) => Some(SocketAddr::new(rc.addr.ip(), p)),
        Ok(RelayResp::Err { code, message }) if code != Code::Ok => {
            tracing::debug!("relay lookup refused: {message}");
            None
        }
        _ => None,
    }
}
