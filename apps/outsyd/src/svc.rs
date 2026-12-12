//! Coordinator refresh and relay allocation/lookup. Both are optional: a node
//! on the static-peer profile runs neither, and a node that loses either keeps
//! forwarding until its signed policy lease runs out.

use crate::peers;
use crate::shared::Shared;
use outsy_model::Code;
use outsy_node::ctlproto::{CtlReq, CtlResp, RelayReq, RelayResp};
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

async fn refresh(sh: &Arc<Shared>) -> Result<(), String> {
    let cc = sh
        .clients
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .control
        .clone();
    let (Some(cc), Some(cfg)) = (cc, sh.cfg.control.as_ref()) else {
        return Ok(());
    };
    let conn = connect(sh, &cc, cfg.addr, &cfg.server_name).await?;
    let have_generation = sh.policy().policy.generation;
    let have_memberships = sh
        .signed
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|s| s.memberships.len())
        .unwrap_or(0);
    let r: Result<CtlResp, _> = ctl::call(
        &conn,
        &CtlReq::Policy {
            have_generation,
            have_memberships,
        },
    )
    .await;
    conn.close(0u32.into(), b"done");
    match r.map_err(|e| e.to_string())? {
        CtlResp::Policy { signed: Some(s) } => match sh.install_policy(s) {
            Ok(g) => {
                tracing::info!(generation = g, "policy from coordinator");
                peers::announce(sh).await;
                Ok(())
            }
            Err(e) => Err(format!("coordinator policy rejected: {e}")),
        },
        CtlResp::Policy { signed: None } => Ok(()),
        CtlResp::Err { code, message } => Err(format!("{code}: {message}")),
        _ => Err("unexpected coordinator response".into()),
    }
}

pub async fn control_loop(sh: Arc<Shared>) {
    let secs = sh
        .cfg
        .control
        .as_ref()
        .map(|c| c.refresh_secs.max(1))
        .unwrap_or(60);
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
