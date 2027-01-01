//! The connections a trial names this node for: tried through the tunnel like
//! any application would, and reported with the device key.

use crate::shared::Shared;
use crate::svc;
use outsy_model::*;
use outsy_node::ctlproto::{CtlReq, CtlResp};
use outsy_policy::{wall_secs, Compiled, TrialStatus};
use outsy_transport::ctl;
use outsy_trust::{DeviceKey, SignedAsk};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// How long a connection is retried.
const CHECK_SECS: u64 = 20;
const CONNECT: Duration = Duration::from_secs(2);

/// Before a trial: what works under the policy in force.
pub fn probe(sh: &Arc<Shared>, ask: SignedAsk) {
    let Ok(bundle) = sh.store.trust() else { return };
    let Ok(checks) = ask.verify(&bundle, wall_secs()) else {
        return;
    };
    let sh = sh.clone();
    tokio::spawn(async move {
        let c = sh.policy();
        let window = Duration::from_secs(CHECK_SECS);
        run(&sh, c, ask.id(), checks, window, None).await;
    });
}

/// During a trial, once for each: whether the host took the new rules, and what
/// still works.
pub fn after(sh: &Arc<Shared>, c: &Arc<Compiled>) {
    let Some(t) = c
        .trial
        .as_ref()
        .filter(|t| t.status == TrialStatus::OnTrial)
    else {
        return;
    };
    {
        let mut done = sh.checked.lock().unwrap_or_else(|e| e.into_inner());
        if *done == t.subject {
            return;
        }
        done.clone_from(&t.subject);
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    // Leave the verdict time to travel.
    let left = t.confirm_by.saturating_sub(wall_secs()).saturating_sub(15);
    let window = Duration::from_secs(left.min(CHECK_SECS));
    let (sh, c, checks, about) = (sh.clone(), c.clone(), t.checks.clone(), t.subject.clone());
    runtime.spawn(async move {
        // The routes and firewall rules of the new policy must be in place.
        if let Err(why) = host_rules(&sh, c.policy.generation, window / 2).await {
            let failed = CheckResult {
                service: HOST_CHECK.into(),
                ok: false,
                detail: why,
            };
            // Said at once: the verdict must not be signed before it is known.
            if let Err(e) = report(&sh, about, vec![failed]).await {
                tracing::warn!("could not report on the trial: {e}");
            }
            return;
        }
        let said = c
            .policy
            .trial_hosts(&checks)
            .contains(sh.node_id.as_str())
            .then(|| CheckResult {
                service: HOST_CHECK.into(),
                ok: true,
                detail: String::new(),
            });
        // A session from before would hide a path that can no longer be set up.
        for check in checks.iter().filter(|x| x.from == sh.node_id) {
            let gateway = c
                .policy
                .services
                .iter()
                .find(|s| s.id == check.service)
                .and_then(|s| c.policy.gateway_of(&s.site));
            if let Some(pc) = gateway.and_then(|g| sh.conn(&g.id)) {
                pc.conn.close(0u32.into(), b"testing the new policy");
            }
        }
        sh.changed.notify_waiters();
        run(&sh, c, about, checks, window, said).await;
    });
}

/// Wait for the helper's answer about `generation`.
async fn host_rules(sh: &Shared, generation: u64, within: Duration) -> Result<(), String> {
    let until = Instant::now() + within;
    loop {
        let last = sh.host.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match last {
            Some((g, result)) if g == generation => return result,
            _ if Instant::now() >= until => return Err("not applied in time".into()),
            _ => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
}

async fn run(
    sh: &Arc<Shared>,
    c: Arc<Compiled>,
    about: String,
    checks: Vec<TrialCheck>,
    window: Duration,
    host: Option<CheckResult>,
) {
    let deadline = Instant::now() + window;
    let mut running = tokio::task::JoinSet::new();
    for check in checks.into_iter().filter(|x| x.from == sh.node_id) {
        let target = c
            .policy
            .services
            .iter()
            .find(|s| s.id == check.service)
            .map(|s| SocketAddr::new(c.service_alias(s), s.port));
        running.spawn(async move {
            let (ok, detail) = match target {
                Some(addr) => reach(addr, deadline).await,
                None => (false, "no such service".into()),
            };
            CheckResult {
                service: check.service,
                ok,
                detail,
            }
        });
    }
    let mut results = running.join_all().await;
    results.extend(host);
    if results.is_empty() {
        return;
    }
    if let Err(e) = report(sh, about, results).await {
        tracing::warn!("could not report on the trial: {e}");
    }
}

async fn reach(addr: SocketAddr, deadline: Instant) -> (bool, String) {
    loop {
        let limit = deadline.min(Instant::now() + CONNECT);
        let failed =
            match tokio::time::timeout_at(limit, tokio::net::TcpStream::connect(addr)).await {
                Ok(Ok(_)) => return (true, String::new()),
                Ok(Err(e)) => format!("{addr}: {e}"),
                Err(_) => format!("{addr}: timed out"),
            };
        if Instant::now() + Duration::from_millis(500) >= deadline {
            return (false, failed);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn report(sh: &Arc<Shared>, about: String, checks: Vec<CheckResult>) -> Result<(), String> {
    let (key_pem, _, _) = sh.store.identity().map_err(|e| e.to_string())?;
    let report = DeviceKey::from_pem(&key_pem)
        .and_then(|k| {
            k.sign_report(&TrialReport {
                policy: about,
                checks,
            })
        })
        .map_err(|e| e.to_string())?;
    let conn = svc::connect_coordinator(sh).await?;
    let reply: Result<CtlResp, _> = ctl::call(&conn, &CtlReq::Report { report }).await;
    conn.close(0u32.into(), b"done");
    match reply.map_err(|e| e.to_string())? {
        CtlResp::Ok { .. } => Ok(()),
        CtlResp::Err { code, message } => Err(format!("{code}: {message}")),
        _ => Err("unexpected coordinator response".into()),
    }
}
