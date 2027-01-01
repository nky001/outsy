//! outsy-control: the self-hosted coordinator. It holds the online issuer key
//! (never the root key), redeems invites exactly once, and serves the newest
//! signed policy. Nodes keep working without it for as long as their policy
//! lease lasts.
//!
//! Without an operator key it cannot change policy at all. With one (see
//! `outsy operator issue`) it can do exactly what the root delegated: list
//! redeemed devices as members, revoke them, and extend the lease.

#[cfg(unix)]
mod admin;
mod coord;
mod limit;

use clap::Parser;
use coord::Coord;
use outsy_node::ctlproto::{CtlReq, CtlResp};
use outsy_transport::{ctl, peer_node_id, quinn, tls_pair, Identity, Tuning};
use outsy_trust::{IssuerCredential, OperatorCredential, TrustBundle};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "outsy-control",
    version,
    about = "Outsy coordinator: invite enrollment and policy delivery"
)]
struct Args {
    /// UDP address to serve on (QUIC, ALPN outsy-ctl/1).
    #[arg(long, default_value = "0.0.0.0:7444")]
    listen: SocketAddr,
    /// Directory with trust.json and issuer.json (see `outsy network export-control`); claims and the current policy are kept here.
    #[arg(long)]
    state: PathBuf,
    /// Certificate chain PEM for the coordinator (see `outsy service issue`).
    #[arg(long)]
    cert: PathBuf,
    /// Matching private key PEM.
    #[arg(long)]
    key: PathBuf,
    /// Operator key (see `outsy operator issue`). Lets the coordinator list
    /// redeemed devices as members, revoke them and renew the lease.
    #[arg(long)]
    operator: Option<PathBuf>,
    /// Unix socket for local administration, mode 0600.
    #[arg(long)]
    admin_socket: Option<PathBuf>,
    /// Serve Prometheus metrics over plain HTTP here (keep it on loopback).
    #[arg(long)]
    metrics: Option<SocketAddr>,
}

async fn serve_conn(co: Arc<Coord>, conn: quinn::Connection) {
    let who = peer_node_id(&conn);
    let conn_handle = conn.clone();
    while let Ok((mut tx, mut rx)) = conn.accept_bi().await {
        let co = co.clone();
        let who = who.clone();
        let from = conn_handle.remote_address();
        tokio::spawn(async move {
            let req: CtlReq = match ctl::read_msg(&mut rx).await {
                Ok(r) => r,
                Err(_) => return,
            };
            if let CtlReq::Watch {
                have_root,
                have_generation,
                have_memberships,
                candidates,
                have_verdicts,
                trials,
            } = req
            {
                co.watch(
                    who,
                    from,
                    candidates,
                    coord::Held {
                        root: have_root,
                        generation: have_generation,
                        memberships: have_memberships,
                        verdicts: have_verdicts,
                    },
                    trials,
                    tx,
                )
                .await;
                return;
            }
            let resp = tokio::task::spawn_blocking(move || match req {
                CtlReq::Enroll {
                    invite,
                    csr_pem,
                    proof,
                    pq,
                } => co.enroll_from(from.ip(), &invite, &csr_pem, proof, pq),
                CtlReq::Find { peer } => co.find(who, from, &peer),
                CtlReq::Policy {
                    have_generation,
                    have_memberships,
                    have_root,
                    have_verdicts,
                    trials,
                } => co.policy_for(
                    who,
                    have_root,
                    have_generation,
                    (have_memberships, have_verdicts),
                    trials,
                ),
                CtlReq::Verdict { verdict } => co.verdict(verdict),
                CtlReq::Report { report } => co.report(who, report),
                CtlReq::Trial { ask } => co.trial(ask),
                CtlReq::Probe { ask } => co.probe(ask),
                CtlReq::Publish { signed } => co.publish(signed),
                CtlReq::Renew { csr_pem, pq } => co.renew(who, &csr_pem, pq.as_ref()),
                CtlReq::Watch { .. } => coord::err(outsy_model::Code::Invalid, "not expected here"),
            })
            .await
            .unwrap_or_else(|e| coord::err(outsy_model::Code::Invalid, e.to_string()));
            let _: Result<(), _> = ctl::write_msg::<CtlResp>(&mut tx, &resp).await;
            let _ = tx.finish();
        });
    }
}

async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn die(msg: String) -> ! {
    eprintln!("outsy-control: {msg}");
    std::process::exit(2);
}

fn env_secs(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
        .max(1)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let a = Args::parse();
    let rd = |p: &PathBuf| {
        std::fs::read_to_string(p).unwrap_or_else(|e| die(format!("{}: {e}", p.display())))
    };
    let bundle: TrustBundle = serde_json::from_str(&rd(&a.state.join("trust.json")))
        .unwrap_or_else(|e| die(format!("trust.json: {e}")));
    // Secret files may be sealed to this machine's TPM (`outsy tpm seal`).
    let secret =
        |p: &PathBuf| outsy_trust::tpm::read_secret(p).unwrap_or_else(|e| die(e.to_string()));
    let issuer: IssuerCredential = serde_json::from_str(&secret(&a.state.join("issuer.json")))
        .unwrap_or_else(|e| die(format!("issuer.json: {e}")));
    let operator = a.operator.as_ref().map(|p| {
        let op: OperatorCredential = serde_json::from_str(&secret(p))
            .unwrap_or_else(|e| die(format!("{}: {e}", p.display())));
        let cert = op
            .cert
            .verify(&bundle)
            .unwrap_or_else(|e| die(format!("{}: {e}", p.display())));
        tracing::info!(operator = %cert.id, scopes = ?cert.scopes, "operator key loaded");
        (op, cert)
    });
    let co = Arc::new(Coord::load(
        a.state.clone(),
        bundle.clone(),
        issuer,
        operator,
    ));
    let mut served = rd(&a.cert);
    let id = Identity::from_pem(&served, &secret(&a.key))
        .unwrap_or_else(|e| die(e.to_string()))
        .with_pq_trust(co.pq_trust());
    let root = bundle.root_der().unwrap_or_else(|e| die(e.to_string()));
    let admit = |co: &Arc<Coord>| -> outsy_transport::Admit {
        let co = co.clone();
        Arc::new(move |n: &str| {
            if co.is_member(n) {
                Ok(())
            } else {
                Err("not a member".into())
            }
        })
    };
    let tls = tls_pair(&root, &id, admit(&co), &Tuning::default(), None)
        .unwrap_or_else(|e| die(e.to_string()));
    let ep = outsy_transport::endpoint(a.listen, Some(tls.server), None)
        .unwrap_or_else(|e| die(format!("bind {}: {e}", a.listen)));
    co.set_certificate(&served);
    tracing::info!(listen = %a.listen, "coordinator up");
    #[cfg(unix)]
    if let Some(path) = a.admin_socket.clone() {
        let listener = admin::bind(&path).unwrap_or_else(|e| die(format!("admin socket: {e}")));
        tokio::spawn(admin::serve(co.clone(), listener));
    }
    #[cfg(not(unix))]
    if a.admin_socket.is_some() {
        die("--admin-socket needs a Unix system".into());
    }
    if let Some(addr) = a.metrics {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .unwrap_or_else(|e| die(format!("metrics {addr}: {e}")));
        tokio::spawn({
            let co = co.clone();
            outsy_transport::metrics::serve(listener, Arc::new(move || co.metrics()))
        });
    }
    {
        // Follow another coordinator sharing this state directory.
        let co = co.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let c = co.clone();
                let _ = tokio::task::spawn_blocking(move || c.sync()).await;
            }
        });
    }
    {
        // Keep the lease fresh and the membership listed, when allowed to.
        let co = co.clone();
        tokio::spawn(async move {
            let every = Duration::from_secs(env_secs("OUTSY_MAINTAIN_SECS", 30));
            loop {
                let c = co.clone();
                let done = tokio::task::spawn_blocking(move || c.maintain())
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()));
                if let Err(e) = done {
                    tracing::warn!("cannot update the policy: {e}");
                }
                tokio::time::sleep(every).await;
            }
        });
    }
    {
        // Pick up a re-issued coordinator certificate or issuer, and say when one is running out.
        let (co, ep, root) = (co.clone(), ep.clone(), root.clone());
        let (cert, key) = (a.cert.clone(), a.key.clone());
        tokio::spawn(async move {
            let every = env_secs("OUTSY_CERT_CHECK_SECS", 60);
            let mut warned = std::time::Instant::now().checked_sub(Duration::from_secs(86_400));
            loop {
                tokio::time::sleep(Duration::from_secs(every)).await;
                match outsy_transport::reload_server_certificate_pq(
                    &ep,
                    &cert,
                    &key,
                    &root,
                    admit(&co),
                    co.pq_trust(),
                    &mut served,
                ) {
                    Ok(true) => {
                        co.set_certificate(&served);
                        tracing::info!("coordinator certificate reloaded");
                    }
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!("new certificate not usable, keeping the current one: {e}")
                    }
                }
                co.reload_issuer();
                if warned
                    .map(|w| w.elapsed().as_secs() >= 86_400)
                    .unwrap_or(true)
                {
                    for (what, pem, limit) in [
                        ("coordinator certificate", served.clone(), 30),
                        ("issuer", co.issuer().cert_pem, 90),
                    ] {
                        if let Ok(d) = outsy_trust::cert_days_left(&pem) {
                            if d < limit {
                                tracing::warn!("{what} expires in {d} days: issue a new one with the outsy CLI");
                                warned = Some(std::time::Instant::now());
                            }
                        }
                    }
                }
            }
        });
    }
    // One address may not take all the handshakes.
    let handshakes = limit::Limiter::new(50.0, 200.0);
    // Say goodbye on the way out, so nodes reconnect now instead of waiting
    // for the connection to idle out.
    {
        let ep = ep.clone();
        tokio::spawn(async move {
            stop_signal().await;
            ep.close(0u32.into(), b"shutting down");
        });
    }
    while let Some(inc) = ep.accept().await {
        // Under pressure, make the sender prove it owns its address first.
        if ep.open_connections() > 512 && !inc.remote_address_validated() {
            let _ = inc.retry();
            continue;
        }
        if !handshakes.allow(inc.remote_address().ip()) {
            co.count_refused("rate_limited");
            inc.ignore();
            continue;
        }
        let co = co.clone();
        tokio::spawn(async move {
            match tokio::time::timeout(Duration::from_secs(10), inc).await {
                Ok(Ok(conn)) => {
                    co.count_handshake();
                    serve_conn(co, conn).await;
                }
                _ => co.count_refused("handshake"),
            }
        });
    }
    // Only closing ends the loop; let the close packets leave before exiting.
    let _ = tokio::time::timeout(Duration::from_secs(2), ep.wait_idle()).await;
}
