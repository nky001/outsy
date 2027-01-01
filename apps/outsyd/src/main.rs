//! outsyd: the unprivileged node daemon. It owns sessions, policy enforcement,
//! scoped DNS and the local CLI socket. Host networking goes through the
//! narrow privileged helper.

mod checks;
mod dnssrv;
mod helperc;
mod identity;
mod ipc;
mod peers;
mod plan;
mod shared;
mod svc;
mod tunnel;

use clap::{Parser, Subcommand};
use outsy_node::{validate_config, NodeConfig, Paths, Store};
use outsy_policy::{wall_secs, Lease};
use shared::Shared;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "outsyd", version, about = "Outsy node daemon")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon in the foreground (use the systemd unit in production).
    Run,
    /// Validate the node configuration and exit non-zero with guidance if it is unusable.
    CheckConfig,
}

fn load_config(p: &Paths) -> Result<NodeConfig, String> {
    let text = std::fs::read_to_string(&p.config)
        .map_err(|e| format!("cannot read {}: {e}", p.config.display()))?;
    let cfg = NodeConfig::from_toml(&text).map_err(|e| format!("{}: {e}", p.config.display()))?;
    let issues = validate_config(&cfg);
    if !issues.is_empty() {
        return Err(issues
            .iter()
            .map(|i| format!("  {i}"))
            .collect::<Vec<_>>()
            .join("\n"));
    }
    Ok(cfg)
}

fn main() {
    let cli = Cli::parse();
    let paths = Paths::from_env();
    match cli.cmd {
        Cmd::CheckConfig => match load_config(&paths) {
            Ok(_) => println!("configuration ok: {}", paths.config.display()),
            Err(e) => {
                eprintln!("invalid configuration:\n{e}");
                std::process::exit(2);
            }
        },
        Cmd::Run => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "info".into()),
                )
                .init();
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("runtime: {e}");
                    std::process::exit(1);
                }
            };
            if let Err((code, msg)) = rt.block_on(run(paths)) {
                eprintln!("outsyd: {msg}");
                std::process::exit(code);
            }
        }
    }
}

async fn run(paths: Paths) -> Result<(), (i32, String)> {
    let cfg = load_config(&paths).map_err(|e| (2, format!("invalid configuration:\n{e}")))?;
    let store = Store::new(&paths.state);
    let bundle = store.trust().map_err(|e| {
        (
            17,
            format!("no trust bundle (run `outsy enroll` first): {e}"),
        )
    })?;
    let (key_pem, chain_pem, node_id) = store.identity().map_err(|e| {
        (
            17,
            format!("no node identity (run `outsy enroll` first): {e}"),
        )
    })?;
    // Fail closed: without a currently valid, verified policy nothing is forwarded.
    let compiled = store
        .load_policy()
        .map_err(|e| (12, format!("no usable policy, refusing to start: {e}")))?;
    let compiled = Arc::new(compiled);
    let lease = Lease::new(compiled.policy.expires_at, wall_secs());
    let engine = Arc::new(outsy_net::Engine::new(
        node_id.clone(),
        compiled.clone(),
        lease,
        cfg.limits.max_flows_per_peer,
        outsy_net::flow::Timeouts::default(),
    ));
    let me = compiled.nodes.get(&node_id).cloned().ok_or((
        17,
        format!("node {node_id} is not a member of the current policy"),
    ))?;

    let pq_required = Arc::new(AtomicBool::new(
        compiled.policy.min_profile.requires_pq_auth(),
    ));
    let pq_trust = bundle
        .pq_signer
        .as_deref()
        .and_then(|k| outsy_transport::PqTrust::from_hex(k, pq_required.clone()));
    let id = outsy_transport::Identity::from_pem(&chain_pem, &key_pem)
        .map_err(|e| (17, e.to_string()))?
        .with_pq_trust(pq_trust);
    let root = bundle.root_der().map_err(|e| (17, e.to_string()))?;
    let (server_config, clients) = identity::build(
        engine.clone(),
        &root,
        &id,
        cfg.control.is_some(),
        cfg.relay.is_some(),
    )
    .map_err(|e| (17, e))?;
    let bind = cfg
        .net
        .listen
        .unwrap_or_else(|| "0.0.0.0:0".parse().unwrap_or_else(|_| unreachable!()));
    let server = if cfg.net.listen.is_some() {
        Some(server_config)
    } else {
        None
    };
    let endpoint = outsy_transport::endpoint(bind, server, Some(clients.peer.clone()))
        .map_err(|e| (1, format!("bind {bind}: {e}")))?;

    let helper_path = cfg
        .paths
        .helper_socket
        .clone()
        .unwrap_or_else(|| paths.helper_socket());
    let ipc_path = cfg
        .paths
        .ipc_socket
        .clone()
        .unwrap_or_else(|| paths.ipc_socket());
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let ipc_gid = std::env::var("OUTSY_IPC_GID")
        .ok()
        .and_then(|g| g.parse().ok());

    let sh = Arc::new(Shared {
        cfg: cfg.clone(),
        store,
        node_id: node_id.clone(),
        bundle,
        engine,
        conns: RwLock::new(Default::default()),
        endpoint,
        tun: OnceLock::new(),
        helper: helperc::HelperClient::new(helper_path),
        signed: Mutex::new(None),
        changed: tokio::sync::Notify::new(),
        state_note: Mutex::new("starting".into()),
        conflicts: Mutex::new(vec![]),
        applied_generation: AtomicU64::new(0),
        host: Mutex::new(None),
        closed_by_expiry: AtomicBool::new(false),
        checked: Default::default(),
        uid,
        clients: RwLock::new(clients),
        relay_port: std::sync::atomic::AtomicU16::new(0),
        control_state: Mutex::new(String::new()),
        ipc_gid,
        pq_required,
    });
    *sh.signed.lock().unwrap_or_else(|e| e.into_inner()) = sh.store.load_signed();

    // Host networking first: tunnel, firewall, routes, DNS, all through the helper.
    apply_plan(&sh, &compiled, &me)
        .await
        .map_err(|e| (13, format!("host networking: {e}")))?;
    let h = sh.clone();
    let fd = tokio::task::spawn_blocking(move || h.helper.open_tun(&h.cfg.net.tun))
        .await
        .map_err(|e| (1, e.to_string()))?
        .map_err(|e| (13, format!("open tunnel: {e}")))?;
    let tun = tunnel::wrap(fd).map_err(|e| (1, e.to_string()))?;
    let _ = sh.tun.set(tun.clone());
    sh.note("ok");

    tokio::spawn(tunnel::read_loop(sh.clone(), tun));
    tokio::spawn(peers::accept_loop(sh.clone()));
    tokio::spawn(peers::dial_loop(sh.clone()));
    tokio::spawn(peers::upgrade_loop(sh.clone()));
    tokio::spawn(reconcile_loop(sh.clone()));
    // Started into an open trial: try its connections as if it had just arrived.
    checks::after(&sh, &sh.policy());
    tokio::spawn(identity::watch(sh.clone(), chain_pem.clone()));
    if let Some(addr) = sh.cfg.net.metrics {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                let s = sh.clone();
                tokio::spawn(outsy_transport::metrics::serve(
                    listener,
                    Arc::new(move || ipc::metrics(&s)),
                ));
            }
            Err(e) => tracing::warn!("metrics on {addr}: {e}"),
        }
    }
    if sh.cfg.control.is_some() {
        tokio::spawn(svc::control_loop(sh.clone()));
    }
    if sh.cfg.relay.is_some() && sh.cfg.net.listen.is_some() {
        tokio::spawn(svc::relay_alloc_loop(sh.clone()));
    }
    {
        let s = sh.clone();
        tokio::spawn(async move {
            if let Err(e) = dnssrv::serve(s).await {
                tracing::error!("scoped DNS stopped: {e}");
            }
        });
    }
    {
        let s = sh.clone();
        tokio::spawn(async move {
            if let Err(e) = ipc::serve(s, ipc_path).await {
                tracing::error!("local socket stopped: {e}");
            }
        });
    }
    tracing::info!(node = %node_id, generation = compiled.policy.generation, "outsyd running");

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| (1, e.to_string()))?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    tracing::info!("shutting down");
    sh.endpoint.close(0u32.into(), b"shutdown");
    let h = sh.clone();
    let _ = tokio::task::spawn_blocking(move || h.helper.close()).await;
    Ok(())
}

async fn apply_plan(
    sh: &Arc<Shared>,
    c: &outsy_policy::Compiled,
    me: &outsy_model::Node,
) -> Result<(), String> {
    let plan = plan::build_plan(c, me, &sh.cfg);
    let gen = c.policy.generation;
    let h = sh.clone();
    let result = match tokio::task::spawn_blocking(move || h.helper.apply(plan, None, None)).await {
        Ok(Ok(outsy_platform::proto::Response::Err { message, .. })) => Err(message),
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(e.to_string()),
    };
    *sh.host.lock().unwrap_or_else(|e| e.into_inner()) = Some((gen, result.clone()));
    if result.is_ok() {
        sh.applied_generation.store(gen, Ordering::Relaxed);
    }
    result
}

/// Lease expiry, policy changes and host drift, handled by one task.
async fn reconcile_loop(sh: Arc<Shared>) {
    let mut last_touch = Instant::now();
    let mut backoff = Duration::from_secs(1);
    let mut next_repair = Instant::now();
    loop {
        tokio::select! {
            _ = sh.changed.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        if last_touch.elapsed() > Duration::from_secs(30) {
            sh.store.touch_clock(wall_secs());
            last_touch = Instant::now();
        }
        if !sh.engine.live() {
            if !sh.closed_by_expiry.swap(true, Ordering::Relaxed) {
                tracing::warn!("policy lease expired: closing sessions and forwarding");
                let conns: Vec<_> = sh
                    .conns
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .values()
                    .cloned()
                    .collect();
                for pc in conns {
                    pc.conn
                        .close(peers::CLOSE_EXPIRED.into(), b"policy expired");
                }
                let h = sh.clone();
                let _ = tokio::task::spawn_blocking(move || h.helper.close()).await;
                sh.note("policy lease expired: fail-closed");
                sh.applied_generation.store(0, Ordering::Relaxed);
            }
            continue;
        }
        let before = sh.policy();
        if let Some(c) = sh.engine.advance() {
            tracing::info!("temporary access or a trial ended");
            sh.switched(&before, &c);
            // Reapply the host plan without what ended.
            sh.applied_generation.store(0, Ordering::Relaxed);
            sh.changed.notify_waiters();
        }
        let c = sh.policy();
        let Some(me) = c.nodes.get(&sh.node_id).cloned() else {
            continue;
        };
        if sh.applied_generation.load(Ordering::Relaxed) != c.policy.generation {
            match apply_plan(&sh, &c, &me).await {
                Ok(()) => {
                    sh.conflicts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear();
                    backoff = Duration::from_secs(1);
                }
                Err(e) => {
                    tracing::error!("applying host plan failed: {e}");
                    sh.conflicts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(e.clone());
                    sh.note(format!("host plan failed: {e}"));
                    // Retry with bounded backoff; the helper has already restored the last valid plan.
                    sh.applied_generation
                        .store(c.policy.generation, Ordering::Relaxed);
                    next_repair = Instant::now() + backoff;
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                }
            }
            continue;
        }
        if Instant::now() >= next_repair {
            let h = sh.clone();
            if let Ok(Ok(st)) = tokio::task::spawn_blocking(move || h.helper.status()).await {
                let drift = !st.missing_routes.is_empty()
                    || !st.firewall_present
                    || !st.tun_present
                    || st.closed;
                if drift {
                    tracing::warn!(missing = ?st.missing_routes, "host drift: reconciling");
                    let h = sh.clone();
                    let _ = tokio::task::spawn_blocking(move || h.helper.reconcile()).await;
                }
            }
            next_repair = Instant::now() + Duration::from_secs(5);
        }
    }
}
