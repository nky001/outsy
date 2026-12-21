//! The device certificate while the daemon runs: renew it through the
//! coordinator before it expires, and pick up a replaced one (renewed here or
//! installed by the operator) without a restart.

use crate::shared::Shared;
use crate::svc;
use outsy_node::ctlproto::{CtlReq, CtlResp};
use outsy_transport::{ctl, quinn, Identity, Tuning};
use std::sync::Arc;
use std::time::Duration;

/// Client configs built from one certificate chain.
pub struct Clients {
    pub peer: quinn::ClientConfig,
    pub control: Option<quinn::ClientConfig>,
    pub relay: Option<quinn::ClientConfig>,
}

pub fn build(
    sh_engine: Arc<outsy_net::Engine>,
    root: &[u8],
    id: &Identity,
    control: bool,
    relay: bool,
) -> Result<(quinn::ServerConfig, Clients), String> {
    let tuning = Tuning::default();
    let tls = outsy_transport::tls_pair(root, id, crate::peers::admit(sh_engine), &tuning, None)
        .map_err(|e| e.to_string())?;
    let service = |wanted: bool, alpn: &[u8]| {
        wanted
            .then(|| {
                outsy_transport::service_client(root, Some(id), alpn, &tuning)
                    .map_err(|e| e.to_string())
            })
            .transpose()
    };
    let clients = Clients {
        peer: tls.client,
        control: service(control, outsy_model::ALPN_CONTROL)?,
        relay: service(relay, outsy_model::ALPN_RELAY)?,
    };
    Ok((tls.server, clients))
}

fn env_days(name: &str, default: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Ask the coordinator for a new certificate for the same key and store it.
/// On a hybrid network the request carries an ML-DSA key too, made now for a
/// device enrolled before the network went hybrid.
async fn renew(sh: &Shared, key_pem: &str) -> Result<(), String> {
    let (key_pem, csr_pem, pq) =
        outsy_trust::hybrid::request(key_pem, hybrid_network(sh)).map_err(|e| e.to_string())?;
    let key_pem = key_pem.as_str();
    let conn = svc::connect_coordinator(sh).await?;
    let r: Result<CtlResp, _> = ctl::call(&conn, &CtlReq::Renew { csr_pem, pq }).await;
    conn.close(0u32.into(), b"done");
    match r.map_err(|e| e.to_string())? {
        CtlResp::Renewed { chain_pem } => {
            let leaf = outsy_trust::pem_to_der(&chain_pem).map_err(|e| e.to_string())?;
            if outsy_trust::node_id_from_cert(&leaf).ok().as_deref() != Some(sh.node_id.as_str()) {
                return Err("the coordinator returned a certificate for a different device".into());
            }
            sh.store
                .save_identity(key_pem, &chain_pem, &sh.node_id)
                .map_err(|e| e.to_string())
        }
        CtlResp::Err { code, message } => Err(format!("{code}: {message}")),
        _ => Err("unexpected coordinator response".into()),
    }
}

fn hybrid_network(sh: &Shared) -> bool {
    sh.store
        .trust()
        .map(|b| b.pq_signer.is_some())
        .unwrap_or(sh.bundle.pq_signer.is_some())
}

/// How this device checks peers' ML-DSA keys.
pub fn pq_trust(sh: &Shared) -> Option<outsy_transport::PqTrust> {
    let bundle = sh.store.trust().unwrap_or_else(|_| sh.bundle.clone());
    outsy_transport::PqTrust::from_hex(bundle.pq_signer.as_deref()?, sh.pq_required.clone())
}

pub async fn watch(sh: Arc<Shared>, mut loaded: String) {
    let renew_before = env_days("OUTSY_RENEW_BEFORE_DAYS", 30);
    let every = Duration::from_secs(env_days("OUTSY_IDENTITY_CHECK_SECS", 60).max(1) as u64);
    let mut warned = None;
    let mut migrated: Option<std::time::Instant> = None;
    loop {
        tokio::time::sleep(every).await;
        let Ok((key_pem, chain, _)) = sh.store.identity() else {
            continue;
        };
        let Ok(days) = outsy_trust::cert_days_left(&chain) else {
            continue;
        };
        // A network that went hybrid: get an ML-DSA key vouched for now
        // rather than at the next renewal.
        // Once an hour at most: the coordinator's issuer may not be hybrid yet.
        let migrate = hybrid_network(&sh)
            && !outsy_trust::hybrid::chain_is_hybrid(&chain)
            && migrated.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600));
        if migrate {
            migrated = Some(std::time::Instant::now());
        }
        if (days < renew_before || migrate) && sh.cfg.control.is_some() {
            if let Err(e) = renew(&sh, &key_pem).await {
                tracing::warn!("certificate renewal failed ({days} days left): {e}");
            }
        } else if days < 14 && warned != Some(days) {
            warned = Some(days);
            tracing::warn!("device certificate expires in {days} days: have the operator re-issue it and run `outsy identity install`");
        }
        let Ok((key_pem, chain, _)) = sh.store.identity() else {
            continue;
        };
        if chain == loaded {
            continue;
        }
        let built = Identity::from_pem(&chain, &key_pem)
            .map(|id| id.with_pq_trust(pq_trust(&sh)))
            .map_err(|e| e.to_string())
            .and_then(|id| {
                let root = sh.bundle.root_der().map_err(|e| e.to_string())?;
                build(
                    sh.engine.clone(),
                    &root,
                    &id,
                    sh.cfg.control.is_some(),
                    sh.cfg.relay.is_some(),
                )
            });
        match built {
            Ok((server, clients)) => {
                if sh.cfg.net.listen.is_some() {
                    sh.endpoint.set_server_config(Some(server));
                }
                *sh.clients.write().unwrap_or_else(|e| e.into_inner()) = clients;
                loaded = chain;
                tracing::info!("now using the new device certificate");
            }
            Err(e) => tracing::warn!("new certificate not usable, keeping the current one: {e}"),
        }
    }
}
