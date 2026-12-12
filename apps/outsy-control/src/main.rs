//! outsy-control: the self-hosted coordinator. It holds the online issuer key
//! (never the root key), redeems invites exactly once, and serves the newest
//! signed policy. Nodes keep working without it for as long as their policy
//! lease lasts; it cannot widen what the operator's signed policy allows.

use clap::Parser;
use outsy_model::Code;
use outsy_node::ctlproto::{CtlReq, CtlResp};
use outsy_node::state::write_atomic;
use outsy_policy::{wall_secs, Compiled};
use outsy_transport::{ctl, peer_node_id, quinn, tls_pair, Identity, Tuning};
use outsy_trust::{IssuerCredential, MembershipProof, SignedPolicy, TrustBundle};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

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
}

struct Inner {
    base: Option<SignedPolicy>,
    claims: Vec<MembershipProof>,
}

struct Coord {
    dir: PathBuf,
    bundle: TrustBundle,
    issuer: RwLock<IssuerCredential>,
    inner: Mutex<Inner>,
    compiled: RwLock<Option<Arc<Compiled>>>,
}

impl Coord {
    fn issuer(&self) -> IssuerCredential {
        self.issuer
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn current(&self) -> Option<SignedPolicy> {
        let i = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        i.base.clone().map(|mut s| {
            s.memberships = i.claims.clone();
            s
        })
    }

    /// Rebuild the membership view used to admit refresh connections.
    fn recompute(&self, i: &Inner) {
        let c = i
            .base
            .as_ref()
            .and_then(|b| b.verify(&self.bundle).ok())
            .map(|p| Arc::new(Compiled::from_policy(p, &i.claims, wall_secs())));
        *self.compiled.write().unwrap_or_else(|e| e.into_inner()) = c;
        // Snapshot with membership proofs, for a relay (or backup) that reads files.
        if let Some(b) = &i.base {
            let mut s = b.clone();
            s.memberships = i.claims.clone();
            let text = serde_json::to_string_pretty(&s).unwrap_or_default();
            if let Err(e) = write_atomic(&self.dir.join("current.json"), text.as_bytes(), false) {
                tracing::warn!("cannot write current.json: {e}");
            }
        }
    }

    fn is_member(&self, id: &str) -> bool {
        self.compiled
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|c| c.is_member(id))
            .unwrap_or(false)
    }

    fn publish(&self, signed: SignedPolicy) -> CtlResp {
        let p = match signed.verify(&self.bundle) {
            Ok(p) => p,
            Err(e) => return err(Code::AuthFailed, format!("policy rejected: {e}")),
        };
        let mut i = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cur) = i.base.as_ref().and_then(|b| b.verify(&self.bundle).ok()) {
            if p.generation < cur.generation {
                return err(
                    Code::Stale,
                    format!(
                        "generation {} is older than the held {}",
                        p.generation, cur.generation
                    ),
                );
            }
        }
        let mut stored = signed;
        stored.memberships.clear();
        let text = serde_json::to_string_pretty(&stored).unwrap_or_default();
        if let Err(e) = write_atomic(&self.dir.join("policy.signed.json"), text.as_bytes(), false) {
            return err(Code::Invalid, format!("cannot store policy: {e}"));
        }
        let gen = p.generation;
        i.base = Some(stored);
        self.recompute(&i);
        tracing::info!(generation = gen, "policy published");
        CtlResp::Ok {
            message: format!("generation {gen} stored"),
        }
    }

    fn enroll(&self, invite: &str, csr_pem: &str, proof: MembershipProof) -> CtlResp {
        let mut i = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(base) = i.base.clone() else {
            return err(Code::NotFound, "no policy published yet");
        };
        let Ok(p) = base.verify(&self.bundle) else {
            return err(Code::AuthFailed, "stored policy does not verify");
        };
        let Some(inv) = p.invites.iter().find(|x| x.id == invite) else {
            return err(Code::NotFound, "unknown invite");
        };
        if inv.expires_at <= wall_secs() {
            return err(
                Code::PolicyExpired,
                "invite expired; ask the operator for a new one",
            );
        }
        let issuer = self.issuer();
        let leaf = match issuer.sign_csr(csr_pem, 90) {
            Ok(l) => l,
            Err(e) => return err(Code::Invalid, format!("bad CSR: {e}")),
        };
        let node_id =
            match outsy_trust::pem_to_der(&leaf).and_then(|d| outsy_trust::node_id_from_cert(&d)) {
                Ok(n) => n,
                Err(e) => return err(Code::Invalid, e.to_string()),
            };
        if proof.node_id != node_id || !proof.verify(&p.tenant, inv) {
            return err(Code::AuthFailed, "invite proof does not match this device");
        }
        if p.revoked_nodes.contains(&node_id) {
            return err(Code::AuthFailed, "this device was revoked");
        }
        // Single use: O_EXCL on the claim file is the atomic decision.
        let path = self.dir.join("claims").join(format!("{invite}.json"));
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
                i.claims.push(proof);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // The same device may retry (lost response); anyone else is refused.
                if !i
                    .claims
                    .iter()
                    .any(|c| c.invite == invite && c.node_id == node_id)
                {
                    tracing::warn!(invite, "second redemption refused");
                    return err(
                        Code::AuthFailed,
                        "invite already redeemed by another device",
                    );
                }
            }
            Err(e) => return err(Code::Invalid, format!("claim store: {e}")),
        }
        self.recompute(&i);
        let mut signed = base;
        signed.memberships = i.claims.clone();
        tracing::info!(invite, node = %node_id, "invite redeemed");
        CtlResp::Enrolled {
            chain_pem: format!("{leaf}{}", issuer.cert_pem),
            signed,
        }
    }

    /// Members renew their own certificate; revoked or unknown nodes cannot.
    fn renew(&self, who: Option<String>, csr_pem: &str) -> CtlResp {
        let Some(id) = who else {
            return err(Code::AuthFailed, "node certificate required");
        };
        if !self.is_member(&id) {
            return err(Code::AuthFailed, "not a member of the current policy");
        }
        let issuer = self.issuer();
        let leaf = match issuer.sign_csr(csr_pem, 90) {
            Ok(l) => l,
            Err(e) => return err(Code::Invalid, format!("bad CSR: {e}")),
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

    fn policy_for(
        &self,
        who: Option<String>,
        have_generation: u64,
        have_memberships: usize,
    ) -> CtlResp {
        let Some(id) = who else {
            return err(Code::AuthFailed, "node certificate required");
        };
        if !self.is_member(&id) {
            return err(Code::AuthFailed, "not a member of the current policy");
        }
        let Some(cur) = self.current() else {
            return CtlResp::Policy { signed: None };
        };
        let gen = cur.verify(&self.bundle).map(|p| p.generation).unwrap_or(0);
        let newer = gen > have_generation
            || (gen == have_generation && cur.memberships.len() != have_memberships);
        CtlResp::Policy {
            signed: if newer { Some(cur) } else { None },
        }
    }
}

fn err(code: Code, message: impl Into<String>) -> CtlResp {
    CtlResp::Err {
        code,
        message: message.into(),
    }
}

async fn serve_conn(co: Arc<Coord>, conn: quinn::Connection) {
    let who = peer_node_id(&conn);
    while let Ok((mut tx, mut rx)) = conn.accept_bi().await {
        let co = co.clone();
        let who = who.clone();
        tokio::spawn(async move {
            let req: CtlReq = match ctl::read_msg(&mut rx).await {
                Ok(r) => r,
                Err(_) => return,
            };
            let resp = tokio::task::spawn_blocking(move || match req {
                CtlReq::Enroll {
                    invite,
                    csr_pem,
                    proof,
                } => co.enroll(&invite, &csr_pem, proof),
                CtlReq::Policy {
                    have_generation,
                    have_memberships,
                } => co.policy_for(who, have_generation, have_memberships),
                CtlReq::Publish { signed } => co.publish(signed),
                CtlReq::Renew { csr_pem } => co.renew(who, &csr_pem),
            })
            .await
            .unwrap_or_else(|e| err(Code::Invalid, e.to_string()));
            let _ = ctl::write_msg(&mut tx, &resp).await;
            let _ = tx.finish();
        });
    }
}

fn die(msg: String) -> ! {
    eprintln!("outsy-control: {msg}");
    std::process::exit(2);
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
    let issuer: IssuerCredential = serde_json::from_str(&rd(&a.state.join("issuer.json")))
        .unwrap_or_else(|e| die(format!("issuer.json: {e}")));
    let mut inner = Inner {
        base: None,
        claims: vec![],
    };
    if let Ok(s) = std::fs::read_to_string(a.state.join("policy.signed.json")) {
        inner.base = serde_json::from_str(&s).ok();
    }
    if let Ok(rd) = std::fs::read_dir(a.state.join("claims")) {
        for e in rd.flatten() {
            if let Some(p) = std::fs::read_to_string(e.path())
                .ok()
                .and_then(|s| serde_json::from_str::<MembershipProof>(&s).ok())
            {
                inner.claims.push(p);
            }
        }
    }
    let co = Arc::new(Coord {
        dir: a.state.clone(),
        bundle: bundle.clone(),
        issuer: RwLock::new(issuer),
        inner: Mutex::new(Inner {
            base: None,
            claims: vec![],
        }),
        compiled: RwLock::new(None),
    });
    {
        let mut i = co.inner.lock().unwrap_or_else(|e| e.into_inner());
        *i = inner;
        co.recompute(&i);
    }
    let mut served = rd(&a.cert);
    let id = Identity::from_pem(&served, &rd(&a.key)).unwrap_or_else(|e| die(e.to_string()));
    let root = bundle.root_der().unwrap_or_else(|e| die(e.to_string()));
    let admit: outsy_transport::Admit = {
        let co = co.clone();
        Arc::new(move |n: &str| {
            if co.is_member(n) {
                Ok(())
            } else {
                Err("not a member".into())
            }
        })
    };
    let tls = tls_pair(&root, &id, admit, &Tuning::default(), None)
        .unwrap_or_else(|e| die(e.to_string()));
    let ep = outsy_transport::endpoint(a.listen, Some(tls.server), None)
        .unwrap_or_else(|e| die(format!("bind {}: {e}", a.listen)));
    tracing::info!(listen = %a.listen, "coordinator up");
    {
        // Pick up a re-issued coordinator certificate or issuer, and say when one is running out.
        let (co, ep, root) = (co.clone(), ep.clone(), root.clone());
        let (cert, key) = (a.cert.clone(), a.key.clone());
        tokio::spawn(async move {
            let every = std::env::var("OUTSY_CERT_CHECK_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(60u64)
                .max(1);
            let mut warned =
                std::time::Instant::now().checked_sub(std::time::Duration::from_secs(86_400));
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(every)).await;
                let admit: outsy_transport::Admit = {
                    let co = co.clone();
                    Arc::new(move |n: &str| {
                        if co.is_member(n) {
                            Ok(())
                        } else {
                            Err("not a member".into())
                        }
                    })
                };
                match outsy_transport::reload_server_certificate(
                    &ep,
                    &cert,
                    &key,
                    &root,
                    admit,
                    &mut served,
                ) {
                    Ok(true) => tracing::info!("coordinator certificate reloaded"),
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!("new certificate not usable, keeping the current one: {e}")
                    }
                }
                if let Some(next) = std::fs::read_to_string(co.dir.join("issuer.json"))
                    .ok()
                    .and_then(|s| serde_json::from_str::<IssuerCredential>(&s).ok())
                {
                    if next.cert_pem != co.issuer().cert_pem {
                        *co.issuer.write().unwrap_or_else(|e| e.into_inner()) = next;
                        tracing::info!("issuer reloaded");
                    }
                }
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
    while let Some(inc) = ep.accept().await {
        let co = co.clone();
        tokio::spawn(async move {
            if let Ok(conn) = inc.await {
                serve_conn(co, conn).await;
            }
        });
    }
}
