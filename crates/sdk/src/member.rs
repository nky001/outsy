//! A member of a network, from its state directory.
//!
//! [`Member`] is [`Node`] plus everything an application otherwise has to write
//! around it: joining with a token, following the signed policy as the
//! coordinator pushes it, cutting sessions the moment a peer is revoked,
//! renewing the device certificate and finding the coordinator again after it
//! moves. The state directory has the daemon's layout.
//!
//! ```no_run
//! # use outsy_sdk::*;
//! # async fn demo(token: &str) -> Result<(), Box<dyn std::error::Error>> {
//! Member::join("state".as_ref(), token).await?;
//! let member = Member::open("state".as_ref(), MemberConfig::default()).await?;
//! let (session, route) = member.connect("desk").await?;
//! let mut events = member.events();
//! while let Ok(event) = events.recv().await {
//!     println!("{event:?}");
//! }
//! # Ok(()) }
//! ```

use crate::{Authorizer, Class, Config, FlowSpec, Incoming, Node, PolicyAuthorizer, Session};
use outsy_model::{
    CheckResult, Code, TrialCheck, TrialReport, ALPN_CONTROL, ALPN_RELAY, HOST_CHECK,
};
use outsy_node::ctlproto::{CtlReq, CtlResp, RelayReq, RelayResp};
use outsy_node::state::{clock_note, write_atomic};
use outsy_node::Store;
use outsy_policy::{wall_secs, Compiled, TrialStatus};
use outsy_transport::{ctl, enroll_client, quinn, service_client, Identity, Tuning};
use outsy_trust::{DeviceKey, InviteSecret, JoinToken};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::broadcast;

const CONTROL_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
/// How long direct addresses get before the relay is tried.
const DIRECT_PATIENCE: Duration = Duration::from_millis(2_500);

#[derive(Debug, thiserror::Error)]
pub enum MemberError {
    #[error("state: {0}")]
    State(String),
    #[error("coordinator: {0}")]
    Coordinator(String),
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    Node(#[from] crate::Error),
}

fn state(e: impl std::fmt::Display) -> MemberError {
    MemberError::State(e.to_string())
}

fn coordinator(e: impl std::fmt::Display) -> MemberError {
    MemberError::Coordinator(e.to_string())
}

/// Something that happened to this member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A newer signed policy is in force. Names of members added and removed.
    PolicyChanged {
        generation: u64,
        added: Vec<String>,
        removed: Vec<String>,
    },
    /// The device certificate was replaced; unix seconds of its expiry.
    IdentityRenewed { not_after: u64 },
    /// This device is no longer a member.
    Revoked,
    /// The coordinator cannot be followed just now.
    ControlLost { reason: String },
}

/// What peers may open on this member.
pub enum Offer {
    Nothing,
    /// The services the signed policy lists for this site, with its grants.
    Site(String),
    /// The application decides.
    Custom(Arc<dyn Authorizer>),
}

/// An `outsy-relay` to fall back on.
#[derive(Clone, Debug)]
pub struct RelayAt {
    /// `host:port` of its UDP (QUIC) service.
    pub address: String,
    /// TLS name of its certificate.
    pub server_name: String,
    /// `host:port` of its `--tcp` service, for networks that drop UDP.
    pub tcp: Option<String>,
}

impl RelayAt {
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            server_name: "relay.outsy.internal".into(),
            tcp: None,
        }
    }
}

/// One stream a member opened to a service this node serves.
pub struct Request {
    /// Node id of the caller, proven by its certificate.
    pub peer: String,
    /// The caller's name in the signed policy.
    pub name: Option<String>,
    pub incoming: Incoming,
}

type Handler = Arc<dyn Fn(Request) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
type Handlers = Arc<RwLock<HashMap<String, Handler>>>;

/// With no [`Offer`] of its own, a member admits what it serves.
struct Served(Handlers);

impl Authorizer for Served {
    fn allow(&self, _peer: &str, service: &str) -> bool {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(service)
    }
}

/// A stream to a peer's service. The session stays open while this is held.
pub struct ServiceStream {
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
    pub route: Route,
    pub session: Arc<Session>,
}

/// How a session reached its peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// An address the peer listens on.
    Direct,
    /// Through both sides' NATs, at the address the coordinator saw.
    Punched,
    Relayed,
    Tcp,
}

pub struct MemberConfig {
    pub listen: SocketAddr,
    pub relay: Option<RelayAt>,
    pub offer: Offer,
    /// Serve [`Member::metrics`] over HTTP here. Off by default; keep it on
    /// loopback, there is no authentication.
    pub metrics: Option<SocketAddr>,
    /// Renew the certificate when fewer than this many days are left.
    pub renew_before_days: i64,
    /// How often to look at the certificate.
    pub check_every: Duration,
}

impl Default for MemberConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 0)),
            offer: Offer::Nothing,
            relay: None,
            metrics: None,
            renew_before_days: 30,
            check_every: Duration::from_secs(60),
        }
    }
}

/// Where the coordinator was when this device joined. The signed policy's own
/// list, when it has one, is tried first.
#[derive(Serialize, Deserialize)]
struct ControlFile {
    addresses: Vec<String>,
    server_name: String,
}

struct Shared {
    store: Store,
    root: Vec<u8>,
    node_id: String,
    control: ControlFile,
    policy: RwLock<Arc<Compiled>>,
    site: Option<PolicyAuthorizer>,
    events: broadcast::Sender<Event>,
    relay: Option<RelayAt>,
    /// Sessions opened by [`Member::connect`], by route.
    routes: [AtomicU64; 4],
    handlers: Handlers,
    /// Sessions [`Member::stream`] reuses, by node id.
    sessions: tokio::sync::Mutex<HashMap<String, (Arc<Session>, Route)>>,
    serving: AtomicBool,
    /// Set while the policy requires ML-DSA device authentication.
    pq_required: Arc<AtomicBool>,
    /// The trial whose connections were last tried.
    checked: Mutex<String>,
}

impl Shared {
    /// This member's identity, checking peers' ML-DSA keys when the network has one.
    fn identity(&self) -> Result<Identity, MemberError> {
        let (key_pem, chain_pem, _) = self.store.identity().map_err(state)?;
        let identity = Identity::from_pem(&chain_pem, &key_pem).map_err(state)?;
        Ok(identity.with_pq_trust(self.pq_trust()))
    }

    fn pq_trust(&self) -> Option<outsy_transport::PqTrust> {
        let bundle = self.store.trust().ok()?;
        outsy_transport::PqTrust::from_hex(bundle.pq_signer.as_deref()?, self.pq_required.clone())
    }

    fn hybrid_network(&self) -> bool {
        self.store.trust().is_ok_and(|b| b.pq_signer.is_some())
    }

    fn policy(&self) -> Arc<Compiled> {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn lost(&self, reason: impl Into<String>) {
        let _ = self.events.send(Event::ControlLost {
            reason: reason.into(),
        });
    }
}

pub struct Member {
    node: Arc<Node>,
    shared: Arc<Shared>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Drop for Member {
    fn drop(&mut self) {
        for t in self.tasks.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            t.abort();
        }
        self.node.close();
    }
}

/// How long a trial's connections are retried.
const CHECK_SECS: u64 = 20;

fn id_of(shared: &Shared, peer: &str) -> Result<String, MemberError> {
    shared
        .policy()
        .nodes
        .values()
        .find(|n| n.id == peer || n.name == peer)
        .map(|n| n.id.clone())
        .ok_or_else(|| MemberError::Refused(format!("no member '{peer}'")))
}

async fn route_to(
    node: &Arc<Node>,
    shared: &Arc<Shared>,
    peer: &str,
) -> Result<(Session, Route), MemberError> {
    let id = id_of(shared, peer)?;
    let mut tried = Vec::new();
    match find(node, shared, &id).await {
        Ok(candidates) => {
            // The last is the address the coordinator saw.
            let seen = candidates.len().saturating_sub(1);
            let mut attempts = tokio::task::JoinSet::new();
            for (i, addr) in candidates.into_iter().enumerate() {
                let (node, id) = (node.clone(), id.clone());
                attempts.spawn(async move { (i, addr, node.connect(addr, &id).await) });
            }
            let deadline = tokio::time::Instant::now() + DIRECT_PATIENCE;
            while let Ok(Some(done)) = tokio::time::timeout_at(deadline, attempts.join_next()).await
            {
                match done {
                    Ok((i, _, Ok(session))) => {
                        // One candidate only: it listens on the address seen.
                        let route = if i < seen || seen == 0 {
                            Route::Direct
                        } else {
                            Route::Punched
                        };
                        return Ok((session, route));
                    }
                    Ok((_, addr, Err(e))) => tried.push(format!("{addr}: {e}")),
                    Err(e) => tried.push(e.to_string()),
                }
            }
            tried.push("no direct answer".into());
        }
        Err(e) => tried.push(e.to_string()),
    }
    let Some(relay) = shared.relay.clone() else {
        return Err(MemberError::Refused(format!(
            "cannot reach {peer} and no relay is configured ({})",
            tried.join("; ")
        )));
    };
    match through_relay(node, shared, &relay, &id).await {
        Ok(s) => return Ok((s, Route::Relayed)),
        Err(e) => tried.push(format!("relay: {e}")),
    }
    if let Some(tcp) = &relay.tcp {
        match over_tcp(node, tcp, &id).await {
            Ok(s) => return Ok((s, Route::Tcp)),
            Err(e) => tried.push(format!("tcp: {e}")),
        }
    }
    Err(MemberError::Refused(format!(
        "cannot reach {peer}: {}",
        tried.join("; ")
    )))
}

async fn through_relay(
    node: &Node,
    shared: &Shared,
    relay: &RelayAt,
    id: &str,
) -> Result<Session, MemberError> {
    let conn = relay_connection(node, shared, relay).await?;
    let reply: RelayResp = ctl::call(&conn, &RelayReq::Resolve { node: id.into() })
        .await
        .map_err(coordinator)?;
    let port = match reply {
        RelayResp::Port { port: Some(p) } => p,
        _ => return Err(MemberError::Refused("the peer is not on the relay".into())),
    };
    let via = SocketAddr::new(conn.remote_address().ip(), port);
    let session = tokio::time::timeout(CONTROL_TIMEOUT, node.connect(via, id))
        .await
        .map_err(|_| coordinator("timed out"))??;
    conn.close(0u32.into(), b"done");
    Ok(session)
}

async fn over_tcp(node: &Node, server: &str, id: &str) -> Result<Session, MemberError> {
    let server = server.to_string();
    let addr = resolve(std::iter::once(&server))
        .await
        .first()
        .copied()
        .ok_or_else(|| coordinator("cannot resolve the relay"))?;
    let (local, carrier) = tokio::time::timeout(CONTROL_TIMEOUT, crate::tcp::dial_node(addr, id))
        .await
        .map_err(|_| coordinator("timed out"))?
        .map_err(coordinator)?;
    match node.connect(local, id).await {
        Ok(session) => {
            let conn = session.connection().clone();
            tokio::spawn(async move {
                conn.closed().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                carrier.abort();
            });
            Ok(session)
        }
        Err(e) => {
            carrier.abort();
            Err(e.into())
        }
    }
}

async fn resolve(addresses: impl Iterator<Item = &String>) -> Vec<SocketAddr> {
    let mut out = vec![];
    for a in addresses {
        if let Ok(found) = tokio::net::lookup_host(a.as_str()).await {
            out.extend(found);
        }
    }
    out.dedup();
    out
}

/// Connect to the first coordinator address that answers.
async fn dial(
    ep: &quinn::Endpoint,
    cfg: &quinn::ClientConfig,
    addresses: &[SocketAddr],
    server_name: &str,
) -> Result<quinn::Connection, MemberError> {
    let mut last = "no coordinator address".to_string();
    for addr in addresses {
        let attempt = match ep.connect_with(cfg.clone(), *addr, server_name) {
            Ok(c) => c,
            Err(e) => {
                last = format!("{addr}: {e}");
                continue;
            }
        };
        match tokio::time::timeout(CONTROL_TIMEOUT, attempt).await {
            Ok(Ok(c)) => return Ok(c),
            Ok(Err(e)) => last = format!("{addr}: {e}"),
            Err(_) => last = format!("{addr}: timed out"),
        }
    }
    Err(MemberError::Coordinator(last))
}

impl Node {
    /// Open a joined state directory with default settings: the same as
    /// [`Member::open`].
    pub async fn open(dir: &Path) -> Result<Member, MemberError> {
        Member::open(dir, MemberConfig::default()).await
    }
}

impl Member {
    /// Enroll with a join token and write the identity into `dir`. The token is
    /// checked, and the coordinator authenticated, before anything is sent.
    pub async fn join(dir: &Path, token: &str) -> Result<String, MemberError> {
        Self::join_with_key(dir, token, None).await
    }

    /// `join`, with the device key made inside the TPM at `device` (for
    /// example `/dev/tpmrm0`). A copy of `dir` is then of no use without that
    /// TPM.
    pub async fn join_tpm(dir: &Path, token: &str, device: &str) -> Result<String, MemberError> {
        Self::join_with_key(dir, token, Some(device)).await
    }

    async fn join_with_key(
        dir: &Path,
        token: &str,
        tpm: Option<&str>,
    ) -> Result<String, MemberError> {
        let t = JoinToken::parse(token, wall_secs())
            .map_err(|e| MemberError::Refused(e.to_string()))?;
        let store = Store::new(dir);
        if store.identity().is_ok() {
            return Err(MemberError::State("this directory already has one".into()));
        }
        let invite = InviteSecret::parse(&t.invite).map_err(state)?;
        let key = match tpm {
            Some(device) => DeviceKey::generate_tpm(device),
            None => DeviceKey::generate(),
        }
        .map_err(state)?;
        let node_id = key.node_id();
        // On a hybrid network the device gets an ML-DSA key as well.
        let (key_pem, csr_pem, pq) =
            outsy_trust::hybrid::request(&key.to_pem(), t.trust.pq_signer.is_some())
                .map_err(state)?;
        let request = CtlReq::Enroll {
            invite: invite.id.clone(),
            csr_pem,
            proof: invite.prove(&t.trust.tenant, &node_id),
            pq,
        };
        let root = t.trust.root_der().map_err(state)?;
        let pq_trust =
            t.trust.pq_signer.as_deref().and_then(|k| {
                outsy_transport::PqTrust::from_hex(k, Arc::new(AtomicBool::new(false)))
            });
        let cfg = outsy_transport::enroll_client_pq(&root, pq_trust, &Tuning::default())
            .map_err(coordinator)?;
        let addresses = resolve(t.control.iter()).await;
        let v6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
        let bind: SocketAddr = if v6 {
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let ep = outsy_transport::endpoint(bind, None, None).map_err(coordinator)?;
        let conn = dial(&ep, &cfg, &addresses, &t.server_name).await?;
        let reply: CtlResp = ctl::call(&conn, &request).await.map_err(coordinator)?;
        conn.close(0u32.into(), b"done");
        let (chain_pem, signed, now) = match reply {
            CtlResp::Enrolled {
                chain_pem,
                signed,
                now,
            } => (chain_pem, signed, now),
            CtlResp::Err { code, message } => {
                return Err(MemberError::Refused(format!("{code}: {message}")))
            }
            _ => return Err(MemberError::Coordinator("unexpected answer".into())),
        };
        let leaf = outsy_trust::pem_to_der(&chain_pem).map_err(state)?;
        if outsy_trust::node_id_from_cert(&leaf).ok().as_deref() != Some(node_id.as_str()) {
            return Err(MemberError::Refused(
                "the coordinator returned a certificate for a different key".into(),
            ));
        }
        store.save_trust(&t.trust).map_err(state)?;
        store
            .save_identity(&key_pem, &chain_pem, &node_id)
            .map_err(state)?;
        store
            .accept_policy(&signed)
            .map_err(|e| match clock_note(now) {
                Some(n) => MemberError::State(format!("{e} ({n})")),
                None => state(e),
            })?;
        let control = ControlFile {
            addresses: t.control,
            server_name: t.server_name,
        };
        write_atomic(
            &dir.join("control.json"),
            serde_json::to_string_pretty(&control)
                .map_err(state)?
                .as_bytes(),
            false,
        )
        .map_err(state)?;
        Ok(node_id)
    }

    /// Open a joined state directory and start following the coordinator.
    pub async fn open(dir: &Path, cfg: MemberConfig) -> Result<Member, MemberError> {
        let store = Store::new(dir);
        let bundle = store.trust().map_err(state)?;
        let (key_pem, chain_pem, node_id) = store.identity().map_err(state)?;
        let compiled = Arc::new(store.load_policy().map_err(state)?);
        let control: ControlFile = std::fs::read_to_string(dir.join("control.json"))
            .map_err(|e| state(format!("control.json: {e}")))
            .and_then(|s| serde_json::from_str(&s).map_err(state))?;
        let root = bundle.root_der().map_err(state)?;
        let pq_required = Arc::new(AtomicBool::new(
            compiled.policy.min_profile.requires_pq_auth(),
        ));
        let identity = Identity::from_pem(&chain_pem, &key_pem)
            .map_err(state)?
            .with_pq_trust(
                bundle
                    .pq_signer
                    .as_deref()
                    .and_then(|k| outsy_transport::PqTrust::from_hex(k, pq_required.clone())),
            );
        let handlers = Handlers::default();
        let (site, authorizer): (Option<PolicyAuthorizer>, Arc<dyn Authorizer>) = match cfg.offer {
            Offer::Nothing => (None, Arc::new(Served(handlers.clone()))),
            Offer::Custom(a) => (None, a),
            Offer::Site(name) => {
                let signed = store
                    .load_signed()
                    .ok_or_else(|| state("no signed policy"))?;
                let site = compiled
                    .policy
                    .site_by_name(&name)
                    .map_or(name, |s| s.id.clone());
                let a = PolicyAuthorizer::new(site, bundle.clone(), &signed, wall_secs())
                    .map_err(state)?;
                (Some(a.clone()), Arc::new(a))
            }
        };
        let shared = Arc::new(Shared {
            store,
            root: root.clone(),
            node_id,
            control,
            policy: RwLock::new(compiled),
            site,
            events: broadcast::Sender::new(64),
            relay: cfg.relay,
            routes: Default::default(),
            handlers,
            sessions: Default::default(),
            serving: AtomicBool::new(false),
            pq_required,
            checked: Default::default(),
        });
        let admit: outsy_transport::Admit = {
            let shared = shared.clone();
            Arc::new(move |id: &str| {
                let c = shared.policy();
                // A policy past its lease admits nobody.
                if wall_secs() <= c.policy.expires_at && c.is_member(id) {
                    Ok(())
                } else {
                    Err("not a member of a current policy".into())
                }
            })
        };
        let node = Arc::new(Node::bind(
            cfg.listen,
            Config::new(identity, root, admit, authorizer),
        )?);
        let mut tasks = vec![
            tokio::spawn(follow_loop(node.clone(), shared.clone())),
            tokio::spawn(clock_loop(node.clone(), shared.clone())),
            tokio::spawn(renew_loop(
                node.clone(),
                shared.clone(),
                cfg.renew_before_days,
                cfg.check_every.max(Duration::from_secs(1)),
            )),
        ];
        if shared.relay.is_some() {
            tasks.push(tokio::spawn(relay_loop(node.clone(), shared.clone())));
        }
        if let Some(addr) = cfg.metrics {
            let listener = tokio::net::TcpListener::bind(addr).await.map_err(state)?;
            let (node, shared) = (node.clone(), shared.clone());
            tasks.push(tokio::spawn(outsy_transport::metrics::serve(
                listener,
                Arc::new(move || render_metrics(&node, &shared)),
            )));
        }
        check_trial(&node, &shared, &shared.policy());
        Ok(Member {
            node,
            shared,
            tasks: Mutex::new(tasks),
        })
    }

    pub fn node_id(&self) -> &str {
        &self.shared.node_id
    }

    pub fn local_addr(&self) -> Result<SocketAddr, MemberError> {
        Ok(self.node.local_addr()?)
    }

    /// The verified policy in force.
    pub fn policy(&self) -> Arc<Compiled> {
        self.shared.policy()
    }

    pub fn events(&self) -> broadcast::Receiver<Event> {
        self.shared.events.subscribe()
    }

    fn id_of(&self, peer: &str) -> Result<String, MemberError> {
        id_of(&self.shared, peer)
    }

    /// Connect to a member by name or node id at a known address.
    pub async fn connect_to(&self, peer: &str, addr: SocketAddr) -> Result<Session, MemberError> {
        Ok(self.node.connect(addr, &self.id_of(peer)?).await?)
    }

    /// Connect to a member wherever it is: its own addresses, then through
    /// both NATs, then the relay, then TCP.
    pub async fn connect(&self, peer: &str) -> Result<(Session, Route), MemberError> {
        let (session, route) = route_to(&self.node, &self.shared, peer).await?;
        self.shared.routes[route as usize].fetch_add(1, Ordering::Relaxed);
        Ok((session, route))
    }

    /// Open a stream to `service` on a member, connecting to it if there is no
    /// session yet.
    pub async fn stream(&self, peer: &str, service: &str) -> Result<ServiceStream, MemberError> {
        let id = self.id_of(peer)?;
        let mut sessions = self.shared.sessions.lock().await;
        let live = sessions
            .get(&id)
            .filter(|(s, _)| s.connection().close_reason().is_none())
            .cloned();
        let (session, route) = match live {
            Some(found) => found,
            None => {
                let (session, route) = self.connect(&id).await?;
                let session = Arc::new(session);
                sessions.insert(id, (session.clone(), route));
                (session, route)
            }
        };
        drop(sessions);
        let (send, recv) = session
            .open_stream(service, Class::Interactive)
            .await
            .map_err(|e| MemberError::Refused(e.to_string()))?;
        Ok(ServiceStream {
            send,
            recv,
            route,
            session,
        })
    }

    /// Run `handler` for every stream a member opens to `service`. Without an
    /// [`Offer`], any member of the current policy may call it; check
    /// [`Request::peer`] to narrow that. From the first call on, incoming
    /// sessions are handled here and [`Member::accept`] yields nothing.
    pub fn serve<F, Fut>(&self, service: impl Into<String>, handler: F)
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler: Handler = Arc::new(move |r| Box::pin(handler(r)));
        self.shared
            .handlers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(service.into(), handler);
        if !self.shared.serving.swap(true, Ordering::SeqCst) {
            let task = tokio::spawn(dispatch(self.node.clone(), self.shared.clone()));
            self.tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(task);
        }
    }

    /// Peers, round trips, bytes, routes used, policy and certificate life in
    /// the Prometheus text format.
    pub fn metrics(&self) -> String {
        render_metrics(&self.node, &self.shared)
    }

    pub async fn accept(&self) -> Option<Session> {
        self.node.accept().await
    }
}

async fn control_access(
    shared: &Shared,
) -> Result<(quinn::ClientConfig, Vec<SocketAddr>), MemberError> {
    let identity = shared.identity()?;
    let cfg = service_client(
        &shared.root,
        Some(&identity),
        ALPN_CONTROL,
        &Tuning::default(),
    )
    .map_err(coordinator)?;
    let listed = shared.policy().policy.control.clone();
    let addresses = resolve(listed.iter().chain(&shared.control.addresses)).await;
    Ok((cfg, addresses))
}

async fn control_connection(
    node: &Node,
    shared: &Shared,
) -> Result<quinn::Connection, MemberError> {
    let (cfg, addresses) = control_access(shared).await?;
    dial(
        node.endpoint(),
        &cfg,
        &addresses,
        &shared.control.server_name,
    )
    .await
}

fn render_metrics(node: &Node, shared: &Shared) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let peers = node.peer_stats();
    let _ = writeln!(out, "outsy_peers_online {}", peers.len());
    for (peer, rtt, tx, rx) in peers {
        let _ = writeln!(
            out,
            "outsy_peer_rtt_seconds{{peer=\"{peer}\"}} {}",
            rtt.as_secs_f64()
        );
        let _ = writeln!(
            out,
            "outsy_peer_bytes{{peer=\"{peer}\",direction=\"tx\"}} {tx}"
        );
        let _ = writeln!(
            out,
            "outsy_peer_bytes{{peer=\"{peer}\",direction=\"rx\"}} {rx}"
        );
    }
    for (i, route) in ["direct", "punched", "relayed", "tcp"].iter().enumerate() {
        let n = shared.routes[i].load(Ordering::Relaxed);
        let _ = writeln!(out, "outsy_connects_total{{route=\"{route}\"}} {n}");
    }
    let policy = shared.policy();
    let _ = writeln!(out, "outsy_policy_generation {}", policy.policy.generation);
    let _ = writeln!(
        out,
        "outsy_lease_seconds {}",
        policy.policy.expires_at.saturating_sub(wall_secs())
    );
    if let Ok((_, chain, _)) = shared.store.identity() {
        if let Ok(days) = outsy_trust::cert_days_left(&chain) {
            let _ = writeln!(out, "outsy_cert_days_left {days}");
        }
    }
    out
}

async fn dispatch(node: Arc<Node>, shared: Arc<Shared>) {
    while let Some(session) = node.accept().await {
        let shared = shared.clone();
        tokio::spawn(async move {
            let peer = session.peer().to_string();
            while let Some(incoming) = session.accept_stream().await {
                let handler = shared
                    .handlers
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&incoming.service)
                    .cloned();
                let Some(handler) = handler else { continue };
                let name = shared.policy().nodes.get(&peer).map(|n| n.name.clone());
                tokio::spawn(handler(Request {
                    peer: peer.clone(),
                    name,
                    incoming,
                }));
            }
        });
    }
}

/// Send a few packets toward `to`, so this side's NAT and firewall let the
/// answer in. The name matches no certificate: nothing is ever established.
fn punch(node: &Node, shared: &Shared, to: SocketAddr) {
    let Ok(cfg) = enroll_client(&shared.root, &Tuning::default()) else {
        return;
    };
    if let Ok(attempt) = node.endpoint().connect_with(cfg, to, "punch.invalid") {
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(1), attempt).await;
        });
    }
}

/// Ask each coordinator in turn: a member is known to the one it watches.
async fn find(node: &Node, shared: &Shared, peer: &str) -> Result<Vec<SocketAddr>, MemberError> {
    let (cfg, addresses) = control_access(shared).await?;
    let mut outcome = Err(coordinator("no coordinator address"));
    for addr in addresses {
        let server_name = &shared.control.server_name;
        let conn = match dial(node.endpoint(), &cfg, &[addr], server_name).await {
            Ok(c) => c,
            Err(e) => {
                outcome = outcome.or(Err(e));
                continue;
            }
        };
        let reply: Result<CtlResp, _> = ctl::call(&conn, &CtlReq::Find { peer: peer.into() }).await;
        conn.close(0u32.into(), b"done");
        match reply {
            Ok(CtlResp::Found { candidates }) if !candidates.is_empty() => {
                return Ok(candidates.iter().filter_map(|c| c.parse().ok()).collect());
            }
            Ok(CtlResp::Found { .. }) => outcome = Ok(vec![]),
            Ok(CtlResp::Err { code, message }) => {
                return Err(MemberError::Refused(format!("{code}: {message}")))
            }
            Ok(_) => return Err(coordinator("unexpected answer")),
            Err(e) => outcome = outcome.or(Err(coordinator(e))),
        }
    }
    outcome
}

/// The address other machines on the same network would use.
fn local_candidate(node: &Node, toward: SocketAddr) -> Option<String> {
    let bound = node.local_addr().ok()?;
    if !bound.ip().is_unspecified() {
        return Some(bound.to_string());
    }
    // Connecting a UDP socket sends nothing; it only picks the source address.
    let probe = std::net::UdpSocket::bind(SocketAddr::new(bound.ip(), 0)).ok()?;
    probe.connect(toward).ok()?;
    Some(SocketAddr::new(probe.local_addr().ok()?.ip(), bound.port()).to_string())
}

async fn relay_connection(
    node: &Node,
    shared: &Shared,
    relay: &RelayAt,
) -> Result<quinn::Connection, MemberError> {
    let identity = shared.identity()?;
    let cfg = service_client(
        &shared.root,
        Some(&identity),
        ALPN_RELAY,
        &Tuning::default(),
    )
    .map_err(coordinator)?;
    let addresses = resolve(std::iter::once(&relay.address)).await;
    dial(node.endpoint(), &cfg, &addresses, &relay.server_name).await
}

/// Hold a place on the relay, and open the way for each caller it announces.
async fn allocation(node: &Node, shared: &Shared, relay: &RelayAt) -> Result<(), MemberError> {
    let conn = relay_connection(node, shared, relay).await?;
    match ctl::call(&conn, &RelayReq::Allocate)
        .await
        .map_err(coordinator)?
    {
        RelayResp::Allocated { .. } => {}
        RelayResp::Err { message, .. } => return Err(MemberError::Refused(message)),
        _ => return Err(coordinator("unexpected answer")),
    }
    let (mut tx, mut rx) = conn.open_bi().await.map_err(coordinator)?;
    ctl::write_msg(&mut tx, &RelayReq::Listen)
        .await
        .map_err(coordinator)?;
    let _ = tx.finish();
    loop {
        if let RelayResp::Open { port } = ctl::read_msg(&mut rx).await.map_err(coordinator)? {
            let via = SocketAddr::new(conn.remote_address().ip(), port);
            punch(node, shared, via);
        }
    }
}

async fn relay_loop(node: Arc<Node>, shared: Arc<Shared>) {
    let Some(relay) = shared.relay.clone() else {
        return;
    };
    loop {
        if let Err(e) = allocation(&node, &shared, &relay).await {
            tracing::debug!("relay: {e}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Install a pushed policy and act on what it changed.
fn install(node: &Arc<Node>, shared: &Arc<Shared>, signed: &outsy_trust::SignedPolicy) {
    let before = shared.policy();
    let next = match shared.store.accept_policy(signed) {
        Ok(c) => Arc::new(c),
        Err(e) => return shared.lost(format!("policy refused: {e}")),
    };
    if let Some(site) = &shared.site {
        if let Err(e) = site.update(signed, wall_secs()) {
            tracing::warn!("service grants not updated: {e}");
        }
    }
    let on_trial = next.trial.is_some();
    switched(node, shared, before, next);
    if on_trial {
        tokio::spawn(confirm_held(node.clone(), shared.clone()));
    }
}

/// Tell the coordinator what is now held, so it can name the members a change
/// has not reached. Reconnecting says it again.
async fn confirm_held(node: Arc<Node>, shared: Arc<Shared>) {
    let Ok(conn) = control_connection(&node, &shared).await else {
        return;
    };
    let c = shared.policy();
    let signed = shared.store.load_signed();
    let request = CtlReq::Policy {
        have_generation: c.policy.generation,
        have_memberships: signed.as_ref().map_or(0, |s| s.memberships.len()),
        have_root: Some(c.root_generation),
        have_verdicts: signed.as_ref().map_or(0, |s| s.verdicts.len()),
        trials: true,
    };
    let _: Result<CtlResp, _> = ctl::call(&conn, &request).await;
    conn.close(0u32.into(), b"done");
}

/// Move to `next`, whether it arrived or came due.
fn switched(node: &Arc<Node>, shared: &Arc<Shared>, before: Arc<Compiled>, next: Arc<Compiled>) {
    *shared.policy.write().unwrap_or_else(|e| e.into_inner()) = next.clone();
    node.retain_peers(|id| next.is_member(id));
    let pq_required = next.policy.min_profile.requires_pq_auth();
    shared.pq_required.store(pq_required, Ordering::Relaxed);
    if pq_required {
        node.retain_hybrid_peers();
    }
    let names = |a: &Compiled, b: &Compiled| {
        let mut v: Vec<String> = a
            .nodes
            .values()
            .filter(|n| !b.is_member(&n.id))
            .map(|n| n.name.clone())
            .collect();
        v.sort();
        v
    };
    let (added, removed) = (names(&next, &before), names(&before, &next));
    if next.policy.generation != before.policy.generation
        || !added.is_empty()
        || !removed.is_empty()
    {
        let _ = shared.events.send(Event::PolicyChanged {
            generation: next.policy.generation,
            added,
            removed,
        });
    }
    if !next.is_member(&shared.node_id) {
        node.retain_peers(|_| false);
        let _ = shared.events.send(Event::Revoked);
    }
    if let Some(t) = &next.trial {
        if t.status == TrialStatus::Reverted {
            if let Err(e) = shared.store.mark_reverted(&t.subject) {
                tracing::warn!("could not record that the trial was given up: {e}");
            }
        }
    }
    check_trial(node, shared, &next);
}

/// Temporary grants and an unkept trial end on time, with or without news.
async fn clock_loop(node: Arc<Node>, shared: Arc<Shared>) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = shared.policy();
        let now = wall_secs();
        if before.next_deadline().is_none_or(|t| t > now) {
            continue;
        }
        let mut next = (*before).clone();
        if next.advance(now) {
            switched(&node, &shared, before, Arc::new(next));
        }
    }
}

/// Try the connections an open trial names this member for, once.
fn check_trial(node: &Arc<Node>, shared: &Arc<Shared>, c: &Arc<Compiled>) {
    let Some(t) = c
        .trial
        .as_ref()
        .filter(|t| t.status == TrialStatus::OnTrial)
    else {
        return;
    };
    {
        let mut done = shared.checked.lock().unwrap_or_else(|e| e.into_inner());
        if *done == t.subject {
            return;
        }
        done.clone_from(&t.subject);
    }
    // Leave the verdict time to travel.
    let left = t.confirm_by.saturating_sub(wall_secs()).saturating_sub(15);
    let window = Duration::from_secs(left.min(CHECK_SECS));
    let (node, shared) = (node.clone(), shared.clone());
    let (checks, subject) = (t.checks.clone(), t.subject.clone());
    tokio::spawn(async move { check_and_report(node, shared, subject, checks, window).await });
}

/// Try this member's share of `checks` and tell the coordinator.
async fn check_and_report(
    node: Arc<Node>,
    shared: Arc<Shared>,
    about: String,
    checks: Vec<TrialCheck>,
    window: Duration,
) {
    let deadline = tokio::time::Instant::now() + window;
    let mut running = tokio::task::JoinSet::new();
    for check in checks.iter().filter(|c| c.from == shared.node_id).cloned() {
        let (node, shared) = (node.clone(), shared.clone());
        running.spawn(async move {
            let mut detail = "ran out of time".to_string();
            let ok = tokio::time::timeout_at(deadline, async {
                loop {
                    match reach(&node, &shared, &check.service).await {
                        Ok(()) => return,
                        Err(e) => detail = e,
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            })
            .await
            .is_ok();
            if ok {
                detail.clear();
            }
            CheckResult {
                service: check.service,
                ok,
                detail,
            }
        });
    }
    let mut results = running.join_all().await;
    // A gateway has no host rules of its own here, but the trial still waits
    // to hear that it took the policy.
    if shared
        .policy()
        .policy
        .trial_hosts(&checks)
        .contains(shared.node_id.as_str())
    {
        results.push(CheckResult {
            service: HOST_CHECK.into(),
            ok: true,
            detail: String::new(),
        });
    }
    if results.is_empty() {
        return;
    }
    if let Err(e) = send_report(&node, &shared, about, results).await {
        shared.lost(format!("could not report on the trial: {e}"));
    }
}

/// A new session to the site's gateway, and a flow it accepts for the service.
async fn reach(node: &Arc<Node>, shared: &Arc<Shared>, service: &str) -> Result<(), String> {
    let c = shared.policy();
    let svc = c
        .policy
        .services
        .iter()
        .find(|s| s.id == service)
        .ok_or("no such service")?;
    let gateway = c
        .policy
        .gateway_of(&svc.site)
        .ok_or("the site has no gateway")?;
    let (session, _) = route_to(node, shared, &gateway.id)
        .await
        .map_err(|e| e.to_string())?;
    session
        .open_flow(FlowSpec::interactive(&svc.name))
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn send_report(
    node: &Node,
    shared: &Shared,
    about: String,
    checks: Vec<CheckResult>,
) -> Result<(), MemberError> {
    let (key_pem, _, _) = shared.store.identity().map_err(state)?;
    let report = DeviceKey::from_pem(&key_pem)
        .map_err(state)?
        .sign_report(&TrialReport {
            policy: about,
            checks,
        })
        .map_err(state)?;
    let conn = control_connection(node, shared).await?;
    let reply: CtlResp = ctl::call(&conn, &CtlReq::Report { report })
        .await
        .map_err(coordinator)?;
    conn.close(0u32.into(), b"done");
    match reply {
        CtlResp::Ok { .. } => Ok(()),
        CtlResp::Err { code, message } => Err(MemberError::Refused(format!("{code}: {message}"))),
        _ => Err(coordinator("unexpected answer")),
    }
}

async fn follow(node: &Arc<Node>, shared: &Arc<Shared>) -> Result<(), MemberError> {
    let conn = control_connection(node, shared).await?;
    let c = shared.policy();
    let request = CtlReq::Watch {
        have_root: c.root_generation,
        have_generation: c.policy.generation,
        have_memberships: shared
            .store
            .load_signed()
            .map_or(0, |s| s.memberships.len()),
        have_verdicts: shared.store.load_signed().map_or(0, |s| s.verdicts.len()),
        trials: true,
        candidates: local_candidate(node, conn.remote_address())
            .into_iter()
            .collect(),
    };
    let (mut tx, mut rx) = conn.open_bi().await.map_err(coordinator)?;
    ctl::write_msg(&mut tx, &request)
        .await
        .map_err(coordinator)?;
    let _ = tx.finish();
    loop {
        match ctl::read_msg(&mut rx).await.map_err(coordinator)? {
            CtlResp::Policy { signed, now } => {
                if let Some(signed) = signed {
                    install(node, shared, &signed);
                }
                if let Some(note) = clock_note(now) {
                    shared.lost(note);
                }
            }
            CtlResp::Punch { to } => {
                for addr in to.iter().filter_map(|a| a.parse().ok()) {
                    punch(node, shared, addr);
                }
            }
            CtlResp::Probe { ask } => {
                let bundle = shared.store.trust().map_err(state)?;
                if let Ok(checks) = ask.verify(&bundle, wall_secs()) {
                    tokio::spawn(check_and_report(
                        node.clone(),
                        shared.clone(),
                        ask.id(),
                        checks,
                        Duration::from_secs(CHECK_SECS),
                    ));
                }
            }
            CtlResp::Err { code, message } => {
                if code == Code::AuthFailed {
                    node.retain_peers(|_| false);
                    let _ = shared.events.send(Event::Revoked);
                }
                return Err(MemberError::Refused(format!("{code}: {message}")));
            }
            _ => return Err(MemberError::Coordinator("unexpected answer".into())),
        }
    }
}

async fn follow_loop(node: Arc<Node>, shared: Arc<Shared>) {
    let mut wait = Duration::from_millis(250);
    loop {
        let started = tokio::time::Instant::now();
        if let Err(e) = follow(&node, &shared).await {
            shared.lost(e.to_string());
            if matches!(e, MemberError::Refused(_)) {
                wait = MAX_BACKOFF;
            }
        }
        if started.elapsed() > Duration::from_secs(30) {
            wait = Duration::from_millis(250);
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(MAX_BACKOFF);
    }
}

async fn renew(node: &Node, shared: &Shared) -> Result<u64, MemberError> {
    let (key_pem, _, _) = shared.store.identity().map_err(state)?;
    // A member enrolled before the network went hybrid gets its ML-DSA key here.
    let (key_pem, csr_pem, pq) =
        outsy_trust::hybrid::request(&key_pem, shared.hybrid_network()).map_err(state)?;
    let conn = control_connection(node, shared).await?;
    let reply: CtlResp = ctl::call(&conn, &CtlReq::Renew { csr_pem, pq })
        .await
        .map_err(coordinator)?;
    conn.close(0u32.into(), b"done");
    let chain_pem = match reply {
        CtlResp::Renewed { chain_pem } => chain_pem,
        CtlResp::Err { code, message } => {
            return Err(MemberError::Refused(format!("{code}: {message}")))
        }
        _ => return Err(MemberError::Coordinator("unexpected answer".into())),
    };
    let leaf = outsy_trust::pem_to_der(&chain_pem).map_err(state)?;
    if outsy_trust::node_id_from_cert(&leaf).ok().as_deref() != Some(shared.node_id.as_str()) {
        return Err(MemberError::Refused(
            "the coordinator returned a certificate for a different device".into(),
        ));
    }
    let identity = Identity::from_pem(&chain_pem, &key_pem)
        .map_err(state)?
        .with_pq_trust(shared.pq_trust());
    shared
        .store
        .save_identity(&key_pem, &chain_pem, &shared.node_id)
        .map_err(state)?;
    node.replace_identity(&identity)?;
    outsy_trust::cert_not_after(&chain_pem).map_err(state)
}

async fn renew_loop(node: Arc<Node>, shared: Arc<Shared>, before_days: i64, every: Duration) {
    // A renewed certificate can still be inside a long window: not again soon.
    let mut not_before = tokio::time::Instant::now();
    loop {
        // Up to a tenth of jitter, so a fleet does not ask in step.
        let spread = u64::from(outsy_trust::random_bytes::<1>()[0]);
        tokio::time::sleep(every + every * spread as u32 / 2560).await;
        if tokio::time::Instant::now() < not_before {
            continue;
        }
        let due = shared
            .store
            .identity()
            .ok()
            .and_then(|(_, chain, _)| {
                let migrate =
                    shared.hybrid_network() && !outsy_trust::hybrid::chain_is_hybrid(&chain);
                Some(migrate || outsy_trust::cert_days_left(&chain).ok()? < before_days)
            })
            .unwrap_or(false);
        if !due {
            continue;
        }
        match renew(&node, &shared).await {
            Ok(not_after) => {
                not_before = tokio::time::Instant::now() + Duration::from_secs(12 * 3600);
                let _ = shared.events.send(Event::IdentityRenewed { not_after });
            }
            Err(e) => tracing::warn!("certificate renewal failed: {e}"),
        }
    }
}
