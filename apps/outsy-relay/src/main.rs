//! outsy-relay: forwards opaque UDP between nodes that cannot reach each other
//! directly. It authenticates nodes (to allocate and to look up ports) but
//! never sees or alters peer traffic: the peers run their own end-to-end
//! QUIC handshake through it, so strict key agreement and node authentication
//! hold exactly as on a direct path.
//!
//! Model: a node allocates a relay port over an authenticated QUIC connection.
//! A remote peer sends QUIC packets to that port; the relay gives each remote a
//! private socket and forwards to the node's address (as the relay saw it on the
//! allocation connection), so replies return to the right remote.

use clap::Parser;
use outsy_model::Code;
use outsy_node::ctlproto::{RelayReq, RelayResp};
use outsy_policy::{wall_secs, Compiled};
use outsy_transport::{ctl, peer_node_id, quinn, tls_pair, Identity, Tuning};
use outsy_trust::{SignedPolicy, TrustBundle};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

#[derive(Parser)]
#[command(
    name = "outsy-relay",
    version,
    about = "Outsy relay: opaque datagram forwarding for nodes without a direct path"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:7445")]
    listen: SocketAddr,
    /// trust.json of the tenant.
    #[arg(long)]
    trust: PathBuf,
    /// Relay certificate chain and key (see `outsy service issue`).
    #[arg(long)]
    cert: PathBuf,
    #[arg(long)]
    key: PathBuf,
    /// Signed policy file used to decide which nodes may use the relay. It is re-read every few seconds;
    /// point it at the coordinator's current.json, which includes devices enrolled by invite.
    #[arg(long)]
    policy: PathBuf,
    /// Remote peers one allocation may serve at once.
    #[arg(long, default_value_t = 32)]
    max_clients: usize,
    /// Allocations the relay holds at once.
    #[arg(long, default_value_t = 1024)]
    max_allocations: usize,
    /// Forwarding budget per allocation in Mbit/s; excess datagrams are dropped.
    #[arg(long, default_value_t = 200)]
    rate_mbps: u64,
    /// Idle seconds before a remote peer's forwarding socket is released.
    #[arg(long, default_value_t = 120)]
    idle_secs: u64,
}

struct Client {
    sock: Arc<UdpSocket>,
    last: Instant,
    reply: tokio::task::AbortHandle,
}

/// The reply task owns the socket: without this, a removed client would keep
/// both alive forever.
impl Drop for Client {
    fn drop(&mut self) {
        self.reply.abort();
    }
}

/// Per-allocation bytes-per-second limit, counting both directions.
#[derive(Clone)]
struct Budget {
    window: Arc<Mutex<(Instant, u64)>>,
    limit: u64,
}

impl Budget {
    fn new(mbps: u64) -> Self {
        Self {
            window: Arc::new(Mutex::new((Instant::now(), 0))),
            limit: mbps.saturating_mul(125_000),
        }
    }

    fn take(&self, bytes: usize) -> bool {
        let mut w = self.window.lock().unwrap_or_else(|e| e.into_inner());
        if w.0.elapsed() >= Duration::from_secs(1) {
            *w = (Instant::now(), 0);
        }
        w.1 = w.1.saturating_add(bytes as u64);
        w.1 <= self.limit
    }
}

/// Members allowed to reach one allocation at a time, and sockets each may hold.
const MAX_EXPECTED: usize = 256;
const MAX_CLIENTS_PER_ADDRESS: usize = 4;

struct Alloc {
    node: String,
    conn: quinn::Connection,
    public: Arc<UdpSocket>,
    clients: Mutex<HashMap<SocketAddr, Client>>,
    /// Source addresses of authenticated members that looked this node up;
    /// the public port ignores everyone else.
    expected: Mutex<HashMap<IpAddr, Instant>>,
    budget: Budget,
    forwarded: AtomicU64,
    dropped: AtomicU64,
}

struct Relay {
    args: Args,
    allocs: Mutex<HashMap<String, Arc<Alloc>>>,
    policy: RwLock<Option<Arc<Compiled>>>,
    bundle: TrustBundle,
}

impl Relay {
    fn is_member(&self, id: &str) -> bool {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|c| c.is_member(id))
            .unwrap_or(false)
    }

    fn reload(&self) {
        let Ok(text) = std::fs::read_to_string(&self.args.policy) else {
            return;
        };
        let Ok(sp) = serde_json::from_str::<SignedPolicy>(&text) else {
            return;
        };
        match Compiled::accept(&sp, &self.bundle, None, wall_secs()) {
            Ok(c) => *self.policy.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(c)),
            Err(e) => {
                // An expired or invalid policy admits nobody: fail closed.
                tracing::warn!("policy unusable: {e}");
                *self.policy.write().unwrap_or_else(|e| e.into_inner()) = None;
            }
        }
    }
}

fn resp_err(code: Code, m: &str) -> RelayResp {
    RelayResp::Err {
        code,
        message: m.into(),
    }
}

async fn allocate(r: &Arc<Relay>, node: &str, conn: &quinn::Connection) -> RelayResp {
    {
        let a = r.allocs.lock().unwrap_or_else(|e| e.into_inner());
        if a.len() >= r.args.max_allocations && !a.contains_key(node) {
            return resp_err(Code::Unsupported, "relay is full");
        }
    }
    let ip = r.args.listen.ip();
    let public = match UdpSocket::bind(SocketAddr::new(ip, 0)).await {
        Ok(s) => Arc::new(s),
        Err(e) => return resp_err(Code::Unsupported, &format!("no port available: {e}")),
    };
    let port = public.local_addr().map(|a| a.port()).unwrap_or(0);
    let al = Arc::new(Alloc {
        node: node.to_string(),
        conn: conn.clone(),
        public,
        clients: Mutex::new(HashMap::new()),
        expected: Mutex::new(HashMap::new()),
        budget: Budget::new(r.args.rate_mbps),
        forwarded: AtomicU64::new(0),
        dropped: AtomicU64::new(0),
    });
    if let Some(old) = r
        .allocs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(node.to_string(), al.clone())
    {
        old.conn.close(1u32.into(), b"replaced");
    }
    tokio::spawn(forward(r.clone(), al));
    tracing::info!(node, port, "allocation");
    RelayResp::Allocated { port }
}

/// Public side of one allocation: remote peer -> node.
async fn forward(r: Arc<Relay>, al: Arc<Alloc>) {
    let mut buf = vec![0u8; 2048];
    let sweeper = {
        let (r, al) = (r.clone(), al.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                let idle = Duration::from_secs(r.args.idle_secs);
                al.clients
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|_, c| c.last.elapsed() < idle);
            }
        })
    };
    loop {
        let (n, from) = tokio::select! {
            x = al.public.recv_from(&mut buf) => match x { Ok(v) => v, Err(_) => break },
            _ = al.conn.closed() => break,
        };
        // The node must still be a member: revocation ends relaying at once.
        if !r.is_member(&al.node) {
            al.conn.close(2u32.into(), b"revoked");
            break;
        }
        if !al.budget.take(n) {
            al.dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let target = al.conn.remote_address();
        let sock = {
            let mut cl = al.clients.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = cl.get_mut(&from) {
                c.last = Instant::now();
                Some(c.sock.clone())
            } else if cl.len() >= r.args.max_clients
                || !al
                    .expected
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&from.ip())
                || cl.keys().filter(|a| a.ip() == from.ip()).count() >= MAX_CLIENTS_PER_ADDRESS
            {
                None
            } else {
                match std_sock(r.args.listen.ip()).and_then(|s| UdpSocket::from_std(s).ok()) {
                    Some(s) => {
                        let s = Arc::new(s);
                        let (public, s2, budget) =
                            (al.public.clone(), s.clone(), al.budget.clone());
                        let reply = tokio::spawn(async move {
                            let mut b = vec![0u8; 2048];
                            while let Ok((n, _)) = s2.recv_from(&mut b).await {
                                if budget.take(n) {
                                    let _ = public.send_to(&b[..n], from).await;
                                }
                            }
                        })
                        .abort_handle();
                        cl.insert(
                            from,
                            Client {
                                sock: s.clone(),
                                last: Instant::now(),
                                reply,
                            },
                        );
                        Some(s)
                    }
                    None => None,
                }
            }
        };
        match sock {
            Some(s) => {
                let _ = s.send_to(&buf[..n], target).await;
                al.forwarded.fetch_add(1, Ordering::Relaxed);
            }
            None => {
                al.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    sweeper.abort();
    al.clients.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let mut a = r.allocs.lock().unwrap_or_else(|e| e.into_inner());
    if a.get(&al.node)
        .map(|x| Arc::ptr_eq(x, &al))
        .unwrap_or(false)
    {
        a.remove(&al.node);
    }
    tracing::info!(node = %al.node, forwarded = al.forwarded.load(Ordering::Relaxed), dropped = al.dropped.load(Ordering::Relaxed), "allocation closed");
}

fn std_sock(ip: IpAddr) -> Option<std::net::UdpSocket> {
    let s = std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).ok()?;
    s.set_nonblocking(true).ok()?;
    Some(s)
}

fn expect(al: &Alloc, from: IpAddr, keep: Duration) {
    let mut m = al.expected.lock().unwrap_or_else(|e| e.into_inner());
    if m.len() >= MAX_EXPECTED {
        m.retain(|_, seen| seen.elapsed() < keep);
    }
    if m.len() < MAX_EXPECTED || m.contains_key(&from) {
        m.insert(from, Instant::now());
    }
}

async fn serve_conn(r: Arc<Relay>, conn: quinn::Connection) {
    let Some(node) = peer_node_id(&conn) else {
        conn.close(3u32.into(), b"node certificate required");
        return;
    };
    // Re-check membership periodically so a revoked node's allocation goes away.
    let watch = {
        let (r, conn, node) = (r.clone(), conn.clone(), node.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if !r.is_member(&node) {
                    conn.close(2u32.into(), b"revoked");
                    return;
                }
            }
        })
    };
    while let Ok((mut tx, mut rx)) = conn.accept_bi().await {
        let (r, conn, node) = (r.clone(), conn.clone(), node.clone());
        tokio::spawn(async move {
            let req: RelayReq = match ctl::read_msg(&mut rx).await {
                Ok(q) => q,
                Err(_) => return,
            };
            let resp = match req {
                RelayReq::Allocate => allocate(&r, &node, &conn).await,
                RelayReq::Resolve { node: target } => {
                    let al = r
                        .allocs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&target)
                        .filter(|a| a.conn.close_reason().is_none())
                        .cloned();
                    let port = al.and_then(|al| {
                        expect(
                            &al,
                            conn.remote_address().ip(),
                            Duration::from_secs(r.args.idle_secs),
                        );
                        al.public.local_addr().ok().map(|a| a.port())
                    });
                    RelayResp::Port { port }
                }
            };
            let _ = ctl::write_msg(&mut tx, &resp).await;
            let _ = tx.finish();
        });
    }
    watch.abort();
}

fn die(m: String) -> ! {
    eprintln!("outsy-relay: {m}");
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
    let bundle: TrustBundle =
        serde_json::from_str(&rd(&a.trust)).unwrap_or_else(|e| die(format!("trust: {e}")));
    let mut served = rd(&a.cert);
    let (cert, key) = (a.cert.clone(), a.key.clone());
    let id = Identity::from_pem(&served, &rd(&a.key)).unwrap_or_else(|e| die(e.to_string()));
    let root = bundle.root_der().unwrap_or_else(|e| die(e.to_string()));
    let listen = a.listen;
    let relay = Arc::new(Relay {
        args: a,
        allocs: Mutex::new(HashMap::new()),
        policy: RwLock::new(None),
        bundle,
    });
    relay.reload();
    {
        let r = relay.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                r.reload();
            }
        });
    }
    let admit: outsy_transport::Admit = {
        let r = relay.clone();
        Arc::new(move |n: &str| {
            if r.is_member(n) {
                Ok(())
            } else {
                Err("not a member".into())
            }
        })
    };
    let tls = tls_pair(&root, &id, admit, &Tuning::default(), None)
        .unwrap_or_else(|e| die(e.to_string()));
    let ep = outsy_transport::endpoint(listen, Some(tls.server), None)
        .unwrap_or_else(|e| die(format!("bind {listen}: {e}")));
    tracing::info!(%listen, "relay up");
    {
        let (r, ep, root) = (relay.clone(), ep.clone(), root.clone());
        tokio::spawn(async move {
            let every = std::env::var("OUTSY_CERT_CHECK_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(60u64)
                .max(1);
            let mut warned = Instant::now().checked_sub(Duration::from_secs(86_400));
            loop {
                tokio::time::sleep(Duration::from_secs(every)).await;
                let admit: outsy_transport::Admit = {
                    let r = r.clone();
                    Arc::new(move |n: &str| {
                        if r.is_member(n) {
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
                    Ok(true) => tracing::info!("relay certificate reloaded"),
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!("new certificate not usable, keeping the current one: {e}")
                    }
                }
                if warned
                    .map(|w| w.elapsed().as_secs() >= 86_400)
                    .unwrap_or(true)
                {
                    if let Ok(d) = outsy_trust::cert_days_left(&served) {
                        if d < 30 {
                            tracing::warn!("relay certificate expires in {d} days: issue a new one with `outsy service issue`");
                            warned = Some(Instant::now());
                        }
                    }
                }
            }
        });
    }
    while let Some(inc) = ep.accept().await {
        let r = relay.clone();
        tokio::spawn(async move {
            if let Ok(conn) = inc.await {
                serve_conn(r, conn).await;
            }
        });
    }
}
