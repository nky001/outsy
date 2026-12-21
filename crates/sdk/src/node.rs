use crate::session::{Authorizer, Session};
use outsy_model::ALPN_APP;
use outsy_qos::Budget;
use outsy_transport::quinn;
use outsy_transport::{Admit, Identity, TransportError, Tuning};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::mpsc;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Transport(#[from] TransportError),
    #[error("could not connect: {0}")]
    Connect(String),
    #[error("the peer is not the node that was asked for")]
    WrongPeer,
}

/// Everything a node needs to take part: who it is, who it trusts, who may
/// connect, and what each peer may open.
pub struct Config {
    pub identity: Identity,
    /// The tenant root certificate, DER.
    pub root_der: Vec<u8>,
    /// Whether a peer may connect at all, checked in the handshake.
    pub admit: Admit,
    /// What a connected peer may open. There is no default: an embedded node
    /// must say what it offers.
    pub authorizer: Arc<dyn Authorizer>,
    pub tuning: Tuning,
    /// Cap on the Interactive class, so input traffic cannot starve the rest
    /// whatever a client does. `None` removes the cap.
    pub interactive_budget: Option<Budget>,
}

impl Config {
    pub fn new(
        identity: Identity,
        root_der: Vec<u8>,
        admit: Admit,
        authorizer: Arc<dyn Authorizer>,
    ) -> Self {
        Self {
            identity,
            root_der,
            admit,
            authorizer,
            tuning: Tuning::low_latency(),
            interactive_budget: Some(Budget {
                bytes_per_sec: 256 << 10,
                burst: 32 << 10,
            }),
        }
    }
}

/// How a session's packets travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    Udp,
    /// Through a [`crate::tcp::serve`] relay, because UDP got no answer.
    Tcp,
}

/// How long UDP may stay silent before TCP is tried.
const UDP_PATIENCE: Duration = Duration::from_secs(3);

/// An endpoint that can open sessions to peers and accept sessions from them.
/// Strict hybrid key agreement (X25519MLKEM768) and certificate checks are the
/// same as for the tunnel; there is no weaker mode.
pub struct Node {
    ep: quinn::Endpoint,
    client: RwLock<quinn::ClientConfig>,
    cfg: Arc<Config>,
    live: Live,
    incoming: tokio::sync::Mutex<mpsc::Receiver<Session>>,
}

impl Node {
    pub fn bind(addr: SocketAddr, cfg: Config) -> Result<Node, Error> {
        let tls = outsy_transport::tls_pair_for(
            &[ALPN_APP],
            ALPN_APP,
            &cfg.root_der,
            &cfg.identity,
            cfg.admit.clone(),
            &cfg.tuning,
            None,
        )?;
        let ep = outsy_transport::endpoint(addr, Some(tls.server), Some(tls.client.clone()))?;
        let cfg = Arc::new(cfg);
        let (tx, rx) = mpsc::channel(32);
        let live = Live::default();
        tokio::spawn(accept_loop(ep.clone(), cfg.clone(), live.clone(), tx));
        Ok(Node {
            ep,
            client: RwLock::new(tls.client),
            cfg,
            live,
            incoming: tokio::sync::Mutex::new(rx),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.ep.local_addr().map_err(TransportError::Io)?)
    }

    /// Connect to `peer`, which must prove that node id under the tenant root.
    pub async fn connect(&self, addr: SocketAddr, peer: &str) -> Result<Session, Error> {
        let conn = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            outsy_transport::dial_with(&self.ep, self.client_config(), addr, peer),
        )
        .await
        .map_err(|_| Error::Connect("timed out".into()))??;
        if outsy_transport::peer_node_id(&conn).as_deref() != Some(peer) {
            conn.close(1u32.into(), b"wrong peer");
            return Err(Error::WrongPeer);
        }
        Ok(start(&self.cfg, &self.live, conn, peer.to_owned()))
    }

    fn client_config(&self) -> quinn::ClientConfig {
        self.client
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Present a new certificate from now on. The port and every open session
    /// stay; only later handshakes see it.
    pub fn replace_identity(&self, identity: &Identity) -> Result<(), Error> {
        let tls = outsy_transport::tls_pair_for(
            &[ALPN_APP],
            ALPN_APP,
            &self.cfg.root_der,
            identity,
            self.cfg.admit.clone(),
            &self.cfg.tuning,
            None,
        )?;
        self.ep.set_server_config(Some(tls.server));
        *self.client.write().unwrap_or_else(|e| e.into_inner()) = tls.client;
        Ok(())
    }

    /// End every session with peers `keep` rejects, telling them they were
    /// revoked.
    pub fn retain_peers(&self, keep: impl Fn(&str) -> bool) {
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        live.retain(|(peer, conn)| {
            if conn.close_reason().is_some() {
                return false;
            }
            let kept = keep(peer);
            if !kept {
                conn.close(REVOKED.into(), b"revoked");
            }
            kept
        });
    }

    /// End every session whose peer did not authenticate with ML-DSA too.
    pub fn retain_hybrid_peers(&self) {
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        live.retain(|(_, conn)| {
            let kept = conn.close_reason().is_none()
                && outsy_transport::peer_certificate(conn)
                    .is_some_and(|d| outsy_transport::hybrid::is_hybrid(&d));
            if !kept {
                conn.close(REVOKED.into(), b"hybrid required");
            }
            kept
        });
    }

    /// Live sessions: peer id, round-trip time, bytes sent and received.
    pub fn peer_stats(&self) -> Vec<(String, std::time::Duration, u64, u64)> {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        live.iter()
            .filter(|(_, c)| c.close_reason().is_none())
            .map(|(peer, c)| {
                let st = c.stats();
                (peer.clone(), c.rtt(), st.udp_tx.bytes, st.udp_rx.bytes)
            })
            .collect()
    }

    pub(crate) fn endpoint(&self) -> &quinn::Endpoint {
        &self.ep
    }

    /// Connect over UDP, or through the TCP relay at `relay` if UDP gets no
    /// answer. A peer that answers and is refused is not retried. The path is
    /// chosen once, when the session is made.
    pub async fn connect_or_relay(
        &self,
        addr: SocketAddr,
        relay: SocketAddr,
        peer: &str,
    ) -> Result<(Session, Path), Error> {
        if let Ok(direct) = tokio::time::timeout(UDP_PATIENCE, self.connect(addr, peer)).await {
            return direct.map(|s| (s, Path::Udp));
        }
        let failed = |e: std::io::Error| Error::Connect(format!("tcp relay: {e}"));
        let (local, carrier) = tokio::time::timeout(HANDSHAKE_TIMEOUT, crate::tcp::dial(relay))
            .await
            .map_err(|_| Error::Connect("tcp relay: timed out".into()))?
            .map_err(failed)?;
        match self.connect(local, peer).await {
            Ok(session) => {
                // The carrier lives exactly as long as the session.
                let conn = session.connection().clone();
                tokio::spawn(async move {
                    conn.closed().await;
                    // Let the close reach the peer before the path goes.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    carrier.abort();
                });
                Ok((session, Path::Tcp))
            }
            Err(e) => {
                carrier.abort();
                Err(e)
            }
        }
    }

    /// The next peer that connected and passed the handshake. `None` after
    /// [`Node::close`].
    pub async fn accept(&self) -> Option<Session> {
        self.incoming.lock().await.recv().await
    }

    pub fn close(&self) {
        self.ep.close(0u32.into(), b"closed");
    }
}

/// Connections handed out, so a revocation can reach them.
type Live = Arc<Mutex<Vec<(String, quinn::Connection)>>>;

/// The close code a peer sees when its membership was withdrawn.
pub const REVOKED: u32 = 1;

fn start(cfg: &Config, live: &Live, conn: quinn::Connection, peer: String) -> Session {
    {
        let mut live = live.lock().unwrap_or_else(|e| e.into_inner());
        live.retain(|(_, c)| c.close_reason().is_none());
        live.push((peer.clone(), conn.clone()));
    }
    Session::start(
        conn,
        peer,
        cfg.tuning.datagram_send_buffer,
        cfg.interactive_budget,
        cfg.authorizer.clone(),
    )
}

async fn accept_loop(ep: quinn::Endpoint, cfg: Arc<Config>, live: Live, tx: mpsc::Sender<Session>) {
    while let Some(inc) = ep.accept().await {
        let (cfg, live, tx) = (cfg.clone(), live.clone(), tx.clone());
        // One slow handshake must not hold up the others.
        tokio::spawn(async move {
            let Ok(Ok(conn)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async { inc.await }).await
            else {
                return;
            };
            let Some(peer) = outsy_transport::peer_node_id(&conn) else {
                conn.close(1u32.into(), b"no identity");
                return;
            };
            let _ = tx.send(start(&cfg, &live, conn, peer)).await;
        });
    }
}
