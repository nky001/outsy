//! Peer transport: QUIC v1 + TLS 1.3 with a strict hybrid key agreement.
//!
//! * Key agreement: only `X25519MLKEM768` is configured on either side. A
//!   classical-only peer fails the handshake (no group in common), on direct
//!   and relayed paths alike, because the relay forwards the opaque handshake.
//! * Device authentication: tenant root -> issuer -> device chain, checked by
//!   `PeerVerifier`, plus an `admit` callback bound to the *current* policy so
//!   a revoked or unknown node is refused at handshake time.
//! * No 0-RTT, no session resumption, no tickets.
//! * Data plane: RFC 9221 DATAGRAM frames, 1 byte frame tag + payload.
//! * Control: one bidirectional stream per request, length-prefixed JSON.

pub mod cc;
pub mod ctl;
pub mod hybrid;
pub mod kx;
pub mod lowlat;
pub mod metrics;
pub mod tpm;
mod verify;

use outsy_model::{ALPN_CONTROL, ALPN_PEER, ALPN_RELAY};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub use hybrid::{PqTrust, HYBRID_SCHEME};
pub use kx::{kx_stats, KxStats};
pub use verify::Admit;

pub use quinn;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("tls configuration: {0}")]
    Tls(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("connect: {0}")]
    Connect(String),
}

/// Frame tags inside a DATAGRAM. One byte so the IP packet can be read from
/// the TUN straight into the datagram buffer at offset 1 with no copy.
pub const FRAME_IP: u8 = 0;
pub const FRAME_PING: u8 = 1;
pub const FRAME_PONG: u8 = 2;

#[derive(Clone)]
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    /// The private key, PKCS#8; empty when a TPM holds it.
    pub key_pkcs8: Vec<u8>,
    /// The key, when it lives in a TPM.
    pub tpm: Option<Arc<outsy_trust::tpm::TpmKey>>,
    /// ML-DSA-65 seed whose key the leaf certificate carries: the handshake
    /// is then signed with both keys.
    pub pq_seed: Option<[u8; 32]>,
    /// How to check peers' ML-DSA keys. Without it only classical checks run.
    pub pq_trust: Option<PqTrust>,
}

impl Identity {
    /// Leaf-first certificate chain PEM (leaf, then issuer) and key PEM.
    pub fn from_pem(chain_pem: &str, key_pem: &str) -> Result<Self, TransportError> {
        let chain = outsy_trust::pem_chain_to_der(chain_pem)
            .map_err(|e| TransportError::Tls(e.to_string()))?
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        let tls = |e: outsy_trust::TrustError| TransportError::Tls(e.to_string());
        let key = outsy_trust::DeviceKey::from_pem(key_pem).map_err(tls)?;
        let (_, seed) = outsy_trust::hybrid::split_key_pem(key_pem).map_err(tls)?;
        Ok(Self {
            chain,
            key_pkcs8: key.pkcs8_der(),
            tpm: key.tpm(),
            pq_seed: seed,
            pq_trust: None,
        })
    }

    /// Check peers' ML-DSA keys against this root key.
    pub fn with_pq_trust(mut self, trust: Option<PqTrust>) -> Self {
        self.pq_trust = trust;
        self
    }

    /// Whether this identity signs handshakes with both keys.
    pub fn is_hybrid(&self) -> bool {
        match (&self.pq_seed, self.chain.first()) {
            (Some(seed), Some(leaf)) => hybrid::leaf_matches(leaf.as_ref(), seed),
            _ => false,
        }
    }

    /// The handshake key: classical, or classical with ML-DSA.
    fn signer(
        &self,
        prov: &rustls::crypto::CryptoProvider,
    ) -> Result<Arc<rustls::sign::CertifiedKey>, TransportError> {
        let classical: Arc<dyn rustls::sign::SigningKey> = match &self.tpm {
            Some(k) => Arc::new(tpm::TpmSigningKey(k.clone())),
            None => {
                let der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(self.key_pkcs8.clone()));
                prov.key_provider
                    .load_private_key(der)
                    .map_err(|e| TransportError::Tls(e.to_string()))?
            }
        };
        let key: Arc<dyn rustls::sign::SigningKey> = match self.pq_seed {
            Some(seed) if self.is_hybrid() => Arc::new(hybrid::HybridKey::new(classical, seed)),
            _ => classical,
        };
        Ok(Arc::new(rustls::sign::CertifiedKey::new(
            self.chain.clone(),
            key,
        )))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Tuning {
    pub datagram_recv_buffer: usize,
    pub datagram_send_buffer: usize,
    pub idle_timeout: Duration,
    pub keep_alive: Duration,
    pub initial_mtu: u16,
    pub min_mtu: u16,
    pub mtu_discovery: bool,
    /// Use quinn's experimental BBR instead of the tunnel controller.
    pub bbr: bool,
    /// Hold the network queue to a few milliseconds (see `lowlat`), at the cost
    /// of tolerating less queueing than the tunnel controller does.
    pub low_latency_cc: bool,
    /// Bidirectional streams the peer may have open at once.
    pub max_bidi_streams: u32,
}

impl Tuning {
    /// For application sessions where waiting time matters more than burst
    /// absorption: a send buffer of tens of kilobytes, not a megabyte.
    pub fn low_latency() -> Self {
        Self {
            datagram_send_buffer: 64 << 10,
            max_bidi_streams: 256,
            low_latency_cc: true,
            ..Self::default()
        }
    }
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            datagram_recv_buffer: 4 << 20,
            // Enough for a burst, small enough not to add seconds of queue.
            datagram_send_buffer: 1 << 20,
            idle_timeout: Duration::from_secs(15),
            keep_alive: Duration::from_secs(4),
            initial_mtu: 1200,
            min_mtu: 1200,
            mtu_discovery: true,
            bbr: false,
            low_latency_cc: false,
            max_bidi_streams: 64,
        }
    }
}

fn provider(observe: bool) -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![kx::strict_group(observe)];
    Arc::new(p)
}

/// Provider that also permits the classical group; only for negative tests.
pub fn provider_with_classical() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![
        kx::strict_group(true),
        rustls::crypto::aws_lc_rs::kx_group::X25519,
    ];
    Arc::new(p)
}

/// A classical-only peer provider (X25519, no ML-KEM) for negative tests.
pub fn provider_classical_only() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    Arc::new(p)
}

pub struct TlsPair {
    pub server: quinn::ServerConfig,
    pub client: quinn::ClientConfig,
}

fn transport_config(t: &Tuning) -> Arc<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();
    tc.datagram_receive_buffer_size(Some(t.datagram_recv_buffer));
    tc.datagram_send_buffer_size(t.datagram_send_buffer);
    tc.keep_alive_interval(Some(t.keep_alive));
    if let Ok(idle) = quinn::IdleTimeout::try_from(t.idle_timeout) {
        tc.max_idle_timeout(Some(idle));
    }
    tc.initial_mtu(t.initial_mtu);
    tc.min_mtu(t.min_mtu);
    if t.mtu_discovery {
        tc.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));
    } else {
        tc.mtu_discovery_config(None);
    }
    if t.bbr {
        tc.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    } else if t.low_latency_cc {
        tc.congestion_controller_factory(Arc::new(lowlat::LowLatencyConfig));
    } else {
        tc.congestion_controller_factory(Arc::new(cc::TunnelConfig));
    }
    // Only datagrams and our own control streams; no unidirectional streams.
    tc.max_concurrent_uni_streams(0u8.into());
    tc.max_concurrent_bidi_streams(t.max_bidi_streams.into());
    Arc::new(tc)
}

/// Build server and client configs for a node (or service) identity.
///
/// `roots_der` is the tenant root CA. `admit` decides, from the node id in the
/// presented certificate, whether this peer may connect right now.
pub fn tls_pair(
    roots_der: &[u8],
    id: &Identity,
    admit: Admit,
    tuning: &Tuning,
    prov: Option<Arc<rustls::crypto::CryptoProvider>>,
) -> Result<TlsPair, TransportError> {
    tls_pair_for(
        &[ALPN_PEER, ALPN_CONTROL, ALPN_RELAY],
        ALPN_PEER,
        roots_der,
        id,
        admit,
        tuning,
        prov,
    )
}

/// Like `tls_pair`, for a protocol of its own: the server offers exactly
/// `server_alpns` and the client asks for `client_alpn`. Everything else
/// (strict key agreement, chain checks, admission, no 0-RTT) is identical.
pub fn tls_pair_for(
    server_alpns: &[&[u8]],
    client_alpn: &[u8],
    roots_der: &[u8],
    id: &Identity,
    admit: Admit,
    tuning: &Tuning,
    prov: Option<Arc<rustls::crypto::CryptoProvider>>,
) -> Result<TlsPair, TransportError> {
    let prov = prov.unwrap_or_else(|| provider(true));
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(roots_der.to_vec()))
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    let roots = Arc::new(roots);
    let certified = id.signer(&prov)?;
    let versions = &[&rustls::version::TLS13];
    let pq = id.pq_trust.clone();

    let cv = verify::client_verifier(roots.clone(), prov.clone(), admit.clone(), pq.clone())?;
    let mut sc = rustls::ServerConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(versions)
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_client_cert_verifier(cv)
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            certified.clone(),
        )));
    sc.alpn_protocols = server_alpns.iter().map(|a| a.to_vec()).collect();
    sc.max_early_data_size = 0;
    sc.send_tls13_tickets = 0;
    sc.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});

    let sv = verify::server_verifier(roots, prov.clone(), admit, pq)?;
    let mut cc = rustls::ClientConfig::builder_with_provider(prov)
        .with_protocol_versions(versions)
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(sv)
        .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    cc.alpn_protocols = vec![client_alpn.to_vec()];
    cc.enable_early_data = false;
    cc.resumption = rustls::client::Resumption::disabled();

    let tc = transport_config(tuning);
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(sc).map_err(|e| TransportError::Tls(e.to_string()))?,
    ));
    server.transport_config(tc.clone());
    server.migration(false);
    let mut client = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(cc).map_err(|e| TransportError::Tls(e.to_string()))?,
    ));
    client.transport_config(tc);
    Ok(TlsPair { server, client })
}

/// Anonymous-client variant used by enrollment: the client verifies the
/// coordinator against the pinned root but presents no certificate.
pub fn enroll_client(
    roots_der: &[u8],
    tuning: &Tuning,
) -> Result<quinn::ClientConfig, TransportError> {
    enroll_client_pq(roots_der, None, tuning)
}

/// Like [`enroll_client`], also checking the coordinator's ML-DSA key.
pub fn enroll_client_pq(
    roots_der: &[u8],
    pq: Option<PqTrust>,
    tuning: &Tuning,
) -> Result<quinn::ClientConfig, TransportError> {
    let prov = provider(true);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(roots_der.to_vec()))
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    let sv = verify::service_verifier(Arc::new(roots), prov.clone(), pq)?;
    let mut cc = rustls::ClientConfig::builder_with_provider(prov)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(sv)
        .with_no_client_auth();
    cc.alpn_protocols = vec![ALPN_CONTROL.to_vec()];
    cc.enable_early_data = false;
    cc.resumption = rustls::client::Resumption::disabled();
    let mut client = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(cc).map_err(|e| TransportError::Tls(e.to_string()))?,
    ));
    client.transport_config(transport_config(tuning));
    Ok(client)
}

/// Client config for talking to a service (coordinator, relay) under a given
/// ALPN. The service is verified against the pinned root by the name dialed;
/// when `id` is given the node presents its certificate so the service can
/// authenticate it. Same strict key agreement as everywhere else.
pub fn service_client(
    roots_der: &[u8],
    id: Option<&Identity>,
    alpn: &[u8],
    tuning: &Tuning,
) -> Result<quinn::ClientConfig, TransportError> {
    let prov = provider(true);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(roots_der.to_vec()))
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    let pq = id.and_then(|i| i.pq_trust.clone());
    let sv = verify::service_verifier(Arc::new(roots), prov.clone(), pq)?;
    let b = rustls::ClientConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(sv);
    let mut cc = match id {
        Some(id) => b.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            id.signer(&prov)?,
        ))),
        None => b.with_no_client_auth(),
    };
    cc.alpn_protocols = vec![alpn.to_vec()];
    cc.enable_early_data = false;
    cc.resumption = rustls::client::Resumption::disabled();
    let mut client = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(cc).map_err(|e| TransportError::Tls(e.to_string()))?,
    ));
    client.transport_config(transport_config(tuning));
    Ok(client)
}

pub fn endpoint(
    bind: SocketAddr,
    server: Option<quinn::ServerConfig>,
    client: Option<quinn::ClientConfig>,
) -> Result<quinn::Endpoint, TransportError> {
    let sock = std::net::UdpSocket::bind(bind)?;
    endpoint_on(sock, server, client)
}

const SOCKET_BUFFER: usize = 4 << 20;

pub fn endpoint_on(
    sock: std::net::UdpSocket,
    server: Option<quinn::ServerConfig>,
    client: Option<quinn::ClientConfig>,
) -> Result<quinn::Endpoint, TransportError> {
    // The default socket buffer holds only a few milliseconds of traffic. The
    // kernel caps this at net.core.{r,w}mem_max, so failing to grow is fine.
    let s = socket2::SockRef::from(&sock);
    let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = s.set_send_buffer_size(SOCKET_BUFFER);
    let rt = quinn::default_runtime()
        .ok_or_else(|| TransportError::Io(std::io::Error::other("no async runtime")))?;
    let mut ep = quinn::Endpoint::new(quinn::EndpointConfig::default(), server, sock, rt)?;
    if let Some(c) = client {
        ep.set_default_client_config(c);
    }
    Ok(ep)
}

/// SNI/SAN name a client uses to demand a specific node.
pub fn node_server_name(node_id: &str) -> String {
    outsy_trust::node_san(node_id)
}

/// Dial a specific node. The handshake fails unless the peer proves that node
/// id under the tenant root and the admit callback accepts it.
pub async fn dial(
    ep: &quinn::Endpoint,
    addr: SocketAddr,
    expect_node: &str,
) -> Result<quinn::Connection, TransportError> {
    let c = ep
        .connect(addr, &node_server_name(expect_node))
        .map_err(|e| TransportError::Connect(e.to_string()))?
        .await
        .map_err(|e| TransportError::Connect(e.to_string()))?;
    Ok(c)
}

/// Switch a running service to the certificate now on disk. `served` is the
/// chain it currently presents; returns true after a change.
pub fn reload_server_certificate(
    ep: &quinn::Endpoint,
    cert: &std::path::Path,
    key: &std::path::Path,
    root_der: &[u8],
    admit: Admit,
    served: &mut String,
) -> Result<bool, TransportError> {
    reload_server_certificate_pq(ep, cert, key, root_der, admit, None, served)
}

/// `reload_server_certificate`, checking peers' ML-DSA keys with `pq`.
pub fn reload_server_certificate_pq(
    ep: &quinn::Endpoint,
    cert: &std::path::Path,
    key: &std::path::Path,
    root_der: &[u8],
    admit: Admit,
    pq: Option<PqTrust>,
    served: &mut String,
) -> Result<bool, TransportError> {
    let chain = std::fs::read_to_string(cert)?;
    if chain == *served {
        return Ok(false);
    }
    let key_pem =
        outsy_trust::tpm::read_secret(key).map_err(|e| TransportError::Tls(e.to_string()))?;
    let id = Identity::from_pem(&chain, &key_pem)?.with_pq_trust(pq);
    let tls = tls_pair(root_der, &id, admit, &Tuning::default(), None)?;
    ep.set_server_config(Some(tls.server));
    *served = chain;
    Ok(true)
}

/// Like `dial`, with an explicit client config (the certificate in use may
/// have been renewed since the endpoint was created).
pub async fn dial_with(
    ep: &quinn::Endpoint,
    cfg: quinn::ClientConfig,
    addr: SocketAddr,
    expect_node: &str,
) -> Result<quinn::Connection, TransportError> {
    ep.connect_with(cfg, addr, &node_server_name(expect_node))
        .map_err(|e| TransportError::Connect(e.to_string()))?
        .await
        .map_err(|e| TransportError::Connect(e.to_string()))
}

/// Node id from a connection's verified client/server certificate.
pub fn peer_node_id(c: &quinn::Connection) -> Option<String> {
    let id = c.peer_identity()?;
    let certs = id.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    outsy_trust::node_id_from_cert(certs.first()?.as_ref()).ok()
}

/// The certificate the peer presented, DER.
pub fn peer_certificate(c: &quinn::Connection) -> Option<Vec<u8>> {
    let id = c.peer_identity()?;
    let certs = id.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    certs.first().map(|c| c.as_ref().to_vec())
}

/// Largest inner IP packet that fits one DATAGRAM right now (after the frame
/// tag). `None` if the peer does not support datagrams.
pub fn max_inner_packet(c: &quinn::Connection) -> Option<usize> {
    c.max_datagram_size().map(|m| m.saturating_sub(1))
}
