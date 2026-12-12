//! CLI <-> daemon protocol over a unix socket: one JSON object per line.
//! Versioned by `IPC_VERSION`; every response carries `schema` so scripts can
//! detect incompatible changes (`outsy status --json`).

use outsy_model::Code;
use serde::{Deserialize, Serialize};

pub const IPC_VERSION: u32 = 1;
pub const JSON_SCHEMA: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Status,
    Discover {
        site: Option<String>,
        dns_sd: Option<String>,
    },
    Resolve {
        site: String,
        name: String,
        via_dns: bool,
    },
    Explain {
        site: String,
        service: String,
        probe: bool,
    },
    /// Hand the daemon a newer signed policy (operator-delivered, out of band).
    InstallPolicy {
        signed: outsy_trust::SignedPolicy,
    },
    Counters,
    Doctor,
    /// Close sessions and drop to fail-closed (used by tests and `outsy revoke --local`).
    Peers,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PeerStatus {
    pub node_id: String,
    pub name: String,
    pub site: Option<String>,
    pub path: String,
    pub remote: String,
    pub kx_group: String,
    pub auth_profile: String,
    pub rtt_ms: f64,
    /// Largest inner packet that fits one datagram right now.
    pub max_inner_packet: usize,
    pub ipv6: String,
    pub since_secs: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Status {
    pub schema: u32,
    pub version: String,
    pub node_id: String,
    pub name: String,
    pub role: String,
    pub tenant: String,
    pub site: Option<String>,
    pub policy_generation: u64,
    pub policy_digest: String,
    pub policy_lease_remaining_secs: u64,
    pub profile: String,
    pub kx_group: String,
    pub kx_hybrid_handshakes: u64,
    pub kx_other_handshakes: u64,
    pub auth_profile: String,
    pub resolver: String,
    pub overlay_v4: String,
    pub peers: Vec<PeerStatus>,
    pub forwarded_out: u64,
    pub forwarded_in: u64,
    pub drops: Vec<(String, u64)>,
    pub helper: String,
    pub state: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DiscoverEntry {
    pub site: String,
    pub name: String,
    pub id: String,
    pub dns_sd: Option<String>,
    pub fqdn: String,
    pub alias: String,
    pub port: u16,
    pub proto: String,
    /// What the gateway observed vs what the operator pinned.
    pub source: String,
    pub binding: String,
    /// Can this node connect (separate from being allowed to see it)?
    pub connect: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ResolveAnswer {
    pub schema: u32,
    pub site: String,
    pub name: String,
    pub fqdn: String,
    pub code: Code,
    pub alias: Option<String>,
    pub detail: String,
    /// Result of a real DNS query against the daemon's resolver, if requested.
    pub dns_answer: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub code: Code,
    pub detail: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Explain {
    pub schema: u32,
    pub site: String,
    pub service: String,
    pub result: Code,
    pub summary: String,
    pub checks: Vec<Check>,
    pub fix: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    Status(Box<Status>),
    Discover {
        schema: u32,
        entries: Vec<DiscoverEntry>,
    },
    Resolve(ResolveAnswer),
    Explain(Explain),
    Counters {
        schema: u32,
        counters: Vec<(String, u64)>,
    },
    Peers {
        schema: u32,
        peers: Vec<PeerStatus>,
    },
    Doctor {
        schema: u32,
        checks: Vec<Check>,
    },
    Ok {
        message: String,
    },
    Err {
        code: Code,
        message: String,
    },
}
