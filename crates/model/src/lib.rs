//! Shared identifiers, the versioned policy document and stable error codes.
//!
//! This crate has no platform or crypto dependencies. Everything here is plain
//! data that gets signed (by `outsy-trust`), evaluated (by `outsy-policy`) and
//! enforced (by `outsy-net`).

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub mod error;
pub use error::{Code, OutsyError};

/// ALPN for the peer data/control session. Versioned; a different data-plane
/// profile would use a different ALPN rather than silently change this one.
pub const ALPN_PEER: &[u8] = b"outsy/1";
/// ALPN for the coordinator (enrollment, policy delivery, candidate exchange).
pub const ALPN_CONTROL: &[u8] = b"outsy-ctl/1";
/// ALPN for the relay allocation protocol.
pub const ALPN_RELAY: &[u8] = b"outsy-relay/1";
/// ALPN for application sessions made with the SDK. Kept apart from
/// `ALPN_PEER` so an SDK endpoint and a tunnel daemon refuse each other at the
/// handshake instead of misreading each other's frames.
pub const ALPN_APP: &[u8] = b"outsy-app/1";

/// The only key agreement the strict profile accepts.
pub const KX_GROUP: &str = "X25519MLKEM768";
/// Device authentication profile reported next to the key agreement.
pub const AUTH_PROFILE: &str = "x509-ecdsa-p384 (classical)";
/// The same, for a certificate that also carries an ML-DSA-65 key.
pub const HYBRID_AUTH_PROFILE: &str = "x509-ecdsa-p384 + ml-dsa-65 (hybrid)";
/// A device key held in a TPM, alone or with ML-DSA-65.
pub const TPM_AUTH_PROFILE: &str = "x509-ecdsa-p256 in TPM (classical)";
pub const TPM_HYBRID_AUTH_PROFILE: &str = "x509-ecdsa-p256 in TPM + ml-dsa-65 (hybrid)";

pub const POLICY_VERSION: u32 = 1;

pub type UnixSecs = u64;

/// Where a policy decision applies. Kept as strings in the document so the
/// signed JSON stays easy to audit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Gateway,
    Roaming,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
}

impl Proto {
    pub fn from_ip_proto(p: u8) -> Option<Proto> {
        match p {
            6 => Some(Proto::Tcp),
            17 => Some(Proto::Udp),
            1 | 58 => Some(Proto::Icmp),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum Principal {
    /// Every node that is a member of this group.
    Group(String),
    /// One node, by node id.
    Node(String),
    /// Approved LAN sources behind a site gateway. The gateway's own firewall
    /// classifies the source by interface and configured subnet; the remote
    /// side trusts that classification only as far as it trusts the gateway.
    SiteLan(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// `traffic.connect`: open flows to the resource.
    Connect,
    /// `discovery.read`: see the service in catalog and DNS.
    Discover,
    /// `discovery.publish`: allowed to publish observations for the site.
    Publish,
    /// `route.export`: allowed to export prefixes (held by a site gateway).
    Export,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Allow,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub from: u16,
    pub to: u16,
}

impl PortRange {
    pub fn contains(&self, p: u16) -> bool {
        self.from <= p && p <= self.to
    }
}

/// What a grant applies to. Every field narrows: an omitted field matches all.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    /// Site id (stable) the resource lives in. Required.
    pub site: String,
    /// Export id inside the site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<String>,
    /// Real (site-local) prefix inside the export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<IpNet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protos: Vec<Proto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortRange>,
    /// Service id (see `Service`). Used by discovery grants and by
    /// service-scoped connect grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub id: String,
    pub effect: Effect,
    pub principals: Vec<Principal>,
    pub action: Action,
    pub resource: Resource,
    /// Temporary access: every node stops honoring the grant at this time, on
    /// its own clock, with or without a coordinator. Allow grants only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<UnixSecs>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Export {
    pub id: String,
    /// Prefix on the site LAN, in site-local addressing.
    pub cidr: IpNet,
    /// For IPv4: the unique per-tenant alias block of the same prefix length
    /// that other nodes use to reach this export. Required for IPv4 exports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<Ipv4Net>,
    /// Gateway interface that faces the export (informational for the
    /// plan, enforced by the helper's firewall rules).
    pub interface: String,
    /// Source-NAT into the LAN. Required when the LAN has no return routes.
    #[serde(default = "yes")]
    pub nat: bool,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Stable identifier. Never reused. Survives renames and gateway swaps.
    pub id: String,
    /// DNS label used in site-qualified names.
    pub name: String,
    /// Static candidate endpoints for the gateway (direct path profile).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exports: Vec<Export>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub role: Role,
    /// Site id for gateways.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    pub overlay_v4: Ipv4Addr,
    pub overlay_v6: Ipv6Addr,
    /// Extra source prefixes the node may present without NAT (routed mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_prefixes: Vec<IpNet>,
    /// Set for a member that joined with an invite: which one, and when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invited: Option<Invited>,
}

/// Where a member came from. Informational; it grants nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invited {
    pub invite: String,
    pub at: UnixSecs,
}

/// How long a redeemed invite keeps its device a member while nobody has yet
/// signed a policy that lists it. Counted from redemption.
pub const CLAIM_GRACE_SECS: u64 = 7 * 24 * 3600;

/// A discovery record the operator configured (or a connector reported and the
/// admin pinned). Live observations are not part of signed policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub id: String,
    /// Host label, unique inside a site, *not* across sites.
    pub name: String,
    pub site: String,
    pub export: String,
    /// Real address on the site LAN.
    pub addr: IpAddr,
    pub port: u16,
    pub proto: Proto,
    /// DNS-SD type, e.g. `_ipp._tcp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_sd: Option<String>,
    /// Device identity binding. `None` means the grant is address-scoped and
    /// the CLI says so explicitly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_identity: Option<String>,
}

/// A single-use enrollment authority. The invite *secret* is an Ed25519 seed
/// known only to whoever holds the invite; the policy carries only its public
/// key. A node's membership is then provable offline by every peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    pub id: String,
    /// Hex Ed25519 public key.
    pub public_key: String,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    pub expires_at: UnixSecs,
    /// Addresses the admin reserved for whichever node redeems the invite.
    pub overlay_v4: Ipv4Addr,
    pub overlay_v6: Ipv6Addr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityProfile {
    /// TLS 1.3, X25519MLKEM768 only, classical device authentication.
    HybridStrict,
    /// As `HybridStrict`, and every device certificate must also carry an
    /// ML-DSA-65 key vouched for by the root: nodes sign each handshake with
    /// ECDSA and ML-DSA together and refuse peers that cannot.
    HybridAuth,
}

impl SecurityProfile {
    /// Whether peers must authenticate with ML-DSA-65 as well.
    pub fn requires_pq_auth(self) -> bool {
        matches!(self, SecurityProfile::HybridAuth)
    }
}

/// The signed policy snapshot. Canonical bytes are whatever was signed: the
/// envelope carries them verbatim, so there is no re-serialization ambiguity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    pub tenant: String,
    /// Monotonic. Nodes persist the highest accepted value.
    pub generation: u64,
    pub issued_at: UnixSecs,
    pub expires_at: UnixSecs,
    /// Private delegated DNS suffix, e.g. `outsy.internal`.
    pub dns_suffix: String,
    pub overlay_v4: Ipv4Net,
    pub alias_pool_v4: Ipv4Net,
    pub overlay_v6: Ipv6Net,
    pub min_profile: SecurityProfile,
    #[serde(default)]
    pub sites: Vec<Site>,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub invites: Vec<Invite>,
    #[serde(default)]
    pub grants: Vec<Grant>,
    #[serde(default)]
    pub services: Vec<Service>,
    /// Alias blocks that were exported once and must not be reassigned.
    #[serde(default)]
    pub retired_aliases: Vec<Ipv4Net>,
    #[serde(default)]
    pub revoked_nodes: Vec<String>,
    /// Operator ids the root key has withdrawn. Only a root signature can
    /// change this.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_operators: Vec<String>,
    /// Hex ML-DSA-65 public key. Once a node has accepted a policy naming it,
    /// every later root signature must verify with it as well as Ed25519.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signer: Option<String>,
    /// Where the coordinator can be reached, `host:port`, tried in order.
    /// Signed, so a node can safely move to a new address it reads here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control: Vec<String>,
    /// Set when this policy is on trial: unless a `keep` verdict arrives by
    /// `confirm_by`, nodes allow only what both it and its base allow. Nodes
    /// that predate trials refuse the whole policy, which is the safe answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial: Option<Trial>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trial {
    /// Full SHA-256 (hex) of the signed payload of the last kept policy.
    pub base: String,
    /// Every node falls back on its own clock at this time.
    pub confirm_by: UnixSecs,
    /// Connections the source nodes try, to decide whether to keep.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<TrialCheck>,
}

/// What one node found, signed with its device key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialReport {
    /// The verdict subject of the trial checked, or the id of the request to
    /// test before one.
    pub policy: String,
    pub checks: Vec<CheckResult>,
}

/// The `service` of the failed result a member reports when it could not apply
/// the host rules of a policy on trial.
pub const HOST_CHECK: &str = "host-rules";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckResult {
    pub service: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialCheck {
    /// Node id that makes the connection.
    pub from: String,
    /// Service id it must still reach.
    pub service: String,
}

impl Policy {
    pub fn site(&self, id: &str) -> Option<&Site> {
        self.sites.iter().find(|s| s.id == id)
    }
    pub fn site_by_name(&self, name: &str) -> Option<&Site> {
        self.sites.iter().find(|s| s.name == name)
    }
    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }
    pub fn gateway_of(&self, site_id: &str) -> Option<&Node> {
        self.nodes
            .iter()
            .find(|n| n.role == Role::Gateway && n.site.as_deref() == Some(site_id))
    }

    /// The gateways a trial's connections go to. Each has to say that it took
    /// the new rules: for them, silence is not success.
    pub fn trial_hosts(&self, checks: &[TrialCheck]) -> std::collections::BTreeSet<&str> {
        checks
            .iter()
            .filter_map(|c| self.services.iter().find(|s| s.id == c.service))
            .filter_map(|s| self.gateway_of(&s.site))
            .map(|g| g.id.as_str())
            .collect()
    }
}

/// Deterministic lowercase DNS label check shared by names everywhere.
pub fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Packet-level 5-tuple summary used for audit and explain output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowKey {
    pub proto: Proto,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
}
