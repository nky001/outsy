//! Node configuration (`node.toml`) and its validation. Validation messages
//! are the operator guide: each one says what is wrong and what to do.

use outsy_model::Role;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Informational label. Authoritative names live in signed policy.
    pub name: String,
    pub role: Role,
    #[serde(default)]
    pub net: NetConfig,
    #[serde(default)]
    pub paths: PathsConfig,
    /// Static peers: used when no coordinator is available or a direct path
    /// is configured by the operator.
    #[serde(default, rename = "peer")]
    pub peers: Vec<StaticPeer>,
    #[serde(default)]
    pub control: Option<ControlConfig>,
    #[serde(default)]
    pub relay: Option<RelayConfig>,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetConfig {
    /// UDP address for peer sessions. Required for gateways.
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    #[serde(default = "d_tun")]
    pub tun: String,
    #[serde(default = "d_mtu")]
    pub mtu: u32,
    /// Interface facing the LAN. Required for gateways.
    #[serde(default)]
    pub lan_interface: Option<String>,
    /// Address the scoped DNS server answers on (UDP and TCP).
    #[serde(default = "d_dns")]
    pub dns_listen: SocketAddr,
    /// Bind outgoing peer sockets to this address (control-plane sockets stay
    /// outside the tunnel).
    #[serde(default)]
    pub underlay_bind: Option<std::net::IpAddr>,
    /// Maximum lifetime of one peer session before a fresh hybrid handshake.
    #[serde(default = "d_session")]
    pub max_session_secs: u64,
    /// Serve Prometheus metrics here, e.g. "127.0.0.1:9465". Off by default;
    /// the endpoint has no authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<SocketAddr>,
}

fn d_tun() -> String {
    "outsy0".into()
}
fn d_mtu() -> u32 {
    1380
}
fn d_dns() -> SocketAddr {
    "127.0.0.1:5354".parse().unwrap()
}
fn d_session() -> u64 {
    3600
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            listen: None,
            tun: d_tun(),
            mtu: d_mtu(),
            lan_interface: None,
            dns_listen: d_dns(),
            underlay_bind: None,
            max_session_secs: d_session(),
            metrics: None,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathsConfig {
    pub helper_socket: Option<PathBuf>,
    pub ipc_socket: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticPeer {
    pub node_id: String,
    pub endpoints: Vec<SocketAddr>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    pub addr: SocketAddr,
    /// TLS name of the coordinator certificate.
    #[serde(default = "d_ctl_name")]
    pub server_name: String,
    #[serde(default = "d_refresh")]
    pub refresh_secs: u64,
}

fn d_ctl_name() -> String {
    "control.outsy.internal".into()
}
fn d_refresh() -> u64 {
    60
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    pub addr: SocketAddr,
    #[serde(default = "d_relay_name")]
    pub server_name: String,
    /// Use the relay even when a direct path exists (lab and restricted networks).
    #[serde(default)]
    pub force: bool,
}

fn d_relay_name() -> String {
    "relay.outsy.internal".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "d_flows")]
    pub max_flows_per_peer: usize,
    #[serde(default = "d_catalog")]
    pub max_catalog_entries: usize,
}

fn d_flows() -> usize {
    16384
}
fn d_catalog() -> usize {
    4096
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_flows_per_peer: d_flows(),
            max_catalog_entries: d_catalog(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigIssue {
    pub field: &'static str,
    pub message: String,
}

impl std::fmt::Display for ConfigIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

pub fn validate_config(c: &NodeConfig) -> Vec<ConfigIssue> {
    let mut v = vec![];
    let mut bad = |field: &'static str, message: String| v.push(ConfigIssue { field, message });
    if !outsy_platform::plan::valid_ifname(&c.net.tun) {
        bad(
            "net.tun",
            format!(
                "'{}' is not a valid interface name (letters, digits, '-' '_' up to 15)",
                c.net.tun
            ),
        );
    }
    if !(1280..=1450).contains(&c.net.mtu) {
        bad(
            "net.mtu",
            format!(
                "{} is outside 1280..1450. 1280 is the IPv6 minimum; above ~1410 the tunnel overhead no longer fits a 1500-byte underlay",
                c.net.mtu
            ),
        );
    }
    if c.role == Role::Gateway {
        if c.net.listen.is_none() {
            bad(
                "net.listen",
                "gateways must listen for peer sessions, e.g. listen = \"0.0.0.0:7443\" (UDP)"
                    .into(),
            );
        }
        match &c.net.lan_interface {
            None => bad(
                "net.lan_interface",
                "gateways must name the LAN-facing interface, e.g. lan_interface = \"eth1\"".into(),
            ),
            Some(i) if !outsy_platform::plan::valid_ifname(i) => bad(
                "net.lan_interface",
                format!("'{i}' is not a valid interface name"),
            ),
            Some(i) if *i == c.net.tun => bad(
                "net.lan_interface",
                "must differ from the tunnel interface".into(),
            ),
            _ => {}
        }
    } else if c.net.lan_interface.is_some() {
        bad(
            "net.lan_interface",
            "roaming nodes export nothing; remove lan_interface (their LAN stays private)".into(),
        );
    }
    if !c.net.dns_listen.ip().is_loopback() && c.net.dns_listen.ip().is_unspecified() {
        bad("net.dns_listen", "0.0.0.0 would expose scoped DNS on every interface; bind a loopback or the overlay address".into());
    }
    for p in &c.peers {
        if p.endpoints.is_empty() {
            bad(
                "peer",
                format!(
                    "peer {} has no endpoints; add endpoints = [\"host:port\"] or remove it",
                    p.node_id
                ),
            );
        }
    }
    if let Some(r) = &c.relay {
        if c.control.is_none() && r.force && c.peers.is_empty() {
            bad(
                "relay",
                "a forced relay needs peers or a coordinator to learn who to reach".into(),
            );
        }
    }
    if c.limits.max_flows_per_peer < 64 {
        bad(
            "limits.max_flows_per_peer",
            "below 64 would refuse ordinary use".into(),
        );
    }
    v
}

impl NodeConfig {
    pub fn from_toml(s: &str) -> Result<Self, String> {
        toml::from_str(s).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_requires_listen_and_lan() {
        let c = NodeConfig::from_toml("name='gw'\nrole='gateway'\n").unwrap();
        let issues = validate_config(&c);
        assert!(issues.iter().any(|i| i.field == "net.listen"));
        assert!(issues.iter().any(|i| i.field == "net.lan_interface"));
    }

    #[test]
    fn typos_are_rejected() {
        assert!(NodeConfig::from_toml("name='x'\nrole='roaming'\nlisten_port=1\n").is_err());
    }

    #[test]
    fn roaming_cannot_export_a_lan() {
        let c = NodeConfig::from_toml("name='x'\nrole='roaming'\n[net]\nlan_interface='eth0'\n")
            .unwrap();
        assert!(validate_config(&c)
            .iter()
            .any(|i| i.field == "net.lan_interface"));
    }

    #[test]
    fn minimal_roaming_is_valid() {
        let c = NodeConfig::from_toml("name='x'\nrole='roaming'\n").unwrap();
        assert!(validate_config(&c).is_empty());
    }
}
