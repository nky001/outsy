//! Typed host-change plan: the only thing the unprivileged daemon can ask the
//! privileged helper to do. Everything is validated; there are no free-form
//! strings that reach a command line.

use ipnet::IpNet;
use outsy_model::Proto;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Route protocol number tagging every route Outsy installs. Ownership of a
/// route is therefore recorded by the kernel itself at creation time.
pub const ROUTE_PROTO: u8 = 201;
pub const NFT_TABLE: &str = "outsy";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunSpec {
    pub name: String,
    pub mtu: u32,
    pub addrs: Vec<IpNet>,
    /// uid that may open the device (the unprivileged daemon).
    pub owner_uid: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSpec {
    pub dst: IpNet,
    /// Source address the kernel should pick for traffic using this route.
    pub src: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSpec {
    pub cidr: IpNet,
    /// Masquerade tunnel traffic entering this export (no return routes needed).
    pub nat: bool,
}

/// A LAN-originated flow this gateway may send into the tunnel, derived from
/// `SiteLan` grants. The firewall classifies the source by interface and
/// configured subnet; the daemon never sees the original LAN source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanAllow {
    pub daddr: IpNet,
    pub proto: Option<Proto>,
    pub ports: Vec<(u16, u16)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewaySpec {
    pub lan_iface: String,
    pub exports: Vec<ExportSpec>,
    pub lan_allows: Vec<LanAllow>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSpec {
    pub server: std::net::SocketAddr,
    pub domain: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub id: String,
    /// Policy generation this plan was compiled from.
    pub generation: u64,
    /// Unix time after which the helper must not (re)apply this plan.
    pub valid_until: u64,
    pub tun: TunSpec,
    pub routes: Vec<RouteSpec>,
    pub gateway: Option<GatewaySpec>,
    pub dns: Option<DnsSpec>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PlanError {
    #[error("invalid interface name '{0}'")]
    IfName(String),
    #[error("invalid dns domain '{0}'")]
    Domain(String),
    #[error("mtu {0} out of range")]
    Mtu(u32),
    #[error("route {0} is too broad (default or host-wide routes are never installed)")]
    TooBroad(String),
    #[error("plan has no addresses on the tunnel")]
    NoAddr,
    #[error("{0} is public address space; start the helper with --allow-public-prefixes if this is intended")]
    Public(String),
    #[error("tunnel address {0} must be a single host")]
    TunAddr(String),
    #[error("{0} is outside the helper's --allow-prefix list")]
    NotAllowed(String),
    #[error("too many routes or rules ({0})")]
    TooMany(usize),
}

/// Private, carrier-grade, benchmarking, link-local, loopback or unique-local
/// space: everything an overlay or an exported LAN normally uses.
pub fn is_private(net: IpNet) -> bool {
    const PRIVATE: [&str; 9] = [
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "::1/128",
        "fc00::/7",
    ];
    PRIVATE
        .iter()
        .filter_map(|p| p.parse::<IpNet>().ok())
        .any(|p| p.contains(&net))
}

/// Upper bound on routes plus gateway entries in one plan.
const MAX_ENTRIES: usize = 1024;

pub fn valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl Plan {
    pub fn validate(&self) -> Result<(), PlanError> {
        if !valid_ifname(&self.tun.name) {
            return Err(PlanError::IfName(self.tun.name.clone()));
        }
        if let Some(g) = &self.gateway {
            if !valid_ifname(&g.lan_iface) {
                return Err(PlanError::IfName(g.lan_iface.clone()));
            }
        }
        if !(1280..=9000).contains(&self.tun.mtu) {
            return Err(PlanError::Mtu(self.tun.mtu));
        }
        if self.tun.addrs.is_empty() {
            return Err(PlanError::NoAddr);
        }
        // The helper does not trust the daemon: nothing it installs, forwards
        // or allows may amount to a default route.
        let gateway = self.gateway.iter().flat_map(|g| {
            g.exports
                .iter()
                .map(|e| e.cidr)
                .chain(g.lan_allows.iter().map(|a| a.daddr))
        });
        for net in self.routes.iter().map(|r| r.dst).chain(gateway) {
            if net.prefix_len() < 8 {
                return Err(PlanError::TooBroad(net.to_string()));
            }
        }
        if let Some(d) = &self.dns {
            if d.domain.split('.').any(str::is_empty)
                || d.domain.len() > 100
                || !d
                    .domain
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
            {
                return Err(PlanError::Domain(d.domain.clone()));
            }
        }
        Ok(())
    }

    /// The operator's allow list: every destination the plan routes or
    /// forwards must be inside one of `only`. Empty means no extra limit.
    pub fn check_allowed(&self, only: &[IpNet]) -> Result<(), PlanError> {
        if only.is_empty() {
            return Ok(());
        }
        let gateway = self.gateway.iter().flat_map(|g| {
            g.exports
                .iter()
                .map(|e| e.cidr)
                .chain(g.lan_allows.iter().map(|a| a.daddr))
        });
        match self
            .routes
            .iter()
            .map(|r| r.dst)
            .chain(gateway)
            .find(|n| !only.iter().any(|p| p.contains(n)))
        {
            Some(n) => Err(PlanError::NotAllowed(n.to_string())),
            None => Ok(()),
        }
    }

    /// Where the plan may point host traffic. Without this a compromised daemon
    /// could steer public destinations or DNS into the tunnel.
    pub fn check_scope(&self, allow_public: bool) -> Result<(), PlanError> {
        for a in &self.tun.addrs {
            if a.prefix_len() != a.max_prefix_len() {
                return Err(PlanError::TunAddr(a.to_string()));
            }
        }
        let gateway: Vec<IpNet> = self
            .gateway
            .iter()
            .flat_map(|g| {
                g.exports
                    .iter()
                    .map(|e| e.cidr)
                    .chain(g.lan_allows.iter().map(|a| a.daddr))
            })
            .collect();
        let entries = self.routes.len() + gateway.len() + self.tun.addrs.len();
        if entries > MAX_ENTRIES {
            return Err(PlanError::TooMany(entries));
        }
        if allow_public {
            return Ok(());
        }
        let resolver = self.dns.as_ref().map(|d| IpNet::from(d.server.ip()));
        let all = self
            .routes
            .iter()
            .map(|r| r.dst)
            .chain(gateway)
            .chain(self.tun.addrs.iter().copied())
            .chain(resolver);
        match all.into_iter().find(|n| !is_private(*n)) {
            Some(n) => Err(PlanError::Public(n.to_string())),
            None => Ok(()),
        }
    }
}
