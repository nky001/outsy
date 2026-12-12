//! The forwarding decision engine. Pure and synchronous: it looks at one
//! packet at a time, consults the current compiled policy and per-peer flow
//! state, and either rewrites the packet in place or says why it was dropped.
//!
//! Every non-reply packet is authorized again against the *current* policy,
//! so revoking a grant stops an established connection at its next packet
//! regardless of what DNS or catalog data applications have cached.

use crate::flow::{FlowTable, Timeouts, Tuple};
use crate::packet::{self, Malformed, Parsed, Side};
use arc_swap::ArcSwap;
use ipnet::IpNet;
use outsy_model::*;
use outsy_policy::{Compiled, Lease, Reason, Target};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    Malformed,
    Fragment,
    ExtensionHeader,
    UnsupportedProto,
    UnsupportedIcmp,
    NoRoute,
    NotMember,
    SourceSpoof,
    NotMyExport,
    Denied,
    NoFlow,
    FlowTableFull,
    PolicyExpired,
    LoopToSelf,
    /// IPv6 on a path that cannot carry a 1280-byte inner packet.
    Ipv6Unavailable,
    TooBig,
}

const N_REASONS: usize = 16;

impl DropReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            DropReason::Malformed => "malformed",
            DropReason::Fragment => "fragment",
            DropReason::ExtensionHeader => "extension_header",
            DropReason::UnsupportedProto => "unsupported_proto",
            DropReason::UnsupportedIcmp => "unsupported_icmp",
            DropReason::NoRoute => "no_route",
            DropReason::NotMember => "not_member",
            DropReason::SourceSpoof => "source_spoof",
            DropReason::NotMyExport => "not_my_export",
            DropReason::Denied => "denied",
            DropReason::NoFlow => "no_flow",
            DropReason::FlowTableFull => "flow_table_full",
            DropReason::PolicyExpired => "policy_expired",
            DropReason::LoopToSelf => "loop_to_self",
            DropReason::Ipv6Unavailable => "ipv6_unavailable",
            DropReason::TooBig => "too_big",
        }
    }
    fn idx(&self) -> usize {
        *self as usize
    }
    pub const ALL: [DropReason; N_REASONS] = [
        DropReason::Malformed,
        DropReason::Fragment,
        DropReason::ExtensionHeader,
        DropReason::UnsupportedProto,
        DropReason::UnsupportedIcmp,
        DropReason::NoRoute,
        DropReason::NotMember,
        DropReason::SourceSpoof,
        DropReason::NotMyExport,
        DropReason::Denied,
        DropReason::NoFlow,
        DropReason::FlowTableFull,
        DropReason::PolicyExpired,
        DropReason::LoopToSelf,
        DropReason::Ipv6Unavailable,
        DropReason::TooBig,
    ];
}

impl From<Malformed> for DropReason {
    fn from(m: Malformed) -> Self {
        match m {
            Malformed::Fragment => DropReason::Fragment,
            Malformed::ExtensionHeader => DropReason::ExtensionHeader,
            Malformed::UnsupportedProto(_) => DropReason::UnsupportedProto,
            Malformed::UnsupportedIcmp(_) => DropReason::UnsupportedIcmp,
            _ => DropReason::Malformed,
        }
    }
}

#[derive(Default)]
pub struct Stats {
    drops: [AtomicU64; N_REASONS],
    pub forwarded_out: AtomicU64,
    pub forwarded_in: AtomicU64,
}

impl Stats {
    /// Count a drop decided outside the engine (path-dependent size limits).
    pub fn count_drop(&self, r: DropReason) {
        self.drops[r.idx()].fetch_add(1, Ordering::Relaxed);
    }
    pub fn drop_count(&self, r: DropReason) -> u64 {
        self.drops[r.idx()].load(Ordering::Relaxed)
    }
    pub fn snapshot(&self) -> Vec<(&'static str, u64)> {
        DropReason::ALL
            .iter()
            .map(|r| (r.as_str(), self.drop_count(*r)))
            .filter(|(_, n)| *n > 0)
            .collect()
    }
}

/// What the daemon should do after a drop, beyond discarding the packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    pub reason: DropReason,
    /// Human detail for the local audit log (grant id, address...).
    pub detail: String,
}

fn dropped(reason: DropReason, detail: impl Into<String>) -> Dropped {
    Dropped {
        reason,
        detail: detail.into(),
    }
}

#[derive(Debug)]
pub struct PeerFlows {
    pub id: String,
    inner: Mutex<FlowPair>,
}

#[derive(Debug)]
struct FlowPair {
    /// Replies we expect from the peer to flows *we* started.
    initiated: FlowTable,
    /// Replies we expect from the LAN to flows the *peer* started.
    accepted: FlowTable,
}

pub struct Engine {
    me: String,
    policy: ArcSwap<Compiled>,
    lease: ArcSwap<Option<Lease>>,
    authz: Mutex<String>,
    peers: RwLock<HashMap<String, Arc<PeerFlows>>>,
    cap: usize,
    timeouts: Timeouts,
    pub stats: Stats,
}

fn authz_digest(c: &Compiled) -> String {
    // Everything that changes who may do what; excludes generation and
    // validity dates so a routine lease renewal keeps established flows.
    let mut nodes: Vec<_> = c.nodes.values().collect();
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    format!(
        "{:?}|{:?}|{:?}|{:?}",
        nodes, c.policy.grants, c.policy.services, c.policy.sites
    )
}

impl Engine {
    pub fn new(
        me: impl Into<String>,
        c: Arc<Compiled>,
        lease: Lease,
        cap: usize,
        timeouts: Timeouts,
    ) -> Self {
        let authz = authz_digest(&c);
        Self {
            me: me.into(),
            policy: ArcSwap::from(c),
            lease: ArcSwap::from_pointee(Some(lease)),
            authz: Mutex::new(authz),
            peers: RwLock::new(HashMap::new()),
            cap,
            timeouts,
            stats: Stats::default(),
        }
    }

    pub fn me(&self) -> &str {
        &self.me
    }

    pub fn policy(&self) -> Arc<Compiled> {
        self.policy.load_full()
    }

    pub fn lease_remaining(&self) -> u64 {
        self.lease
            .load()
            .as_ref()
            .map(|l| l.remaining())
            .unwrap_or(0)
    }

    /// Install a new accepted policy. Flow state is kept when authorization is
    /// unchanged and for members that remain; otherwise flushed.
    pub fn set_policy(&self, c: Arc<Compiled>, lease: Lease) {
        let digest = authz_digest(&c);
        let flush = {
            let mut cur = self.authz.lock().unwrap_or_else(|e| e.into_inner());
            let changed = *cur != digest;
            *cur = digest;
            changed
        };
        // Switch first, then flush: the other way round a packet judged by the
        // old policy could recreate a flow after the flush.
        self.policy.store(c.clone());
        self.lease.store(Arc::new(Some(lease)));
        {
            let mut peers = self.peers.write().unwrap_or_else(|e| e.into_inner());
            peers.retain(|id, _| c.is_member(id));
            if flush {
                for p in peers.values() {
                    let mut g = p.inner.lock().unwrap_or_else(|e| e.into_inner());
                    g.initiated.clear();
                    g.accepted.clear();
                }
            }
        }
    }

    /// Stop honoring temporary grants that have ended, and end the flows they
    /// allowed. Time comes from the lease (boot-time clock), so moving the wall
    /// clock back does not prolong access. Returns how many grants ended.
    pub fn expire_grants(&self) -> usize {
        let cur = self.policy.load_full();
        let Some(next) = cur.next_grant_expiry() else {
            return 0;
        };
        let Some(lease) = **self.lease.load() else {
            return 0;
        };
        let now = cur.policy.expires_at.saturating_sub(lease.remaining());
        if next > now {
            return 0;
        }
        let mut c = (*cur).clone();
        let n = c.expire_grants(now);
        self.set_policy(Arc::new(c), lease);
        n
    }

    /// Fail closed: after this every packet is dropped until a policy is set.
    pub fn expire_now(&self) {
        self.lease.store(Arc::new(None));
    }

    pub fn peer(&self, id: &str) -> Arc<PeerFlows> {
        if let Some(p) = self.peers.read().unwrap_or_else(|e| e.into_inner()).get(id) {
            return p.clone();
        }
        let mut w = self.peers.write().unwrap_or_else(|e| e.into_inner());
        w.entry(id.to_string())
            .or_insert_with(|| {
                Arc::new(PeerFlows {
                    id: id.to_string(),
                    inner: Mutex::new(FlowPair {
                        initiated: FlowTable::new(self.cap, self.timeouts),
                        accepted: FlowTable::new(self.cap, self.timeouts),
                    }),
                })
            })
            .clone()
    }

    pub fn forget_peer(&self, id: &str) {
        self.peers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }

    fn count(&self, d: &Dropped) {
        self.stats.drops[d.reason.idx()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn live(&self) -> bool {
        self.lease
            .load()
            .as_ref()
            .map(|l| !l.expired())
            .unwrap_or(false)
    }

    /// Packet read from the local TUN, headed for a peer. May rewrite the
    /// source (LAN address -> alias) on replies. Returns the peer to send to.
    pub fn outbound(&self, pkt: &mut [u8], now: Instant) -> Result<Arc<PeerFlows>, Dropped> {
        let r = self.outbound_inner(pkt, now);
        match &r {
            Ok(_) => {
                self.stats.forwarded_out.fetch_add(1, Ordering::Relaxed);
            }
            Err(d) => self.count(d),
        }
        r
    }

    fn outbound_inner(&self, pkt: &mut [u8], now: Instant) -> Result<Arc<PeerFlows>, Dropped> {
        if !self.live() {
            return Err(dropped(DropReason::PolicyExpired, "no valid policy lease"));
        }
        let p = packet::parse(pkt).map_err(|m| dropped(m.into(), format!("{m:?}")))?;
        let c = self.policy.load();
        let me = c
            .nodes
            .get(&self.me)
            .ok_or_else(|| dropped(DropReason::NotMember, "this node is not in policy"))?;
        let my_site = me.site.as_deref();

        // Where does the destination live?
        enum Dest<'a> {
            Alias {
                site: &'a str,
                export: &'a str,
                real: Ipv4Addr,
            },
            Overlay(&'a Node),
            V6 {
                site: &'a str,
                export: &'a str,
            },
        }
        let dest = match p.dst {
            IpAddr::V4(d) => {
                if let Some((m, real)) = c.resolve_alias(d) {
                    Dest::Alias {
                        site: &m.site,
                        export: &m.export,
                        real,
                    }
                } else if let Some(n) = c.node_by_overlay(p.dst) {
                    Dest::Overlay(n)
                } else {
                    return Err(dropped(
                        DropReason::NoRoute,
                        format!("{d} is not an alias or overlay address"),
                    ));
                }
            }
            IpAddr::V6(_) => {
                if let Some(n) = c.node_by_overlay(p.dst) {
                    Dest::Overlay(n)
                } else if let Some((s, e)) = v6_export(&c, p.dst) {
                    Dest::V6 {
                        site: &s.id,
                        export: &e.id,
                    }
                } else {
                    return Err(dropped(
                        DropReason::NoRoute,
                        format!("{} is not routed by Outsy", p.dst),
                    ));
                }
            }
        };

        match dest {
            Dest::Overlay(n) => {
                // Only replies are valid toward a node's overlay address.
                if n.id == self.me {
                    return Err(dropped(DropReason::LoopToSelf, "destination is this node"));
                }
                let peer = self.peer(&n.id);
                let mut g = peer.inner.lock().unwrap_or_else(|e| e.into_inner());
                let t = Tuple {
                    proto: p.proto,
                    src: p.src,
                    sport: p.sport,
                    dst: p.dst,
                    dport: p.dport,
                };
                if !g.accepted.hit(&t, now) {
                    return Err(dropped(
                        DropReason::NoFlow,
                        format!("unsolicited {:?} toward {}", p.proto, n.name),
                    ));
                }
                drop(g);
                // The LAN host answered from its real address; present the
                // alias the peer knows it by.
                if let (IpAddr::V4(src), Some(site)) = (p.src, my_site) {
                    if let Some(e) = c.export_of_real(site, p.src) {
                        if let Some(alias) = c.alias_for(site, &e.id, src) {
                            packet::rewrite_v4(pkt, &p, Side::Src, alias);
                        }
                    }
                }
                Ok(peer)
            }
            Dest::Alias { site, export, real } => {
                if Some(site) == my_site {
                    return Err(dropped(
                        DropReason::LoopToSelf,
                        "alias belongs to this node's own site",
                    ));
                }
                let gw = c.policy.gateway_of(site).ok_or_else(|| {
                    dropped(DropReason::NoRoute, format!("site {site} has no gateway"))
                })?;
                self.initiate(&c, me, gw, &p, site, export, IpAddr::V4(real), now)
            }
            Dest::V6 { site, export } => {
                if Some(site) == my_site {
                    return Err(dropped(
                        DropReason::LoopToSelf,
                        "prefix belongs to this node's own site",
                    ));
                }
                let gw = c.policy.gateway_of(site).ok_or_else(|| {
                    dropped(DropReason::NoRoute, format!("site {site} has no gateway"))
                })?;
                self.initiate(&c, me, gw, &p, site, export, p.dst, now)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn initiate(
        &self,
        c: &Compiled,
        me: &Node,
        gw: &Node,
        p: &Parsed,
        site: &str,
        export: &str,
        real: IpAddr,
        now: Instant,
    ) -> Result<Arc<PeerFlows>, Dropped> {
        let who = c.principals_of(me);
        let t = Target {
            site,
            export: Some(export),
            addr: real,
            proto: Some(p.proto),
            port: if p.proto == Proto::Icmp {
                None
            } else {
                Some(p.dport)
            },
            service: None,
        };
        let d = c.decide(&who, Action::Connect, &t);
        if !d.allow {
            return Err(dropped(
                DropReason::Denied,
                format!("{:?} toward {real} in {site}", d.reason),
            ));
        }
        let peer = self.peer(&gw.id);
        let mut g = peer.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.still_current(c)?;
        let reply = Tuple {
            proto: p.proto,
            src: p.dst,
            sport: p.dport,
            dst: p.src,
            dport: p.sport,
        };
        if !g.initiated.expect(reply, now) {
            return Err(dropped(
                DropReason::FlowTableFull,
                "too many live flows to this peer",
            ));
        }
        drop(g);
        Ok(peer)
    }

    /// Call with the peer's flow lock held, before remembering a flow that `c`
    /// allowed. `set_policy` switches the policy before it takes that lock to
    /// flush, so a flow is either recorded before the flush or refused here.
    pub(crate) fn still_current(&self, c: &Compiled) -> Result<(), Dropped> {
        if std::ptr::eq(Arc::as_ptr(&self.policy.load()), c) {
            return Ok(());
        }
        Err(dropped(
            DropReason::Denied,
            "policy changed while this packet was being checked",
        ))
    }

    /// Packet received from an authenticated peer. On success the packet is
    /// ready to write to the local TUN (destination rewritten for initiations).
    pub fn inbound(&self, from: &str, pkt: &mut [u8], now: Instant) -> Result<(), Dropped> {
        let r = self.inbound_inner(from, pkt, now);
        match &r {
            Ok(()) => {
                self.stats.forwarded_in.fetch_add(1, Ordering::Relaxed);
            }
            Err(d) => self.count(d),
        }
        r
    }

    fn inbound_inner(&self, from: &str, pkt: &mut [u8], now: Instant) -> Result<(), Dropped> {
        if !self.live() {
            return Err(dropped(DropReason::PolicyExpired, "no valid policy lease"));
        }
        let p = packet::parse(pkt).map_err(|m| dropped(m.into(), format!("{m:?}")))?;
        let c = self.policy.load();
        let node = c
            .nodes
            .get(from)
            .ok_or_else(|| dropped(DropReason::NotMember, format!("{from} not in policy")))?;
        let me = c
            .nodes
            .get(&self.me)
            .ok_or_else(|| dropped(DropReason::NotMember, "this node is not in policy"))?;
        let peer = self.peer(from);

        // 1. A reply to something we started?
        {
            let mut g = peer.inner.lock().unwrap_or_else(|e| e.into_inner());
            let t = Tuple {
                proto: p.proto,
                src: p.src,
                sport: p.sport,
                dst: p.dst,
                dport: p.dport,
            };
            if g.initiated.hit(&t, now) {
                // anti-spoof: the destination must be our own overlay address
                let ok = match p.dst {
                    IpAddr::V4(a) => a == me.overlay_v4,
                    IpAddr::V6(a) => a == me.overlay_v6,
                };
                if ok {
                    return Ok(());
                }
            }
        }

        // 2. A new flow from the peer toward one of our exports.
        let src_ok = match p.src {
            IpAddr::V4(a) => a == node.overlay_v4,
            IpAddr::V6(a) => a == node.overlay_v6,
        } || node
            .source_prefixes
            .iter()
            .any(|n: &IpNet| n.contains(&p.src));
        if !src_ok {
            return Err(dropped(
                DropReason::SourceSpoof,
                format!("{} presented source {}", node.name, p.src),
            ));
        }
        let my_site = me.site.as_deref().filter(|s| {
            c.policy
                .gateway_of(s)
                .map(|g| g.id == me.id)
                .unwrap_or(false)
        });
        let Some(site) = my_site else {
            return Err(dropped(
                DropReason::NotMyExport,
                "this node exports nothing",
            ));
        };
        let (real, export_id): (IpAddr, String) = match p.dst {
            IpAddr::V4(d) => match c.resolve_alias(d) {
                Some((m, real)) if m.site == site => (IpAddr::V4(real), m.export.clone()),
                _ => {
                    return Err(dropped(
                        DropReason::NotMyExport,
                        format!("{d} is not an alias of this site"),
                    ))
                }
            },
            IpAddr::V6(_) => match v6_export(&c, p.dst) {
                Some((s, e)) if s.id == site => (p.dst, e.id.clone()),
                _ => {
                    return Err(dropped(
                        DropReason::NotMyExport,
                        format!("{} is not an export of this site", p.dst),
                    ))
                }
            },
        };
        let who = c.principals_of(node);
        let t = Target {
            site,
            export: Some(&export_id),
            addr: real,
            proto: Some(p.proto),
            port: if p.proto == Proto::Icmp {
                None
            } else {
                Some(p.dport)
            },
            service: None,
        };
        let d = c.decide(&who, Action::Connect, &t);
        if !d.allow {
            let why = match d.reason {
                Reason::DeniedBy(g) => format!("denied by {g}"),
                _ => "no grant".to_string(),
            };
            return Err(dropped(
                DropReason::Denied,
                format!("{} -> {real}:{} {:?}: {why}", node.name, p.dport, p.proto),
            ));
        }
        // Expect the LAN host's answer: real:dport -> peer overlay:sport.
        {
            let mut g = peer.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.still_current(&c)?;
            let reply = Tuple {
                proto: p.proto,
                src: real,
                sport: p.dport,
                dst: p.src,
                dport: p.sport,
            };
            if !g.accepted.expect(reply, now) {
                return Err(dropped(
                    DropReason::FlowTableFull,
                    "too many live flows from this peer",
                ));
            }
        }
        if let IpAddr::V4(r) = real {
            packet::rewrite_v4(pkt, &p, Side::Dst, r);
        }
        Ok(())
    }
}

fn v6_export(c: &Compiled, ip: IpAddr) -> Option<(&Site, &Export)> {
    for s in &c.policy.sites {
        for e in &s.exports {
            if matches!(e.cidr, IpNet::V6(_)) && e.cidr.contains(&ip) {
                return Some((s, e));
            }
        }
    }
    None
}
