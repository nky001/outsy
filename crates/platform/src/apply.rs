//! Idempotent, journaled reconciliation of host networking.
//!
//! Ownership rules (nothing else is ever modified or deleted):
//!   * routes   - the kernel route protocol tag `ROUTE_PROTO`
//!   * firewall - the single table `inet outsy`
//!   * tunnel   - the interface named in the journal, with its ifindex
//!   * sysctl   - forwarding flags, previous values recorded before change
//!   * DNS      - the per-link resolver settings of the owned tunnel
//!
//! Order matters: tunnel, firewall deny rules, routes, forwarding, DNS. A
//! failure at any step triggers `recover`, which re-applies the last
//! committed plan if it is still valid or closes forwarding entirely.

use crate::exec::{ExecError, Runner};
use crate::nft;
use crate::plan::*;
use ipnet::IpNet;
use outsy_policy::{boottime_secs, wall_secs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("{0}")]
    Exec(#[from] ExecError),
    #[error("invalid plan: {0}")]
    Plan(#[from] PlanError),
    #[error("plan expired or older than the revocation floor ({0})")]
    NotCurrent(String),
    #[error("host changed since preview (expected {expected}, now {now}); preview again")]
    StalePlan { expected: String, now: String },
    #[error("interface {0} exists but is not owned by Outsy; refusing to touch it")]
    Foreign(String),
    #[error("route conflict: {0}")]
    Conflict(String),
    #[error("journal: {0}")]
    Journal(String),
    #[error("injected failure after {0}")]
    Injected(String),
    #[error("repair needed: {0}")]
    Repair(String),
    #[error("no staged plan {0}")]
    NoStaged(String),
}

impl ApplyError {
    pub fn code(&self) -> &'static str {
        match self {
            ApplyError::Conflict(_) => "route_conflict",
            ApplyError::StalePlan { .. } | ApplyError::NotCurrent(_) => "stale",
            ApplyError::Plan(_) => "invalid",
            ApplyError::Foreign(_) | ApplyError::Repair(_) => "repair_needed",
            _ => "failed",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Staged {
    pub plan: Plan,
    pub prior: Option<Plan>,
    /// Deadline on CLOCK_BOOTTIME. A reboot resets that clock, which the
    /// helper treats as "deadline passed".
    pub deadline_boot: u64,
    pub boot_at_stage: u64,
}

impl Default for Plan {
    fn default() -> Self {
        Plan {
            id: String::new(),
            generation: 0,
            valid_until: 0,
            tun: TunSpec {
                name: "outsy0".into(),
                mtu: 1380,
                addrs: vec![],
                owner_uid: None,
            },
            routes: vec![],
            gateway: None,
            dns: None,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Journal {
    pub committed: Option<Plan>,
    pub staged: Option<Staged>,
    pub tun_intent: Option<String>,
    pub tun: Option<(String, u32)>,
    pub sysctl_prev: Option<(String, String)>,
    /// Minimum policy generation that may ever be (re)applied. Raised by the
    /// daemon on revocation so a rollback cannot resurrect old access.
    pub floor: u64,
    pub dns_link: Option<String>,
    /// Set when safe recovery cannot be proven; affected forwarding stays closed.
    pub repair: Option<String>,
    pub closed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepStatus {
    Applied,
    Unchanged,
    Skipped(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Report {
    pub steps: Vec<(String, StepStatus)>,
    pub conflicts: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Preview {
    pub changes: Vec<String>,
    pub conflicts: Vec<String>,
    pub host_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Status {
    pub committed: Option<String>,
    pub generation: Option<u64>,
    pub staged: Option<String>,
    pub tun_present: bool,
    pub owned_routes: Vec<String>,
    pub missing_routes: Vec<String>,
    pub firewall_present: bool,
    pub forwarding: bool,
    pub floor: u64,
    pub closed: bool,
    pub repair: Option<String>,
}

pub struct Applier<R: Runner> {
    pub run: R,
    path: PathBuf,
    pub j: Journal,
    /// Set by the operator (never by the daemon) to permit public prefixes.
    pub allow_public: bool,
    /// When not empty, routes and gateway entries must fall inside these.
    pub only: Vec<IpNet>,
}

fn fnv(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

fn norm(dst: &str) -> Option<IpNet> {
    if dst == "default" {
        return None;
    }
    IpNet::from_str(dst).ok().or_else(|| {
        std::net::IpAddr::from_str(dst).ok().map(|a| match a {
            std::net::IpAddr::V4(a) => IpNet::V4(ipnet::Ipv4Net::new(a, 32).unwrap_or_default()),
            std::net::IpAddr::V6(a) => IpNet::V6(ipnet::Ipv6Net::new(a, 128).unwrap_or_default()),
        })
    })
}

fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

#[derive(Debug, Clone)]
struct HostRoute {
    dst: Option<IpNet>,
    raw: String,
    dev: String,
    proto: String,
    prefsrc: Option<String>,
}

impl<R: Runner> Applier<R> {
    pub fn open(run: R, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let j = match std::fs::read_to_string(&path) {
            Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| Journal {
                repair: Some(format!(
                    "journal unreadable ({e}); keeping forwarding closed"
                )),
                closed: true,
                ..Default::default()
            }),
            Err(_) => Journal::default(),
        };
        Self {
            run,
            path,
            j,
            allow_public: false,
            only: vec![],
        }
    }

    fn save(&self) -> Result<(), ApplyError> {
        let tmp = self.path.with_extension("tmp");
        let body =
            serde_json::to_vec_pretty(&self.j).map_err(|e| ApplyError::Journal(e.to_string()))?;
        let mut f = std::fs::File::create(&tmp).map_err(|e| ApplyError::Journal(e.to_string()))?;
        f.write_all(&body)
            .map_err(|e| ApplyError::Journal(e.to_string()))?;
        f.sync_all()
            .map_err(|e| ApplyError::Journal(e.to_string()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| ApplyError::Journal(e.to_string()))?;
        if let Some(dir) = self.path.parent() {
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }

    #[allow(unused_variables)]
    fn fault(&self, step: &str) -> Result<(), ApplyError> {
        #[cfg(feature = "fault-injection")]
        if std::env::var("OUTSY_FAULT").ok().as_deref() == Some(step) {
            // one-shot per helper process so recovery itself can run
            std::env::remove_var("OUTSY_FAULT");
            return Err(ApplyError::Injected(step.to_string()));
        }
        Ok(())
    }

    // ------------------------------------------------------------ host facts

    fn ip_json(&self, args: &[&str]) -> Result<serde_json::Value, ApplyError> {
        let mut a = vec!["-j"];
        a.extend_from_slice(args);
        let out = self.run.run("ip", &a, None)?;
        Ok(serde_json::from_str(&out).unwrap_or(serde_json::Value::Null))
    }

    fn host_routes(&self, v6: bool) -> Result<Vec<HostRoute>, ApplyError> {
        let v = self.ip_json(&[
            if v6 { "-6" } else { "-4" },
            "route",
            "show",
            "table",
            "main",
        ])?;
        let mut out = vec![];
        for r in v.as_array().cloned().unwrap_or_default() {
            let raw = r
                .get("dst")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            out.push(HostRoute {
                dst: norm(&raw),
                dev: r
                    .get("dev")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                proto: r
                    .get("protocol")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                prefsrc: r
                    .get("prefsrc")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string()),
                raw,
            });
        }
        Ok(out)
    }

    fn is_owned_proto(p: &str) -> bool {
        p == ROUTE_PROTO.to_string()
    }

    fn link_exists(&self, name: &str) -> Result<Option<(u32, String)>, ApplyError> {
        match self.ip_json(&["-d", "link", "show", "dev", name]) {
            Ok(v) => Ok(v.as_array().and_then(|a| a.first()).map(|l| {
                let idx = l.get("ifindex").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                let kind = l
                    .get("linkinfo")
                    .and_then(|x| x.get("info_kind"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                (idx, kind)
            })),
            Err(ApplyError::Exec(ExecError::Failed { .. })) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn host_digest(&self) -> Result<String, ApplyError> {
        let mut s = String::new();
        for v6 in [false, true] {
            let mut rs: Vec<String> = self
                .host_routes(v6)?
                .into_iter()
                .filter(|r| !Self::is_owned_proto(&r.proto))
                .map(|r| format!("{}|{}|{}", r.raw, r.dev, r.proto))
                .collect();
            rs.sort();
            s.push_str(&rs.join("\n"));
        }
        Ok(fnv(&s))
    }

    fn conflicts(&self, plan: &Plan) -> Result<Vec<String>, ApplyError> {
        let mut out = vec![];
        for v6 in [false, true] {
            let host = self.host_routes(v6)?;
            for want in plan
                .routes
                .iter()
                .filter(|r| matches!(r.dst, IpNet::V6(_)) == v6)
            {
                for h in &host {
                    if Self::is_owned_proto(&h.proto) || h.dev == plan.tun.name {
                        continue;
                    }
                    let Some(d) = h.dst else { continue };
                    if overlaps(&d, &want.dst) {
                        out.push(format!(
                            "{} overlaps existing route {} via {} (proto {}); choose another alias pool or remove the host route",
                            want.dst,
                            h.raw,
                            h.dev,
                            if h.proto.is_empty() { "static" } else { &h.proto }
                        ));
                    }
                }
            }
        }
        Ok(out)
    }

    // --------------------------------------------------------------- preview

    pub fn preview(&self, plan: &Plan) -> Result<Preview, ApplyError> {
        plan.validate()?;
        plan.check_scope(self.allow_public)?;
        plan.check_allowed(&self.only)?;
        let mut changes = vec![];
        match self.link_exists(&plan.tun.name)? {
            None => changes.push(format!(
                "create tunnel {} (mtu {})",
                plan.tun.name, plan.tun.mtu
            )),
            Some(_)
                if self
                    .j
                    .tun
                    .as_ref()
                    .map(|t| t.0 != plan.tun.name)
                    .unwrap_or(true) =>
            {
                changes.push(format!(
                    "REFUSE: {} exists and is not owned by Outsy",
                    plan.tun.name
                ))
            }
            Some(_) => changes.push(format!("keep tunnel {}", plan.tun.name)),
        }
        let (add, del) = self.route_diff(plan)?;
        for r in &add {
            changes.push(format!("add route {r}"));
        }
        for r in &del {
            changes.push(format!("remove route {r}"));
        }
        changes.push(
            "replace firewall table 'inet outsy' atomically (deny by default for the tunnel)"
                .into(),
        );
        if plan.gateway.is_some() {
            changes.push("enable IP forwarding (previous value recorded for restore)".into());
        }
        if let Some(d) = &plan.dns {
            changes.push(format!(
                "route DNS suffix {} to {} on link {} only",
                d.domain, d.server, plan.tun.name
            ));
        }
        Ok(Preview {
            changes,
            conflicts: self.conflicts(plan)?,
            host_digest: self.host_digest()?,
        })
    }

    // ----------------------------------------------------------------- apply

    fn check_current(&self, plan: &Plan) -> Result<(), ApplyError> {
        if plan.valid_until <= wall_secs() {
            return Err(ApplyError::NotCurrent(format!(
                "valid_until {} has passed",
                plan.valid_until
            )));
        }
        if plan.generation < self.j.floor {
            return Err(ApplyError::NotCurrent(format!(
                "generation {} < floor {}",
                plan.generation, self.j.floor
            )));
        }
        Ok(())
    }

    pub fn apply(
        &mut self,
        plan: &Plan,
        expect_digest: Option<&str>,
        confirm_within: Option<u64>,
    ) -> Result<Report, ApplyError> {
        plan.validate()?;
        plan.check_scope(self.allow_public)?;
        plan.check_allowed(&self.only)?;
        self.check_current(plan)?;
        if let Some(r) = &self.j.repair {
            // A fresh, valid plan clears a repair state; an unreadable journal does not.
            if r.starts_with("journal unreadable") {
                return Err(ApplyError::Repair(r.clone()));
            }
            self.j.repair = None;
        }
        if let Some(exp) = expect_digest {
            let now = self.host_digest()?;
            if now != exp {
                return Err(ApplyError::StalePlan {
                    expected: exp.into(),
                    now,
                });
            }
        }
        let conflicts = self.conflicts(plan)?;
        if !conflicts.is_empty() {
            return Err(ApplyError::Conflict(conflicts.join("; ")));
        }
        let prior = self.j.committed.clone();
        if let Some(secs) = confirm_within {
            let boot = boottime_secs();
            self.j.staged = Some(Staged {
                plan: plan.clone(),
                prior: prior.clone(),
                deadline_boot: boot + secs,
                boot_at_stage: boot,
            });
            self.save()?;
        }
        match self.apply_steps(plan) {
            Ok(rep) => {
                if confirm_within.is_none() {
                    self.j.committed = Some(plan.clone());
                    self.j.closed = false;
                    self.save()?;
                }
                Ok(rep)
            }
            Err(e) => {
                // Partial application can never grant access: fall back to the
                // last committed plan if still valid, otherwise close.
                self.j.staged = None;
                let _ = self.save();
                let _ = self.recover();
                Err(e)
            }
        }
    }

    fn apply_steps(&mut self, plan: &Plan) -> Result<Report, ApplyError> {
        let mut rep = Report::default();
        let s = self.ensure_tun(&plan.tun)?;
        rep.steps.push(("tunnel".into(), s));
        self.fault("tunnel")?;
        self.run
            .run("nft", &["-f", "-"], Some(&nft::ruleset(plan)))?;
        rep.steps.push(("firewall".into(), StepStatus::Applied));
        self.fault("firewall")?;
        let s = self.reconcile_routes(plan)?;
        rep.steps.push(("routes".into(), s));
        self.fault("routes")?;
        let s = self.set_forwarding(plan.gateway.is_some())?;
        rep.steps.push(("forwarding".into(), s));
        self.fault("forwarding")?;
        let s = self.set_dns(plan)?;
        rep.steps.push(("dns".into(), s));
        self.fault("dns")?;
        Ok(rep)
    }

    fn ensure_tun(&mut self, spec: &TunSpec) -> Result<StepStatus, ApplyError> {
        let mut changed = false;
        match self.link_exists(&spec.name)? {
            Some((idx, kind)) => {
                let owned = self
                    .j
                    .tun
                    .as_ref()
                    .map(|t| t.0 == spec.name && t.1 == idx)
                    .unwrap_or(false);
                let adoptable =
                    self.j.tun_intent.as_deref() == Some(spec.name.as_str()) && kind == "tun";
                if !owned && !adoptable {
                    return Err(ApplyError::Foreign(spec.name.clone()));
                }
                if !owned {
                    self.j.tun = Some((spec.name.clone(), idx));
                    self.j.tun_intent = None;
                    self.save()?;
                }
            }
            None => {
                // Record intent first: if we crash between creating the device
                // and recording its ifindex, recovery can still adopt it.
                self.j.tun_intent = Some(spec.name.clone());
                self.j.tun = None;
                self.save()?;
                #[cfg(target_os = "linux")]
                let made = crate::tun::open_tun(&spec.name, spec.owner_uid)
                    .map(drop)
                    .map_err(|e| e.to_string());
                #[cfg(not(target_os = "linux"))]
                let made: Result<(), String> = Err("TUN devices are Linux-only".into());
                made.map_err(|e| ApplyError::Exec(ExecError::Spawn("tun".into(), e)))?;
                self.fault("tun_create")?;
                let (idx, _) = self
                    .link_exists(&spec.name)?
                    .ok_or_else(|| ApplyError::Repair("tunnel vanished after creation".into()))?;
                self.j.tun = Some((spec.name.clone(), idx));
                self.j.tun_intent = None;
                self.save()?;
                self.fault("tun_owned")?;
                changed = true;
            }
        }
        self.run.run(
            "ip",
            &[
                "link",
                "set",
                "dev",
                &spec.name,
                "mtu",
                &spec.mtu.to_string(),
                "up",
            ],
            None,
        )?;
        // addresses: add missing, remove extras (we own the whole interface)
        let cur = self.ip_json(&["addr", "show", "dev", &spec.name])?;
        let mut have: BTreeSet<String> = BTreeSet::new();
        for l in cur.as_array().cloned().unwrap_or_default() {
            for a in l
                .get("addr_info")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default()
            {
                if a.get("scope").and_then(|s| s.as_str()) == Some("link") {
                    continue;
                }
                if let (Some(ip), Some(len)) = (
                    a.get("local").and_then(|x| x.as_str()),
                    a.get("prefixlen").and_then(|x| x.as_u64()),
                ) {
                    have.insert(format!("{ip}/{len}"));
                }
            }
        }
        let want: BTreeSet<String> = spec.addrs.iter().map(|a| a.to_string()).collect();
        for a in want.difference(&have) {
            self.run
                .run("ip", &["addr", "add", a, "dev", &spec.name], None)?;
            changed = true;
        }
        for a in have.difference(&want) {
            self.run
                .run("ip", &["addr", "del", a, "dev", &spec.name], None)?;
            changed = true;
        }
        Ok(if changed {
            StepStatus::Applied
        } else {
            StepStatus::Unchanged
        })
    }

    fn owned_routes(&self) -> Result<Vec<HostRoute>, ApplyError> {
        let mut v = self.host_routes(false)?;
        v.extend(self.host_routes(true)?);
        Ok(v.into_iter()
            .filter(|r| Self::is_owned_proto(&r.proto))
            .collect())
    }

    fn route_diff(&self, plan: &Plan) -> Result<(Vec<IpNet>, Vec<IpNet>), ApplyError> {
        let owned = self.owned_routes()?;
        let mut have: BTreeSet<IpNet> = BTreeSet::new();
        for r in owned.iter().filter(|r| r.dev == plan.tun.name) {
            let Some(d) = r.dst else { continue };
            // a route whose source hint differs is treated as missing
            let ok = match plan.routes.iter().find(|w| w.dst == d) {
                Some(w) => r.prefsrc == w.src.map(|s| s.to_string()),
                None => true,
            };
            if ok {
                have.insert(d);
            }
        }
        let want: BTreeSet<IpNet> = plan.routes.iter().map(|r| r.dst).collect();
        let stray: Vec<IpNet> = owned
            .iter()
            .filter_map(|r| r.dst)
            .filter(|d| !want.contains(d))
            .collect();
        Ok((want.difference(&have).cloned().collect(), stray))
    }

    fn reconcile_routes(&mut self, plan: &Plan) -> Result<StepStatus, ApplyError> {
        let (add, del) = self.route_diff(plan)?;
        let proto = ROUTE_PROTO.to_string();
        for d in &del {
            let fam = if matches!(d, IpNet::V6(_)) {
                "-6"
            } else {
                "-4"
            };
            self.run.run(
                "ip",
                &[fam, "route", "del", &d.to_string(), "proto", &proto],
                None,
            )?;
        }
        for d in &add {
            let want = plan.routes.iter().find(|r| r.dst == *d);
            let fam = if matches!(d, IpNet::V6(_)) {
                "-6"
            } else {
                "-4"
            };
            let dst = d.to_string();
            let src = want.and_then(|w| w.src).map(|s| s.to_string());
            let mut a: Vec<&str> = vec![
                fam,
                "route",
                "replace",
                &dst,
                "dev",
                &plan.tun.name,
                "proto",
                &proto,
            ];
            if let Some(s) = &src {
                a.push("src");
                a.push(s);
            }
            self.run.run("ip", &a, None)?;
        }
        Ok(if add.is_empty() && del.is_empty() {
            StepStatus::Unchanged
        } else {
            StepStatus::Applied
        })
    }

    fn read_sysctl(path: &str) -> String {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .trim()
            .to_string()
    }

    fn set_forwarding(&mut self, want: bool) -> Result<StepStatus, ApplyError> {
        const V4: &str = "/proc/sys/net/ipv4/ip_forward";
        const V6: &str = "/proc/sys/net/ipv6/conf/all/forwarding";
        if want {
            if self.j.sysctl_prev.is_none() {
                self.j.sysctl_prev = Some((Self::read_sysctl(V4), Self::read_sysctl(V6)));
                self.save()?;
            }
            let mut changed = false;
            for p in [V4, V6] {
                if Self::read_sysctl(p) != "1" {
                    std::fs::write(p, "1")
                        .map_err(|e| ApplyError::Exec(ExecError::Spawn(p.into(), e.to_string())))?;
                    changed = true;
                }
            }
            Ok(if changed {
                StepStatus::Applied
            } else {
                StepStatus::Unchanged
            })
        } else {
            self.restore_forwarding()
        }
    }

    fn restore_forwarding(&mut self) -> Result<StepStatus, ApplyError> {
        if let Some((a, b)) = self.j.sysctl_prev.clone() {
            let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", a);
            let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", b);
            self.j.sysctl_prev = None;
            self.save()?;
            Ok(StepStatus::Applied)
        } else {
            Ok(StepStatus::Unchanged)
        }
    }

    pub(crate) fn set_dns(&mut self, plan: &Plan) -> Result<StepStatus, ApplyError> {
        let Some(d) = &plan.dns else {
            return self.revert_dns();
        };
        if !self.run.shares_host_links() {
            return Ok(StepStatus::Skipped(
                "separate network namespace: the host's systemd-resolved is left alone".into(),
            ));
        }
        let link = &plan.tun.name;
        match self.run.run("resolvectl", &["dns", link, &d.server.to_string()], None) {
            Ok(_) => {
                self.run.run("resolvectl", &["domain", link, &format!("~{}", d.domain)], None)?;
                self.j.dns_link = Some(link.clone());
                self.save()?;
                Ok(StepStatus::Applied)
            }
            Err(ExecError::Spawn(..)) | Err(ExecError::Failed { .. }) => Ok(StepStatus::Skipped(
                "no systemd-resolved on this host: point your resolver at the Outsy DNS address for the suffix (see `outsy doctor`)".into(),
            )),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn revert_dns(&mut self) -> Result<StepStatus, ApplyError> {
        if let Some(l) = self.j.dns_link.take() {
            if self.run.shares_host_links() {
                let _ = self.run.run("resolvectl", &["revert", &l], None);
            }
            self.save()?;
            return Ok(StepStatus::Applied);
        }
        Ok(StepStatus::Unchanged)
    }

    // ------------------------------------------------------- confirm/rollback

    pub fn confirm(&mut self, id: &str) -> Result<(), ApplyError> {
        match self.j.staged.take() {
            Some(s) if s.plan.id == id => {
                self.j.committed = Some(s.plan);
                self.j.closed = false;
                self.save()
            }
            other => {
                self.j.staged = other;
                Err(ApplyError::NoStaged(id.into()))
            }
        }
    }

    /// Called periodically and at startup. Rolls back an unconfirmed plan whose
    /// deadline passed (or whose boot clock reset), revalidating the prior
    /// plan against the current floor and expiry first.
    pub fn watchdog(&mut self) -> Result<Option<String>, ApplyError> {
        let Some(s) = self.j.staged.clone() else {
            return Ok(None);
        };
        let boot = boottime_secs();
        let rebooted = boot < s.boot_at_stage;
        if !rebooted && boot < s.deadline_boot {
            return Ok(None);
        }
        self.j.staged = None;
        self.save()?;
        let msg = self.restore_prior(s.prior)?;
        Ok(Some(format!(
            "plan {} was not confirmed in time: {msg}",
            s.plan.id
        )))
    }

    fn restore_prior(&mut self, prior: Option<Plan>) -> Result<String, ApplyError> {
        match prior {
            Some(p) if self.check_current(&p).is_ok() => {
                self.apply_steps(&p)?;
                self.j.committed = Some(p.clone());
                self.j.closed = false;
                self.save()?;
                Ok(format!("restored plan {}", p.id))
            }
            Some(p) => {
                let why = self
                    .check_current(&p)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                self.close()?;
                self.j.committed = None;
                self.j.repair = Some(format!(
                    "prior plan {} can no longer be proven safe ({why}); forwarding stays closed until a fresh plan is applied",
                    p.id
                ));
                self.save()?;
                Ok("prior plan is no longer authorized; forwarding closed".into())
            }
            None => {
                self.close()?;
                Ok("no prior plan; forwarding closed".into())
            }
        }
    }

    pub fn raise_floor(&mut self, floor: u64) -> Result<(), ApplyError> {
        if floor > self.j.floor {
            self.j.floor = floor;
            self.save()?;
        }
        Ok(())
    }

    // -------------------------------------------------------------- recovery

    /// Bring the host to a state that is either the last valid committed plan
    /// or closed. Idempotent; safe to call at any time.
    pub fn recover(&mut self) -> Result<String, ApplyError> {
        // Test builds only: recovery must not use up the one-shot fault that
        // was armed for the next plan.
        #[cfg(feature = "fault-injection")]
        let armed = std::env::var_os("OUTSY_FAULT");
        #[cfg(feature = "fault-injection")]
        std::env::remove_var("OUTSY_FAULT");
        let result = self.recover_committed();
        #[cfg(feature = "fault-injection")]
        if let Some(v) = armed {
            std::env::set_var("OUTSY_FAULT", v);
        }
        result
    }

    fn recover_committed(&mut self) -> Result<String, ApplyError> {
        if self.j.staged.is_some() {
            if let Some(m) = self.watchdog()? {
                return Ok(m);
            }
            return Ok("staged plan awaiting confirmation".into());
        }
        match self.j.committed.clone() {
            Some(p) if self.check_current(&p).is_ok() => {
                self.apply_steps(&p)?;
                self.j.closed = false;
                self.save()?;
                Ok(format!("reconciled plan {}", p.id))
            }
            Some(p) => {
                self.close()?;
                self.j.committed = None;
                self.j.repair = Some(format!(
                    "plan {} expired or revoked; forwarding closed until a fresh plan is applied",
                    p.id
                ));
                self.save()?;
                Ok("committed plan no longer valid; closed".into())
            }
            None => {
                if self.j.tun.is_some()
                    || self.j.tun_intent.is_some()
                    || !self.owned_routes()?.is_empty()
                {
                    self.close()?;
                }
                Ok("nothing committed".into())
            }
        }
    }

    /// Remove access without removing the tunnel: owned routes go, the
    /// firewall table is replaced by a drop-everything-for-the-tunnel table,
    /// forwarding is restored to its previous value.
    pub fn close(&mut self) -> Result<(), ApplyError> {
        let tun = self
            .j
            .tun
            .as_ref()
            .map(|t| t.0.clone())
            .or(self.j.tun_intent.clone())
            .unwrap_or_else(|| "outsy0".into());
        let proto = ROUTE_PROTO.to_string();
        for r in self.owned_routes()? {
            if let Some(d) = r.dst {
                let fam = if matches!(d, IpNet::V6(_)) {
                    "-6"
                } else {
                    "-4"
                };
                let _ = self.run.run(
                    "ip",
                    &[fam, "route", "del", &d.to_string(), "proto", &proto],
                    None,
                );
            }
        }
        self.run
            .run("nft", &["-f", "-"], Some(&nft::closed_ruleset(&tun)))?;
        self.restore_forwarding()?;
        self.revert_dns()?;
        self.j.closed = true;
        self.save()
    }

    /// Remove everything Outsy owns. Foreign objects are never touched.
    pub fn teardown(&mut self) -> Result<Report, ApplyError> {
        let mut rep = Report::default();
        let _ = self.close();
        let _ = self
            .run
            .run("nft", &["delete", "table", "inet", NFT_TABLE], None);
        rep.steps.push(("firewall".into(), StepStatus::Applied));
        if let Some((name, idx)) = self.j.tun.clone() {
            match self.link_exists(&name)? {
                Some((cur, _)) if cur == idx => {
                    self.run.run("ip", &["link", "del", "dev", &name], None)?;
                    rep.steps.push(("tunnel".into(), StepStatus::Applied));
                }
                Some(_) => rep
                    .notes
                    .push(format!("{name} now has a different ifindex; left alone")),
                None => {}
            }
        } else if let Some(name) = self.j.tun_intent.clone() {
            if let Some((_, kind)) = self.link_exists(&name)? {
                if kind == "tun" {
                    self.run.run("ip", &["link", "del", "dev", &name], None)?;
                } else {
                    rep.notes
                        .push(format!("{name} exists but is not a tun device; left alone"));
                }
            }
        }
        self.j = Journal {
            floor: self.j.floor,
            ..Default::default()
        };
        self.save()?;
        Ok(rep)
    }

    pub fn status(&self) -> Result<Status, ApplyError> {
        let owned = self.owned_routes()?;
        let desired = self.j.committed.clone();
        let have: BTreeSet<IpNet> = owned.iter().filter_map(|r| r.dst).collect();
        let missing = desired
            .as_ref()
            .map(|p| {
                p.routes
                    .iter()
                    .map(|r| r.dst)
                    .filter(|d| !have.contains(d))
                    .map(|d| d.to_string())
                    .collect()
            })
            .unwrap_or_default();
        let fw = self
            .run
            .run("nft", &["list", "table", "inet", NFT_TABLE], None)
            .is_ok();
        let tun_present = match &self.j.tun {
            Some((n, idx)) => self
                .link_exists(n)?
                .map(|(i, _)| i == *idx)
                .unwrap_or(false),
            None => false,
        };
        Ok(Status {
            committed: desired.as_ref().map(|p| p.id.clone()),
            generation: desired.as_ref().map(|p| p.generation),
            staged: self.j.staged.as_ref().map(|s| s.plan.id.clone()),
            tun_present,
            owned_routes: have.iter().map(|d| d.to_string()).collect(),
            missing_routes: missing,
            firewall_present: fw,
            forwarding: Self::read_sysctl("/proc/sys/net/ipv4/ip_forward") == "1",
            floor: self.j.floor,
            closed: self.j.closed,
            repair: self.j.repair.clone(),
        })
    }

    /// True when the host no longer matches the committed plan (route removed,
    /// firewall table gone, tunnel deleted).
    pub fn drifted(&self) -> Result<bool, ApplyError> {
        if self.j.committed.is_none() || self.j.staged.is_some() {
            return Ok(false);
        }
        let s = self.status()?;
        Ok(!s.missing_routes.is_empty() || !s.firewall_present || !s.tun_present)
    }
}
