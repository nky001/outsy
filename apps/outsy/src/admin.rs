//! Offline operator commands. They edit a draft policy kept next to the
//! tenant secrets and produce signed snapshots; nothing here needs a daemon.

use crate::fail;
use ipnet::IpNet;
use outsy_model::*;
use outsy_node::ipc::JSON_SCHEMA;
use outsy_node::state::write_atomic;
use outsy_policy::{allocate_alias, impact, validate, wall_secs, Compiled};
use outsy_trust::{IssuerCredential, JoinToken, SignedPolicy, TenantSecrets};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

pub struct Admin {
    pub dir: PathBuf,
}

impl Admin {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
    fn p(&self, f: &str) -> PathBuf {
        self.dir.join(f)
    }
    pub fn secrets(&self) -> TenantSecrets {
        let s = std::fs::read_to_string(self.p("tenant.json")).unwrap_or_else(|_| {
            fail(
                Code::NotFound,
                &format!(
                    "no tenant in {}: run `outsy network init` first (or pass --admin-dir)",
                    self.dir.display()
                ),
            )
        });
        let s = if outsy_trust::is_sealed(&s) {
            outsy_trust::unseal(&s, &passphrase())
                .unwrap_or_else(|e| fail(Code::AuthFailed, &format!("tenant.json: {e}")))
        } else {
            s
        };
        TenantSecrets::from_json(&s)
            .unwrap_or_else(|e| fail(Code::Invalid, &format!("tenant.json: {e}")))
    }
    /// Serialize operators: every command that reads the draft holds an
    /// exclusive lock until it exits, so concurrent enrollments cannot lose updates.
    fn lock(&self) {
        use std::sync::atomic::{AtomicBool, Ordering};
        // One lock per process: a second open() would block on our own lock.
        static HELD: AtomicBool = AtomicBool::new(false);
        if HELD.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.p(".lock"))
        {
            // Blocks until other operators are done; the file is leaked so the lock lives for the process.
            if f.lock().is_ok() {
                std::mem::forget(f);
            }
        }
    }
    /// Never sign a generation at or below one already seen elsewhere.
    pub fn raise_generation(&self, seen: u64) {
        let mut p = self.draft();
        if seen > p.generation {
            p.generation = seen;
            self.save_draft(&p);
        }
    }
    pub fn draft(&self) -> Policy {
        self.lock();
        let s = std::fs::read_to_string(self.p("draft.json"))
            .unwrap_or_else(|_| fail(Code::NotFound, "no draft policy: run `outsy network init`"));
        serde_json::from_str(&s)
            .unwrap_or_else(|e| fail(Code::Invalid, &format!("draft.json: {e}")))
    }
    pub fn save_draft(&self, p: &Policy) {
        let s = serde_json::to_string_pretty(p).unwrap_or_default();
        write_atomic(&self.p("draft.json"), s.as_bytes(), false)
            .unwrap_or_else(|e| fail(Code::Invalid, &format!("write draft: {e}")));
    }
    pub fn issuer(&self) -> IssuerCredential {
        // Device certificates last 90 days, so the issuer is replaced while it
        // still has longer than that to live.
        let held: Option<IssuerCredential> = std::fs::read_to_string(self.p("issuer.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        // A network that went hybrid needs an issuer with an ML-DSA key too.
        let secrets = self.secrets();
        match held.filter(|i| {
            i.is_hybrid() == secrets.pq_seed.is_some()
                && outsy_trust::cert_days_left(&i.cert_pem)
                    .map(|d| d >= 90)
                    .unwrap_or(false)
        }) {
            Some(i) => i,
            None => {
                let i = secrets
                    .issue_issuer(365)
                    .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
                let s = serde_json::to_string_pretty(&i).unwrap_or_default();
                write_atomic(&self.p("issuer.json"), s.as_bytes(), true)
                    .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
                i
            }
        }
    }
}

/// The passphrase protecting `tenant.json`: `OUTSY_PASSPHRASE`, or asked for
/// once on a terminal. Never taken from the command line.
fn passphrase() -> String {
    static KEPT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    KEPT.get_or_init(|| {
        if let Ok(p) = std::env::var("OUTSY_PASSPHRASE") {
            return p;
        }
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            fail(
                Code::AuthFailed,
                "tenant.json is encrypted: set OUTSY_PASSPHRASE",
            );
        }
        dialoguer::Password::new()
            .with_prompt("Tenant passphrase")
            .interact()
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()))
    })
    .clone()
}

/// Encrypt an existing tenant's `tenant.json` in place.
pub fn network_encrypt(a: &Admin) {
    let text = std::fs::read_to_string(a.p("tenant.json")).unwrap_or_else(|_| {
        fail(
            Code::NotFound,
            "no tenant here: run `outsy network init` first",
        )
    });
    if outsy_trust::is_sealed(&text) {
        fail(Code::Invalid, "tenant.json is already encrypted");
    }
    let pass = match std::env::var("OUTSY_PASSPHRASE") {
        Ok(p) => p,
        Err(_) => dialoguer::Password::new()
            .with_prompt("New passphrase")
            .with_confirmation("Repeat it", "the two did not match")
            .interact()
            .unwrap_or_else(|_| {
                fail(
                    Code::Invalid,
                    "set OUTSY_PASSPHRASE or run this on a terminal",
                )
            }),
    };
    write_tenant(a, &text, &pass);
    println!("tenant.json is now encrypted; without the passphrase it cannot be recovered");
}

/// Give an existing tenant its ML-DSA key. Nodes pin it from the next policy.
pub fn network_add_pq(a: &Admin) {
    let mut sec = a.secrets();
    if sec.pq_seed.is_some() {
        fail(Code::Invalid, "this network already signs with ML-DSA-65");
    }
    sec.add_pq();
    let sealed =
        std::fs::read_to_string(a.p("tenant.json")).is_ok_and(|t| outsy_trust::is_sealed(&t));
    if sealed {
        write_tenant(a, &sec.to_json(), &passphrase());
    } else {
        write_atomic(&a.p("tenant.json"), sec.to_json().as_bytes(), true)
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    }
    let b = sec.bundle();
    write_atomic(
        &a.p("trust.json"),
        serde_json::to_string_pretty(&b)
            .unwrap_or_default()
            .as_bytes(),
        false,
    )
    .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    println!("ML-DSA-65 key added; new fingerprint {}", b.fingerprint());
    println!("sign and publish the policy to move nodes over; issue operator keys again");
    println!("leave the coordinator's trust.json as it is: it takes the key from that policy");
    println!("run `outsy admin export-control` again so the coordinator issues hybrid (ECDSA + ML-DSA-65) device certificates; members move over at their next check");
    println!("once every member has one, `outsy admin network require-hybrid` refuses classical certificates");
}

/// Require (or stop requiring) ML-DSA-65 device authentication, in the draft.
pub fn network_require_hybrid(a: &Admin, off: bool) {
    let mut p = a.draft();
    if off {
        p.min_profile = SecurityProfile::HybridStrict;
        a.save_draft(&p);
        println!(
            "classical device certificates accepted again once this draft is signed and published"
        );
        return;
    }
    if a.secrets().pq_seed.is_none() {
        fail(
            Code::Invalid,
            "this network has no ML-DSA-65 key: run `outsy network add-pq` first",
        );
    }
    p.min_profile = SecurityProfile::HybridAuth;
    a.save_draft(&p);
    println!("once signed and published, every node refuses peers without an ML-DSA-65 key vouched for by the root, and drops sessions with them");
    println!("members whose certificate is still classical are cut off until they renew: check `outsy status` on each first");
    println!("coordinator and relay certificates must be hybrid too: reissue any made before `add-pq` with `outsy service issue`");
}

fn write_tenant(a: &Admin, json: &str, pass: &str) {
    if pass.chars().count() < 8 {
        fail(Code::Invalid, "the passphrase needs at least 8 characters");
    }
    let sealed =
        outsy_trust::seal(json, pass).unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    write_atomic(&a.p("tenant.json"), sealed.as_bytes(), true)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
}

pub fn network_init(
    a: &Admin,
    dns_suffix: &str,
    overlay: &str,
    alias_pool: &str,
    overlay_v6: Option<&str>,
    hybrid: bool,
) {
    if a.p("tenant.json").exists() {
        fail(
            Code::Invalid,
            &format!(
                "{} already holds a tenant; refusing to overwrite its secrets",
                a.dir.display()
            ),
        );
    }
    let mut sec = TenantSecrets::generate().unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    if hybrid {
        sec.add_pq();
    }
    let v6 = overlay_v6.map(|s| s.to_string()).unwrap_or_else(|| {
        let r = outsy_trust::random_bytes::<5>();
        format!(
            "fd{:02x}:{:02x}{:02x}:{:02x}{:02x}::/48",
            r[0], r[1], r[2], r[3], r[4]
        )
    });
    let p = Policy {
        version: POLICY_VERSION,
        tenant: sec.tenant.clone(),
        generation: 0,
        issued_at: 0,
        expires_at: 0,
        dns_suffix: dns_suffix.into(),
        overlay_v4: overlay
            .parse()
            .unwrap_or_else(|e| fail(Code::Invalid, &format!("--overlay: {e}"))),
        alias_pool_v4: alias_pool
            .parse()
            .unwrap_or_else(|e| fail(Code::Invalid, &format!("--alias-pool: {e}"))),
        overlay_v6: v6
            .parse()
            .unwrap_or_else(|e| fail(Code::Invalid, &format!("--overlay-v6: {e}"))),
        min_profile: SecurityProfile::HybridStrict,
        sites: vec![],
        nodes: vec![],
        invites: vec![],
        grants: vec![],
        services: vec![],
        retired_aliases: vec![],
        revoked_nodes: vec![],
        revoked_operators: vec![],
        control: vec![],
        trial: None,
        pq_signer: None,
    };
    std::fs::create_dir_all(&a.dir).unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    let chosen = std::env::var("OUTSY_PASSPHRASE").ok().or_else(|| {
        std::io::IsTerminal::is_terminal(&std::io::stdin())
            .then(|| {
                dialoguer::Password::new()
                    .with_prompt("Passphrase for the tenant keys (empty: store unencrypted)")
                    .with_confirmation("Repeat it", "the two did not match")
                    .allow_empty_password(true)
                    .interact()
                    .ok()
            })
            .flatten()
            .filter(|p| !p.is_empty())
    });
    let encrypted = chosen.is_some();
    match chosen {
        Some(pass) => write_tenant(a, &sec.to_json(), &pass),
        None => write_atomic(&a.p("tenant.json"), sec.to_json().as_bytes(), true)
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string())),
    }
    a.save_draft(&p);
    let b = sec.bundle();
    write_atomic(
        &a.p("trust.json"),
        serde_json::to_string_pretty(&b)
            .unwrap_or_default()
            .as_bytes(),
        false,
    )
    .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    println!("tenant {} created in {}", sec.tenant, a.dir.display());
    println!("trust bundle: {}", a.p("trust.json").display());
    println!(
        "fingerprint (verify out of band when enrolling a device): {}",
        b.fingerprint()
    );
    println!("keep tenant.json offline: it holds the root CA key and the policy signing key");
    if !encrypted {
        println!(
            "it is not encrypted: run `outsy network encrypt` to protect it with a passphrase"
        );
    }
}

fn site_id(name: &str) -> String {
    format!("s-{name}")
}

pub fn site_create(a: &Admin, name: &str, endpoints: &[SocketAddr]) {
    if !valid_label(name) {
        fail(
            Code::Invalid,
            &format!("'{name}' is not a valid site name (lowercase letters, digits, '-')"),
        );
    }
    let mut p = a.draft();
    if p.site_by_name(name).is_some() {
        fail(Code::Invalid, &format!("site '{name}' already exists"));
    }
    p.sites.push(Site {
        id: site_id(name),
        name: name.into(),
        endpoints: endpoints.to_vec(),
        exports: vec![],
    });
    a.save_draft(&p);
    println!("site {name} ({}) created", site_id(name));
}

pub fn export_add(a: &Admin, site: &str, cidr: &str, interface: &str, id: &str, nat: bool) {
    let mut p = a.draft();
    let cidr: IpNet = cidr
        .parse()
        .unwrap_or_else(|e| fail(Code::Invalid, &format!("cidr: {e}")));
    let taken: Vec<_> = p
        .sites
        .iter()
        .flat_map(|s| s.exports.iter().filter_map(|e| e.alias))
        .collect();
    let alias = match cidr {
        IpNet::V4(n) => Some(
            allocate_alias(p.alias_pool_v4, n.prefix_len(), &taken, &p.retired_aliases)
                .unwrap_or_else(|| {
                    fail(
                        Code::Invalid,
                        "alias pool exhausted; enlarge --alias-pool for the tenant",
                    )
                }),
        ),
        IpNet::V6(_) => None,
    };
    let Some(s) = p.sites.iter_mut().find(|s| s.name == site) else {
        fail(Code::NotFound, &format!("no site '{site}'"))
    };
    if s.exports.iter().any(|e| e.id == id) {
        fail(
            Code::Invalid,
            &format!("site {site} already has an export '{id}'"),
        );
    }
    s.exports.push(Export {
        id: id.into(),
        cidr,
        alias,
        interface: interface.into(),
        nat,
    });
    a.save_draft(&p);
    match alias {
        Some(al) => println!("export {site}/{id}: {cidr} reachable by other nodes as {al}"),
        None => println!("export {site}/{id}: {cidr} (IPv6, routed natively)"),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn service_add(
    a: &Admin,
    site: &str,
    export: &str,
    name: &str,
    addr: &str,
    port: u16,
    proto: Proto,
    dns_sd: Option<String>,
    device: Option<String>,
) {
    if !valid_label(name) {
        fail(
            Code::Invalid,
            &format!("'{name}' is not a valid service label"),
        );
    }
    let mut p = a.draft();
    let Some(s) = p.site_by_name(site) else {
        fail(Code::NotFound, &format!("no site '{site}'"))
    };
    let sid = s.id.clone();
    let addr = addr
        .parse()
        .unwrap_or_else(|e| fail(Code::Invalid, &format!("addr: {e}")));
    let Some(ex) = s.exports.iter().find(|e| e.id == export) else {
        fail(
            Code::NotFound,
            &format!("site {site} has no export '{export}'"),
        )
    };
    if !ex.cidr.contains(&addr) {
        fail(
            Code::Invalid,
            &format!("{addr} is outside export {export} ({})", ex.cidr),
        );
    }
    if p.services.iter().any(|x| x.site == sid && x.name == name) {
        fail(
            Code::Invalid,
            &format!("site {site} already has a service '{name}'"),
        );
    }
    p.services.push(Service {
        id: format!("svc-{site}-{name}"),
        name: name.into(),
        site: sid,
        export: export.into(),
        addr,
        port,
        proto,
        dns_sd,
        device_identity: device,
    });
    a.save_draft(&p);
    println!("service {name}.{site}.{} -> {addr}:{port}", p.dns_suffix);
}

fn next_overlay(p: &Policy) -> (Ipv4Addr, Ipv6Addr) {
    let base4 = u32::from(p.overlay_v4.network());
    let base6 = u128::from(p.overlay_v6.network());
    let used: Vec<Ipv4Addr> = p
        .nodes
        .iter()
        .map(|n| n.overlay_v4)
        .chain(p.invites.iter().map(|i| i.overlay_v4))
        .collect();
    let mut n = 1u32;
    loop {
        let c = Ipv4Addr::from(base4 + n);
        if !p.overlay_v4.contains(&c) {
            fail(Code::Invalid, "overlay pool exhausted");
        }
        if !used.contains(&c) {
            return (c, Ipv6Addr::from(base6 + n as u128));
        }
        n += 1;
    }
}

/// Sign a device CSR offline: the node joins policy and receives its chain.
#[allow(clippy::too_many_arguments)]
/// Where `identity init --hybrid` puts the ML-DSA request for a CSR.
pub fn pq_request_path(csr: &Path) -> PathBuf {
    let mut name = csr.as_os_str().to_owned();
    name.push(".pq");
    PathBuf::from(name)
}

/// The ML-DSA request beside a CSR, if the device made one.
pub fn read_pq_request(csr: &Path) -> Option<outsy_trust::hybrid::PqRequest> {
    let path = pq_request_path(csr);
    let text = std::fs::read_to_string(&path).ok()?;
    Some(
        serde_json::from_str(&text)
            .unwrap_or_else(|e| fail(Code::Invalid, &format!("{}: {e}", path.display()))),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn node_issue(
    a: &Admin,
    csr_pem: &str,
    pq: Option<&outsy_trust::hybrid::PqRequest>,
    name: &str,
    role: Role,
    site: Option<&str>,
    groups: Vec<String>,
    out: Option<&Path>,
) {
    if !valid_label(name) {
        fail(Code::Invalid, &format!("'{name}' is not a valid node name"));
    }
    let mut p = a.draft();
    let site_id_v = match (role, site) {
        (Role::Gateway, Some(s)) => Some(
            p.site_by_name(s)
                .map(|x| x.id.clone())
                .unwrap_or_else(|| fail(Code::NotFound, &format!("no site '{s}'"))),
        ),
        (Role::Gateway, None) => fail(Code::Invalid, "a gateway needs --site"),
        (Role::Roaming, Some(_)) => fail(Code::Invalid, "roaming nodes do not belong to a site"),
        (Role::Roaming, None) => None,
    };
    let iss = a.issuer();
    if p.min_profile.requires_pq_auth() && pq.is_none() {
        fail(
            Code::Invalid,
            "this network requires hybrid certificates: run `outsy identity init --hybrid` on the device and bring its .pq file with the CSR",
        );
    }
    let chain_leaf = iss
        .sign_csr_hybrid(csr_pem, 90, pq)
        .unwrap_or_else(|e| fail(Code::Invalid, &format!("csr: {e}")));
    let der = outsy_trust::pem_to_der(&chain_leaf)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    let id = outsy_trust::node_id_from_cert(&der)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    // The same device under the same name is a renewal: a new certificate, with
    // nothing in the policy to change.
    let renewal = p.nodes.iter().any(|n| n.id == id && n.name == name);
    if renewal {
        let chain = format!("{chain_leaf}{}", iss.cert_pem);
        match out {
            Some(f) => write_atomic(f, chain.as_bytes(), false)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string())),
            None => print!("{chain}"),
        }
        eprintln!(
            "certificate for {name} = {id} renewed; install it with `outsy identity install`"
        );
        return;
    }
    if p.nodes.iter().any(|n| n.id == id) {
        fail(Code::Invalid, &format!("{id} is already enrolled"));
    }
    if p.nodes.iter().any(|n| n.name == name) {
        fail(
            Code::Invalid,
            &format!("a node named '{name}' already exists"),
        );
    }
    let (v4, v6) = next_overlay(&p);
    p.nodes.push(Node {
        id: id.clone(),
        name: name.into(),
        role,
        site: site_id_v,
        groups,
        overlay_v4: v4,
        overlay_v6: v6,
        source_prefixes: vec![],
        invited: None,
    });
    a.save_draft(&p);
    let chain = format!("{chain_leaf}{}", iss.cert_pem);
    match out {
        Some(f) => write_atomic(f, chain.as_bytes(), false)
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string())),
        None => print!("{chain}"),
    }
    eprintln!("node {name} = {id} enrolled with overlay address {v4}; run `outsy policy sign` to publish it");
}

pub fn parse_principal(p: &Policy, s: &str) -> Principal {
    match s.split_once(':') {
        Some(("group", g)) => Principal::Group(g.into()),
        Some(("node", n)) => {
            let id = p
                .nodes
                .iter()
                .find(|x| x.name == n || x.id == n)
                .map(|x| x.id.clone())
                .unwrap_or_else(|| fail(Code::NotFound, &format!("no node '{n}'")));
            Principal::Node(id)
        }
        Some(("site-lan", s)) => Principal::SiteLan(
            p.site_by_name(s)
                .map(|x| x.id.clone())
                .unwrap_or_else(|| fail(Code::NotFound, &format!("no site '{s}'"))),
        ),
        _ => fail(
            Code::Invalid,
            &format!("principal '{s}': use group:<name>, node:<name|id> or site-lan:<site>"),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn grant_add(
    a: &Admin,
    effect: Effect,
    who: &[String],
    action: Action,
    site: &str,
    service: Option<&str>,
    cidr: Option<&str>,
    protos: Vec<Proto>,
    ports: Vec<PortRange>,
    valid_for: Option<&str>,
) {
    let mut p = a.draft();
    let sid = p
        .site_by_name(site)
        .map(|s| s.id.clone())
        .unwrap_or_else(|| fail(Code::NotFound, &format!("no site '{site}'")));
    let service = service.map(|n| {
        p.services
            .iter()
            .find(|s| s.site == sid && (s.name == n || s.id == n))
            .map(|s| s.id.clone())
            .unwrap_or_else(|| fail(Code::NotFound, &format!("site {site} has no service '{n}'")))
    });
    let principals: Vec<Principal> = who.iter().map(|w| parse_principal(&p, w)).collect();
    // One past the highest number in use, so ids stay unique after removals.
    let next = p
        .grants
        .iter()
        .filter_map(|g| g.id.strip_prefix('g')?.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
        + 1;
    let id = format!("g{next}");
    let expires_at = valid_for.map(|d| wall_secs() + parse_duration(d));
    if expires_at.is_some() && effect == Effect::Deny {
        fail(
            Code::Invalid,
            "a deny rule cannot be temporary: access would open silently when it ends",
        );
    }
    p.grants.push(Grant {
        id: id.clone(),
        effect,
        principals,
        action,
        resource: Resource {
            site: sid,
            export: None,
            cidr: cidr.map(|c| {
                c.parse()
                    .unwrap_or_else(|e| fail(Code::Invalid, &format!("cidr: {e}")))
            }),
            protos,
            ports,
            service,
        },
        expires_at,
    });
    a.save_draft(&p);
    match valid_for {
        Some(d) => println!("grant {id} added; it ends by itself in {d}, counted from now"),
        None => println!("grant {id} added"),
    }
}

fn span(secs: u64) -> String {
    match secs {
        0..=119 => format!("{secs}s"),
        120..=7199 => format!("{}m", secs / 60),
        7200..=172_799 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

fn describe_grant(p: &Policy, g: &Grant, now: u64) -> String {
    let who: Vec<String> = g
        .principals
        .iter()
        .map(|w| impact::describe_principal(p, w))
        .collect();
    let effect = if g.effect == Effect::Allow {
        "allow"
    } else {
        "deny"
    };
    let action = if g.action == Action::Connect {
        "connect"
    } else {
        "discover"
    };
    let until = match g.expires_at {
        Some(e) if e <= now => "  [ended]".to_string(),
        Some(e) => format!("  [ends in {}]", span(e - now)),
        None => String::new(),
    };
    format!(
        "{:<5} {effect} {} {action} {}{until}",
        g.id,
        who.join(", "),
        impact::describe_resource(p, &g.resource)
    )
}

pub fn grant_list(a: &Admin, json: bool) {
    let p = a.draft();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&p.grants).unwrap_or_default()
        );
        return;
    }
    if p.grants.is_empty() {
        println!("no grants: nobody can reach anything (deny by default)");
    }
    for g in &p.grants {
        println!("{}", describe_grant(&p, g, wall_secs()));
    }
}

pub fn grant_remove(a: &Admin, id: &str) {
    let mut p = a.draft();
    let Some(i) = p.grants.iter().position(|g| g.id == id) else {
        fail(
            Code::NotFound,
            &format!("no grant '{id}' (see `outsy grant list`)"),
        )
    };
    let text = describe_grant(&p, &p.grants[i], wall_secs());
    p.grants.remove(i);
    a.save_draft(&p);
    println!("removed: {text}");
}

pub fn service_remove(a: &Admin, site: &str, name: &str) {
    let mut p = a.draft();
    let sid = p
        .site_by_name(site)
        .map(|s| s.id.clone())
        .unwrap_or_else(|| fail(Code::NotFound, &format!("no site '{site}'")));
    let Some(i) = p
        .services
        .iter()
        .position(|s| s.site == sid && s.name == name)
    else {
        fail(
            Code::NotFound,
            &format!("site {site} has no service '{name}'"),
        )
    };
    let id = p.services[i].id.clone();
    let used: Vec<&str> = p
        .grants
        .iter()
        .filter(|g| g.resource.service.as_ref() == Some(&id))
        .map(|g| g.id.as_str())
        .collect();
    if !used.is_empty() {
        fail(
            Code::Invalid,
            &format!(
                "{name} is still named by {}: remove those grants first",
                used.join(", ")
            ),
        );
    }
    if a.guards().iter().any(|g| g.service.as_ref() == Some(&id)) {
        fail(
            Code::Invalid,
            &format!("a guard protects {name}: remove the guard first"),
        );
    }
    p.services.remove(i);
    a.save_draft(&p);
    println!("service {name} removed from {site}");
}

// ------------------------------------------------- guards, history, impact

impl Admin {
    /// Guardrails. An unreadable file stops the command: signing without the
    /// guards would be worse than not signing.
    pub fn guards(&self) -> Vec<impact::Guard> {
        match std::fs::read_to_string(self.p("guards.json")) {
            Ok(s) => serde_json::from_str(&s)
                .unwrap_or_else(|e| fail(Code::Invalid, &format!("guards.json: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => fail(Code::Invalid, &format!("guards.json: {e}")),
        }
    }

    fn save_guards(&self, g: &[impact::Guard]) {
        let s = serde_json::to_string_pretty(g).unwrap_or_default();
        write_atomic(&self.p("guards.json"), s.as_bytes(), false)
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    }

    pub fn history_file(&self, generation: u64) -> PathBuf {
        self.p("history").join(format!("{generation:08}.json"))
    }

    fn generations(&self) -> Vec<u64> {
        let mut v: Vec<u64> = std::fs::read_dir(self.p("history"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.strip_suffix(".json")?.parse().ok())
            .collect();
        v.sort_unstable();
        v
    }

    /// A past policy, checked against this tenant's own signature.
    fn past(&self, generation: u64) -> Policy {
        let f = self.history_file(generation);
        let text = std::fs::read_to_string(&f).unwrap_or_else(|_| {
            fail(
                Code::NotFound,
                &format!(
                    "generation {generation} is not in the history (see `outsy policy history`)"
                ),
            )
        });
        let signed: SignedPolicy = serde_json::from_str(&text)
            .unwrap_or_else(|e| fail(Code::Invalid, &format!("{}: {e}", f.display())));
        let mut bundle: outsy_trust::TrustBundle = std::fs::read_to_string(self.p("trust.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| {
                fail(
                    Code::NotFound,
                    "no readable trust.json in the admin directory",
                )
            });
        // Signed before the network had a second key: only the first can vouch.
        if signed.pq_signature.is_none() {
            bundle.pq_signer = None;
        }
        signed.verify(&bundle).unwrap_or_else(|e| {
            fail(
                Code::AuthFailed,
                &format!("generation {generation} in the history was altered: {e}"),
            )
        })
    }
}

fn compiled(p: &Policy) -> Compiled {
    Compiled::from_policy(p.clone(), &[], wall_secs())
}

pub fn guard_add(a: &Admin, who: &str, site: &str, service: Option<&str>, always: bool) {
    let p = a.draft();
    let sid = p
        .site_by_name(site)
        .map(|s| s.id.clone())
        .unwrap_or_else(|| fail(Code::NotFound, &format!("no site '{site}'")));
    let service = service.map(|n| {
        p.services
            .iter()
            .find(|s| s.site == sid && s.name == n)
            .map(|s| s.id.clone())
            .unwrap_or_else(|| fail(Code::NotFound, &format!("site {site} has no service '{n}'")))
    });
    let mut guards = a.guards();
    let next = guards
        .iter()
        .filter_map(|g| g.id.strip_prefix("guard")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
        + 1;
    let g = impact::Guard {
        id: format!("guard{next}"),
        who: parse_principal(&p, who),
        site: sid,
        service,
        always,
    };
    println!("{}: {}", g.id, describe_guard(&p, &g));
    let broken = impact::violations(&compiled(&p), std::slice::from_ref(&g));
    guards.push(g);
    a.save_guards(&guards);
    if !broken.is_empty() {
        println!("the current draft already breaks it and cannot be signed until fixed:");
        for b in broken {
            println!("  {b}");
        }
    }
}

fn describe_guard(p: &Policy, g: &impact::Guard) -> String {
    let target = Resource {
        site: g.site.clone(),
        service: g.service.clone(),
        ..Default::default()
    };
    let what = if g.service.is_some() {
        impact::describe_resource(p, &target)
    } else {
        format!(
            "anything at {}",
            p.site(&g.site).map(|s| s.name.as_str()).unwrap_or(&g.site)
        )
    };
    format!(
        "{} must {} be able to connect to {what}",
        impact::describe_principal(p, &g.who),
        if g.always { "always" } else { "never" }
    )
}

pub fn guard_list(a: &Admin, json: bool) {
    let (p, guards) = (a.draft(), a.guards());
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&guards).unwrap_or_default()
        );
        return;
    }
    if guards.is_empty() {
        println!(
            "no guards (add one with `outsy guard add --never group:contractors --site home`)"
        );
    }
    for g in &guards {
        println!("{}: {}", g.id, describe_guard(&p, g));
    }
}

pub fn guard_remove(a: &Admin, id: &str) {
    let _ = a.draft(); // takes the operator lock
    let mut guards = a.guards();
    let before = guards.len();
    guards.retain(|g| g.id != id);
    if guards.len() == before {
        fail(
            Code::NotFound,
            &format!("no guard '{id}' (see `outsy guard list`)"),
        );
    }
    a.save_guards(&guards);
    println!("{id} removed");
}

pub fn print_impact(i: &impact::Impact) {
    if i.is_empty() {
        println!("access: unchanged");
        return;
    }
    for (sign, list) in [("+", &i.gained), ("-", &i.lost)] {
        for x in list {
            println!(
                "  {sign} {} can {}{} {}",
                x.who,
                if sign == "-" { "no longer " } else { "" },
                if x.can == "connect" {
                    "connect to"
                } else {
                    "see"
                },
                x.what
            );
        }
    }
    println!("access: {} gained, {} lost", i.gained.len(), i.lost.len());
}

/// What signing the draft would change, compared with the last signed policy.
pub fn policy_diff(a: &Admin, since: Option<u64>, json: bool) {
    let p = a.draft();
    let old = match since.or_else(|| a.generations().last().copied()) {
        Some(g) => compiled(&a.past(g)),
        None => compiled(&Policy {
            grants: vec![],
            ..p.clone()
        }),
    };
    let new = compiled(&p);
    let i = impact::impact(&old, &new);
    let broken = impact::violations(&new, &a.guards());
    if json {
        println!(
            "{}",
            serde_json::json!({ "schema": JSON_SCHEMA, "gained": i.gained, "lost": i.lost, "guard_violations": broken })
        );
    } else {
        print_impact(&i);
        for b in &broken {
            println!("BLOCKED by {b}");
        }
    }
    if !broken.is_empty() {
        std::process::exit(Code::Invalid.exit_code());
    }
}

/// Everything anyone can reach under the draft.
pub fn policy_access(a: &Admin, service: Option<&str>, json: bool) {
    let all = impact::access(&compiled(&a.draft()));
    let rows: Vec<_> = all
        .into_iter()
        .filter(|x| {
            service
                .map(|s| {
                    x.what.starts_with(&format!("{s}."))
                        || x.what.starts_with(&format!("{s} "))
                        || x.what.contains("(network rule)")
                })
                .unwrap_or(true)
        })
        .collect();
    if json {
        println!(
            "{}",
            serde_json::json!({ "schema": JSON_SCHEMA, "access": rows })
        );
        return;
    }
    if rows.is_empty() {
        println!("nobody can reach {}", service.unwrap_or("anything"));
    }
    for x in rows {
        println!("{:<24} {:<8} {}", x.who, x.can, x.what);
    }
}

pub fn policy_history(a: &Admin, json: bool) {
    let gens = a.generations();
    let rows: Vec<Policy> = gens.iter().map(|g| a.past(*g)).collect();
    if json {
        let v: Vec<_> = rows.iter().map(|p| serde_json::json!({ "generation": p.generation, "issued_at": p.issued_at, "expires_at": p.expires_at, "grants": p.grants.len(), "revoked": p.revoked_nodes.len() })).collect();
        println!(
            "{}",
            serde_json::json!({ "schema": JSON_SCHEMA, "history": v })
        );
        return;
    }
    let now = wall_secs();
    for p in &rows {
        println!(
            "generation {:<5} signed {:>5} ago  {} sites, {} services, {} grants, {} revoked",
            p.generation,
            span(now.saturating_sub(p.issued_at)),
            p.sites.len(),
            p.services.len(),
            p.grants.len(),
            p.revoked_nodes.len()
        );
    }
    if rows.is_empty() {
        println!("nothing signed yet");
    }
}

/// Put the rules of an earlier generation back into the draft. Devices enrolled
/// since stay enrolled and revoked devices stay revoked.
pub fn policy_rollback(a: &Admin, generation: u64) {
    let cur = a.draft();
    let next = impact::restore_rules(&cur, &a.past(generation), wall_secs());
    print_impact(&impact::impact(&compiled(&cur), &compiled(&next)));
    a.save_draft(&next);
    println!("draft now has the rules of generation {generation}; revoked devices stay revoked. Run `outsy policy sign` to put it into effect");
}

pub fn revoke(a: &Admin, node: &str) {
    let mut p = a.draft();
    // A device enrolled through an invite is not in the draft's node list; the
    // operator names it by its node id (shown by `outsy status` on that device).
    let (name, id) = match p.nodes.iter().find(|n| n.name == node || n.id == node) {
        Some(n) => (n.name.clone(), n.id.clone()),
        None if node.starts_with("n-") => (node.to_string(), node.to_string()),
        None => fail(Code::NotFound, &format!("no node '{node}' in the draft; a device enrolled by invite is revoked by its node id (n-...)")),
    };
    p.nodes.retain(|x| x.id != id);
    if !p.revoked_nodes.contains(&id) {
        p.revoked_nodes.push(id.clone());
    }
    a.save_draft(&p);
    println!(
        "{name} ({id}) revoked in the draft; run `outsy policy sign` and deliver the new policy"
    );
}

pub fn parse_duration(s: &str) -> u64 {
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().unwrap_or_else(|_| {
        fail(
            Code::Invalid,
            &format!("duration '{s}': use e.g. 90s, 30m, 24h, 7d"),
        )
    });
    match unit {
        "" | "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86400,
        _ => fail(
            Code::Invalid,
            &format!("duration '{s}': use e.g. 90s, 30m, 24h, 7d"),
        ),
    }
}

/// The first problem with the draft's coordinator addresses, if any.
pub fn policy_check_control(p: &Policy) -> Option<String> {
    validate(p, wall_secs())
        .into_iter()
        .find(|i| i.path.starts_with("control"))
        .map(|i| i.to_string())
}

pub fn policy_check(p: &Policy) -> Vec<String> {
    validate(p, wall_secs())
        .into_iter()
        .map(|i| i.to_string())
        .collect()
}

pub fn policy_sign(a: &Admin, lease: &str, out: &Path) {
    let sec = a.secrets();
    let mut p = a.draft();
    p.generation += 1;
    p.trial = None;
    p.issued_at = wall_secs();
    p.expires_at = p.issued_at + parse_duration(lease);
    let issues = policy_check(&p);
    if !issues.is_empty() {
        eprintln!("policy is not valid:");
        for i in issues {
            eprintln!("  {i}");
        }
        std::process::exit(Code::Invalid.exit_code());
    }
    let new = compiled(&p);
    let broken = impact::violations(&new, &a.guards());
    if !broken.is_empty() {
        eprintln!("not signed: this policy breaks a guard");
        for b in broken {
            eprintln!("  {b}");
        }
        eprintln!("change the grants, or remove the guard with `outsy guard remove <id>` if it no longer applies");
        std::process::exit(Code::Invalid.exit_code());
    }
    // Ended temporary grants have no effect any more; do not carry them along.
    p.grants
        .retain(|g| g.expires_at.map(|e| e > p.issued_at).unwrap_or(true));
    let last = a.generations().last().copied();
    let signed = sec
        .sign_policy(&p)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    write_atomic(
        out,
        serde_json::to_string_pretty(&signed)
            .unwrap_or_default()
            .as_bytes(),
        false,
    )
    .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    a.save_draft(&p);
    println!(
        "generation {} signed, valid until +{}s, written to {}",
        p.generation,
        p.expires_at - p.issued_at,
        out.display()
    );
    println!("digest {}", signed.digest());
    write_atomic(
        &a.history_file(p.generation),
        serde_json::to_string_pretty(&signed)
            .unwrap_or_default()
            .as_bytes(),
        false,
    )
    .unwrap_or_else(|e| fail(Code::Invalid, &format!("history: {e}")));
    if let Some(g) = last {
        print_impact(&impact::impact(&compiled(&a.past(g)), &new));
    }
}

pub fn read_signed(path: &str) -> SignedPolicy {
    let s = if path == "-" {
        let mut b = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut b)
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
        b
    } else {
        std::fs::read_to_string(path)
            .unwrap_or_else(|e| fail(Code::NotFound, &format!("{path}: {e}")))
    };
    serde_json::from_str(&s)
        .unwrap_or_else(|e| fail(Code::Invalid, &format!("{path}: not a signed policy: {e}")))
}

/// What turns a bare invite into a join token.
pub struct TokenOpts {
    pub control: Vec<String>,
    pub server_name: String,
    pub app: Vec<(String, String)>,
}

/// Create an invite in the draft. The secret is printed once on stdout; only its
/// public half enters policy.
#[allow(clippy::too_many_arguments)]
pub fn invite_create(
    a: &Admin,
    name: &str,
    role: Role,
    site: Option<&str>,
    groups: Vec<String>,
    valid_for: &str,
    out: Option<&Path>,
    token: Option<TokenOpts>,
) {
    if !valid_label(name) {
        fail(Code::Invalid, &format!("'{name}' is not a valid node name"));
    }
    let mut p = a.draft();
    let site_id_v = match (role, site) {
        (Role::Gateway, Some(s)) => Some(
            p.site_by_name(s)
                .map(|x| x.id.clone())
                .unwrap_or_else(|| fail(Code::NotFound, &format!("no site '{s}'"))),
        ),
        (Role::Gateway, None) => fail(Code::Invalid, "a gateway invite needs --site"),
        (Role::Roaming, Some(_)) => fail(Code::Invalid, "roaming nodes do not belong to a site"),
        (Role::Roaming, None) => None,
    };
    if p.nodes.iter().any(|n| n.name == name) || p.invites.iter().any(|i| i.name == name) {
        fail(
            Code::Invalid,
            &format!("a node or invite named '{name}' already exists"),
        );
    }
    let (v4, v6) = next_overlay(&p);
    let sec = outsy_trust::InviteSecret::generate();
    let expires_at = wall_secs() + parse_duration(valid_for);
    let secret = match token {
        None => sec.encode(),
        Some(t) => {
            let control = if t.control.is_empty() {
                p.control.clone()
            } else {
                t.control
            };
            if control.is_empty() {
                fail(
                    Code::Invalid,
                    "a token needs --control host:port (or `outsy control set-addresses`)",
                );
            }
            JoinToken {
                trust: crate::remote::load_bundle(&a.p("trust.json")),
                control,
                server_name: t.server_name,
                invite: sec.encode(),
                expires_at,
                app: t.app.into_iter().collect(),
            }
            .encode()
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()))
        }
    };
    p.invites.push(Invite {
        id: sec.id.clone(),
        public_key: sec.public_key(),
        role,
        site: site_id_v,
        name: name.into(),
        groups,
        expires_at,
        overlay_v4: v4,
        overlay_v6: v6,
    });
    a.save_draft(&p);
    match out {
        Some(f) => write_atomic(f, format!("{secret}\n").as_bytes(), true)
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string())),
        None => println!("{secret}"),
    }
    eprintln!("invite {} for {name} (overlay {v4}) valid {valid_for}; sign and publish the policy so the coordinator knows it. The secret above is shown only once.", sec.id);
}

/// Issue a service certificate (coordinator, relay) chained to the tenant.
pub fn service_issue(a: &Admin, name: &str, mut sans: Vec<String>, out: &Path) {
    let iss = a.issuer();
    // Nodes verify the service by `name`, so it is always in the certificate.
    if !sans.iter().any(|s| s == name) {
        sans.insert(0, name.to_string());
    }
    let (cert, key) = iss
        .issue_service(name, sans, 365)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    write_atomic(
        &out.join("chain.pem"),
        format!("{cert}{}", iss.cert_pem).as_bytes(),
        false,
    )
    .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    write_atomic(&out.join("key.pem"), key.as_bytes(), true)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    let b = serde_json::to_string_pretty(&a.secrets().bundle()).unwrap_or_default();
    write_atomic(&out.join("trust.json"), b.as_bytes(), false)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    println!(
        "service certificate for {name} written to {}",
        out.display()
    );
}

/// State directory for a coordinator: trust bundle plus the online issuer key.
pub fn control_export(a: &Admin, out: &Path) {
    let iss = a.issuer();
    write_atomic(
        &out.join("issuer.json"),
        serde_json::to_string_pretty(&iss)
            .unwrap_or_default()
            .as_bytes(),
        true,
    )
    .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    let b = serde_json::to_string_pretty(&a.secrets().bundle()).unwrap_or_default();
    write_atomic(&out.join("trust.json"), b.as_bytes(), false)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    println!(
        "coordinator state written to {} (issuer.json is secret; the root key stays here)",
        out.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_issuer_near_expiry_is_replaced_before_it_signs_anything() {
        let dir = std::env::temp_dir().join(format!("outsy-issuer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = Admin { dir: dir.clone() };
        let secrets = TenantSecrets::generate().unwrap();
        std::fs::write(dir.join("tenant.json"), secrets.to_json()).unwrap();
        let short = secrets.issue_issuer(10).unwrap();
        std::fs::write(
            dir.join("issuer.json"),
            serde_json::to_string(&short).unwrap(),
        )
        .unwrap();
        let next = a.issuer();
        assert_ne!(next.cert_pem, short.cert_pem);
        assert!(outsy_trust::cert_days_left(&next.cert_pem).unwrap() > 300);
        assert_eq!(
            a.issuer().cert_pem,
            next.cert_pem,
            "a healthy issuer is kept"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
