//! Local CLI protocol, `discover`/`resolve`/`explain` logic and diagnostics.

use crate::peers;
use crate::shared::Shared;
use outsy_discovery::{denial_reason, lookup, Lookup};
use outsy_model::*;
use outsy_node::ipc::*;
use outsy_platform::tun::peer_cred;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

pub async fn serve(sh: Arc<Shared>, path: std::path::PathBuf) -> std::io::Result<()> {
    let _ = std::fs::remove_file(&path);
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let l = UnixListener::bind(&path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
        if let Some(gid) = sh.ipc_gid {
            if let Ok(c) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
                // SAFETY: valid NUL-terminated path; uid -1 keeps the owner.
                unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) };
            }
        }
    }
    loop {
        let (s, _) = l.accept().await?;
        let sh = sh.clone();
        tokio::spawn(async move {
            let (uid, gid) = peer_cred(s.as_raw_fd())
                .map(|(u, g, _)| (u, g))
                .unwrap_or((u32::MAX, u32::MAX));
            let admin = uid == 0 || uid == sh.uid;
            let allowed = admin || Some(gid) == sh.ipc_gid;
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r.take(1 << 20));
            let mut line = String::new();
            if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let resp = if !allowed {
                Response::Err {
                    code: Code::AuthFailed,
                    message: "not permitted to talk to outsyd".into(),
                }
            } else {
                match serde_json::from_str::<Request>(&line) {
                    Ok(req) => handle(&sh, req, admin).await,
                    Err(e) => Response::Err {
                        code: Code::Invalid,
                        message: e.to_string(),
                    },
                }
            };
            let mut out = serde_json::to_string(&resp).unwrap_or_default();
            out.push('\n');
            let _ = w.write_all(out.as_bytes()).await;
        });
    }
}

fn me_principals(sh: &Shared) -> Vec<Principal> {
    let c = sh.policy();
    c.nodes
        .get(&sh.node_id)
        .map(|n| c.principals_of(n))
        .unwrap_or_default()
}

async fn handle(sh: &Arc<Shared>, req: Request, admin: bool) -> Response {
    match req {
        Request::Status => Response::Status(Box::new(status(sh).await)),
        Request::Peers => Response::Peers {
            schema: JSON_SCHEMA,
            peers: peer_status(sh),
        },
        Request::Counters => {
            let mut v: Vec<(String, u64)> = sh
                .engine
                .stats
                .snapshot()
                .into_iter()
                .map(|(k, n)| (format!("drop.{k}"), n))
                .collect();
            v.push((
                "forwarded_out".into(),
                sh.engine
                    .stats
                    .forwarded_out
                    .load(std::sync::atomic::Ordering::Relaxed),
            ));
            v.push((
                "forwarded_in".into(),
                sh.engine
                    .stats
                    .forwarded_in
                    .load(std::sync::atomic::Ordering::Relaxed),
            ));
            for pc in sh.conns.read().unwrap_or_else(|e| e.into_inner()).values() {
                let st = pc.conn.stats();
                v.push((
                    format!("peer.{}.datagrams_sent", pc.id),
                    st.frame_tx.datagram,
                ));
                v.push((
                    format!("peer.{}.datagrams_received", pc.id),
                    st.frame_rx.datagram,
                ));
                v.push((format!("peer.{}.lost_packets", pc.id), st.path.lost_packets));
            }
            Response::Counters {
                schema: JSON_SCHEMA,
                counters: v,
            }
        }
        Request::Discover { site, dns_sd } => Response::Discover {
            schema: JSON_SCHEMA,
            entries: discover(sh, site, dns_sd),
        },
        Request::Resolve {
            site,
            name,
            via_dns,
        } => Response::Resolve(resolve(sh, &site, &name, via_dns).await),
        Request::Explain {
            site,
            service,
            probe,
        } => Response::Explain(explain(sh, &site, &service, probe, admin).await),
        Request::InstallPolicy { signed } => match sh.install_policy(signed) {
            Ok(g) => {
                peers::announce(sh).await;
                Response::Ok {
                    message: format!("policy generation {g} accepted"),
                }
            }
            Err(r) => Response::Err {
                code: r.code,
                message: r.reason,
            },
        },
        Request::Doctor => Response::Doctor {
            schema: JSON_SCHEMA,
            checks: doctor(sh).await,
        },
    }
}

fn peer_status(sh: &Shared) -> Vec<PeerStatus> {
    let c = sh.policy();
    let mut v = vec![];
    for pc in sh.conns.read().unwrap_or_else(|e| e.into_inner()).values() {
        let node = c.nodes.get(&pc.id);
        let max = outsy_transport::max_inner_packet(&pc.conn).unwrap_or(0);
        v.push(PeerStatus {
            node_id: pc.id.clone(),
            name: node.map(|n| n.name.clone()).unwrap_or_default(),
            site: node
                .and_then(|n| n.site.as_ref())
                .and_then(|s| c.policy.site(s))
                .map(|s| s.name.clone()),
            path: if pc.via_relay {
                "relay".into()
            } else {
                "direct".into()
            },
            remote: pc.conn.remote_address().to_string(),
            kx_group: KX_GROUP.into(),
            auth_profile: if outsy_transport::peer_certificate(&pc.conn)
                .is_some_and(|d| outsy_transport::hybrid::is_hybrid(&d))
            {
                HYBRID_AUTH_PROFILE.into()
            } else {
                AUTH_PROFILE.into()
            },
            rtt_ms: pc.conn.rtt().as_secs_f64() * 1e3,
            max_inner_packet: max,
            ipv6: if max >= 1280 {
                "available".into()
            } else {
                format!("unavailable: path carries {max} < 1280 bytes")
            },
            since_secs: pc.since.elapsed().as_secs(),
        });
    }
    v.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    v
}

/// Prometheus text. Peer labels are node ids from signed policy.
pub fn metrics(sh: &Shared) -> String {
    use std::fmt::Write;
    let c = sh.policy();
    let mut out = String::new();
    let peers = peer_status(sh);
    let _ = writeln!(out, "outsy_peers_online {}", peers.len());
    let _ = writeln!(out, "outsy_policy_generation {}", c.policy.generation);
    let _ = writeln!(
        out,
        "outsy_lease_seconds {}",
        c.policy
            .expires_at
            .saturating_sub(outsy_policy::wall_secs())
    );
    if let Ok((_, chain, _)) = sh.store.identity() {
        if let Ok(days) = outsy_trust::cert_days_left(&chain) {
            let _ = writeln!(out, "outsy_cert_days_left {days}");
        }
    }
    let kx = outsy_transport::kx_stats();
    let _ = writeln!(out, "outsy_handshakes_total {}", kx.hybrid_completed);
    for (reason, n) in sh.engine.stats.snapshot() {
        let _ = writeln!(out, "outsy_refused_total{{reason=\"{reason}\"}} {n}");
    }
    for pc in sh.conns.read().unwrap_or_else(|e| e.into_inner()).values() {
        let path = if pc.via_relay { "relay" } else { "direct" };
        let id = &pc.id;
        let st = pc.conn.stats();
        let _ = writeln!(
            out,
            "outsy_peer_rtt_seconds{{peer=\"{id}\",path=\"{path}\"}} {}",
            pc.conn.rtt().as_secs_f64()
        );
        for (direction, bytes) in [("tx", st.udp_tx.bytes), ("rx", st.udp_rx.bytes)] {
            let _ = writeln!(
                out,
                "outsy_peer_bytes{{peer=\"{id}\",path=\"{path}\",direction=\"{direction}\"}} {bytes}"
            );
        }
    }
    out
}

async fn status(sh: &Arc<Shared>) -> Status {
    let c = sh.policy();
    let me = c.nodes.get(&sh.node_id);
    let kx = outsy_transport::kx_stats();
    let hs = {
        let h = sh.clone();
        tokio::task::spawn_blocking(move || h.helper.status())
            .await
            .ok()
            .and_then(|r| r.ok())
    };
    let helper = match &hs {
        Some(s) if s.repair.is_some() => {
            format!("repair needed: {}", s.repair.clone().unwrap_or_default())
        }
        Some(s) if s.closed => "closed (no forwarding)".to_string(),
        Some(s) if s.missing_routes.is_empty() && s.firewall_present && s.tun_present => {
            "ok".to_string()
        }
        Some(s) => format!(
            "drift: missing routes {:?}, firewall={}, tun={}",
            s.missing_routes, s.firewall_present, s.tun_present
        ),
        None => "unreachable".to_string(),
    };
    let mut notes = vec![];
    let conflicts = sh
        .conflicts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    for x in conflicts {
        notes.push(format!("route conflict: {x}"));
    }
    let cs = sh
        .control_state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if !cs.is_empty() {
        notes.push(cs);
    }
    Status {
        schema: JSON_SCHEMA,
        version: env!("CARGO_PKG_VERSION").into(),
        node_id: sh.node_id.clone(),
        name: me
            .map(|n| n.name.clone())
            .unwrap_or_else(|| sh.cfg.name.clone()),
        role: format!("{:?}", sh.cfg.role).to_lowercase(),
        tenant: sh.bundle.tenant.clone(),
        site: me
            .and_then(|n| n.site.as_ref())
            .and_then(|s| c.policy.site(s))
            .map(|s| s.name.clone()),
        policy_generation: c.policy.generation,
        policy_digest: c.digest.clone(),
        policy_lease_remaining_secs: sh.engine.lease_remaining(),
        profile: if sh.cfg.control.is_some() {
            "self-hosted coordinator".into()
        } else {
            "static peers".into()
        },
        kx_group: KX_GROUP.into(),
        kx_hybrid_handshakes: kx.hybrid_completed,
        kx_other_handshakes: kx.other_completed,
        auth_profile: {
            let hybrid = sh
                .store
                .chain()
                .is_ok_and(|c| outsy_trust::hybrid::chain_is_hybrid(&c));
            let mine = match (sh.store.key_in_tpm(), hybrid) {
                (true, true) => TPM_HYBRID_AUTH_PROFILE,
                (true, false) => TPM_AUTH_PROFILE,
                (false, true) => HYBRID_AUTH_PROFILE,
                (false, false) => AUTH_PROFILE,
            };
            if sh.pq_required.load(std::sync::atomic::Ordering::Relaxed) {
                format!("{mine}; peers must be hybrid")
            } else {
                mine.to_string()
            }
        },
        resolver: resolver_status(sh, &c.policy.dns_suffix),
        overlay_v4: me.map(|n| n.overlay_v4.to_string()).unwrap_or_default(),
        peers: peer_status(sh),
        forwarded_out: sh
            .engine
            .stats
            .forwarded_out
            .load(std::sync::atomic::Ordering::Relaxed),
        forwarded_in: sh
            .engine
            .stats
            .forwarded_in
            .load(std::sync::atomic::Ordering::Relaxed),
        drops: sh
            .engine
            .stats
            .snapshot()
            .into_iter()
            .map(|(k, n)| (k.to_string(), n))
            .collect(),
        helper,
        state: sh.current_note(),
        notes,
    }
}

fn resolver_status(sh: &Shared, suffix: &str) -> String {
    let link = &sh.cfg.net.tun;
    let out = std::process::Command::new("resolvectl")
        .args(["domain", link])
        .output();
    match out {
        Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).contains(suffix) => {
            format!(
                "systemd-resolved routes ~{suffix} to {}",
                sh.cfg.net.dns_listen
            )
        }
        _ => format!(
            "scoped DNS on {} (not wired into the system resolver: forward {} to it)",
            sh.cfg.net.dns_listen, suffix
        ),
    }
}

fn discover(sh: &Shared, site: Option<String>, dns_sd: Option<String>) -> Vec<DiscoverEntry> {
    let c = sh.policy();
    if !sh.engine.live() {
        return vec![];
    }
    let who = me_principals(sh);
    let mut out = vec![];
    for s in c.visible_services(&who) {
        let Some(st) = c.policy.site(&s.site) else {
            continue;
        };
        if site.as_deref().map(|x| x != st.name).unwrap_or(false) {
            continue;
        }
        if dns_sd.is_some() && s.dns_sd != dns_sd {
            continue;
        }
        let connect = c.decide(&who, Action::Connect, &c.service_target(s));
        out.push(DiscoverEntry {
            site: st.name.clone(),
            name: s.name.clone(),
            id: s.id.clone(),
            dns_sd: s.dns_sd.clone(),
            fqdn: outsy_discovery::fqdn(&c.policy, &st.name, &s.name),
            alias: c.service_alias(s).to_string(),
            port: s.port,
            proto: format!("{:?}", s.proto).to_lowercase(),
            source: "operator-pinned".into(),
            binding: if s.device_identity.is_some() {
                "device-bound (identity verified by the connector)".into()
            } else {
                "address-scoped: grants whichever device holds this address in the site".into()
            },
            connect: if connect.allow {
                "allowed".into()
            } else {
                "visible only (no traffic grant)".into()
            },
        });
    }
    out.sort_by(|a, b| (&a.site, &a.name).cmp(&(&b.site, &b.name)));
    out
}

async fn dns_query(sh: &Shared, fqdn: &str) -> Result<String, String> {
    use outsy_discovery::dns::*;
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    sock.send_to(&build_query(0x4f53, fqdn, T_A), sh.cfg.net.dns_listen)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv(&mut buf))
        .await
        .map_err(|_| "DNS server did not answer within 2s".to_string())?
        .map_err(|e| e.to_string())?;
    let (rc, ans) = summarize_response(&buf[..n]).ok_or("unparseable DNS response")?;
    Ok(format!("rcode={rc} answers=[{}]", ans.join(", ")))
}

async fn resolve(sh: &Arc<Shared>, site: &str, name: &str, via_dns: bool) -> ResolveAnswer {
    let c = sh.policy();
    let fq = format!("{name}.{site}.{}", c.policy.dns_suffix);
    let who = me_principals(sh);
    let (code, alias, detail) = if !sh.engine.live() {
        (
            Code::PolicyExpired,
            None,
            "policy lease expired; names are withdrawn".to_string(),
        )
    } else {
        match lookup(&c, &who, &fq) {
            Lookup::Found { alias, .. } => (
                Code::Ok,
                Some(alias.to_string()),
                format!("{fq} -> {alias}"),
            ),
            Lookup::NoSuchSite => (Code::NotFound, None, format!("no site named '{site}'")),
            Lookup::NoSuchService => {
                // Distinguish "absent" from "hidden" for the local operator only.
                let svc = c.policy.site_by_name(site).and_then(|s| {
                    c.policy
                        .services
                        .iter()
                        .find(|x| x.site == s.id && x.name == name)
                });
                match svc {
                    Some(s) => {
                        let (code, d) = denial_reason(&c, &who, s);
                        (code, None, d)
                    }
                    None => (
                        Code::ServiceAbsent,
                        None,
                        format!("site '{site}' has no service named '{name}'"),
                    ),
                }
            }
            Lookup::Unqualified | Lookup::NotOurs => {
                (Code::Invalid, None, "name must be <service>.<site>".into())
            }
        }
    };
    let dns_answer = if via_dns {
        Some(
            dns_query(sh, &fq)
                .await
                .unwrap_or_else(|e| format!("error: {e}")),
        )
    } else {
        None
    };
    ResolveAnswer {
        schema: JSON_SCHEMA,
        site: site.into(),
        name: name.into(),
        fqdn: fq,
        code,
        alias,
        detail,
        dns_answer,
    }
}

fn check(name: &str, ok: bool, code: Code, detail: impl Into<String>) -> Check {
    Check {
        name: name.into(),
        ok,
        code: if ok { Code::Ok } else { code },
        detail: detail.into(),
    }
}

async fn explain(sh: &Arc<Shared>, site: &str, service: &str, probe: bool, admin: bool) -> Explain {
    let c = sh.policy();
    let who = me_principals(sh);
    let mut checks: Vec<Check> = vec![];
    let mut fix: Option<String> = None;
    let done = |checks: &mut Vec<Check>, ck: Check, fx: Option<&str>, fix: &mut Option<String>| {
        if !ck.ok && fix.is_none() {
            *fix = fx.map(|s| s.to_string());
        }
        checks.push(ck);
    };

    // 1. lease
    let live = sh.engine.live();
    done(
        &mut checks,
        check("policy", live, Code::PolicyExpired, format!("generation {}, lease {}s remaining", c.policy.generation, sh.engine.lease_remaining())),
        Some("the signed policy lease expired: restore the control plane or install a fresh policy (outsy policy install)"),
        &mut fix,
    );
    // 2. site
    let st = c.policy.site_by_name(site).or_else(|| c.policy.site(site));
    let Some(st) = st else {
        done(
            &mut checks,
            check(
                "site",
                false,
                Code::NotFound,
                format!("no site '{site}' in policy"),
            ),
            Some("check the site name with `outsy status`"),
            &mut fix,
        );
        return finish(site, service, checks, fix);
    };
    done(
        &mut checks,
        check("site", true, Code::Ok, format!("{} ({})", st.name, st.id)),
        None,
        &mut fix,
    );
    // 3. catalog
    let svc = c
        .policy
        .services
        .iter()
        .find(|s| s.site == st.id && (s.id == service || s.name == service));
    let Some(svc) = svc else {
        done(
            &mut checks,
            check("catalog", false, Code::ServiceAbsent, format!("site {} has no observation of '{service}'", st.name)),
            Some("the gateway has not published this device; check the device is on the exported LAN and the connector is enabled"),
            &mut fix,
        );
        return finish(site, service, checks, fix);
    };
    done(
        &mut checks,
        check(
            "catalog",
            true,
            Code::Ok,
            format!("{} at the gateway, source: operator-pinned", svc.id),
        ),
        None,
        &mut fix,
    );
    // 4. discovery permission
    let disc = c.decide(&who, Action::Discover, &c.service_target(svc));
    let dd = if admin {
        format!("{:?}", disc.reason)
    } else if disc.allow {
        "allowed".to_string()
    } else {
        "denied".to_string()
    };
    done(
        &mut checks,
        check("discovery.read", disc.allow, Code::DiscoveryDenied, dd),
        Some("ask the site administrator for a discovery.read grant"),
        &mut fix,
    );
    // 5. traffic permission
    let conn = c.decide(&who, Action::Connect, &c.service_target(svc));
    let ended = c
        .expired_grant_for(&who, Action::Connect, &c.service_target(svc))
        .filter(|_| !conn.allow);
    let cd = if let Some(g) = ended {
        format!("temporary access ended (rule {})", g.id)
    } else if admin {
        format!("{:?}", conn.reason)
    } else if conn.allow {
        "allowed".to_string()
    } else {
        "denied".to_string()
    };
    done(
        &mut checks,
        check("traffic.connect", conn.allow, Code::TrafficDenied, cd),
        Some("ask the site administrator for a traffic.connect grant to this service"),
        &mut fix,
    );
    // 6. DNS
    let alias = c.service_alias(svc);
    let fq = outsy_discovery::fqdn(&c.policy, &st.name, &svc.name);
    let dns_ok = matches!(lookup(&c, &who, &fq), Lookup::Found { alias: a, .. } if a == alias);
    let dns_detail = match dns_query(sh, &fq).await {
        Ok(a) => format!("{fq} -> {alias}; resolver says {a}"),
        Err(e) => format!("{fq} -> {alias}; resolver unreachable: {e}"),
    };
    done(
        &mut checks,
        check(
            "dns",
            dns_ok,
            Code::DnsMismatch,
            if dns_ok {
                dns_detail
            } else {
                format!("{fq} does not resolve to {alias} for this node (hidden or withdrawn)")
            },
        ),
        Some("use the site-qualified name; unqualified names never resolve"),
        &mut fix,
    );
    // 7. route
    let hs = {
        let h = sh.clone();
        tokio::task::spawn_blocking(move || h.helper.status())
            .await
            .ok()
            .and_then(|r| r.ok())
    };
    let block = c
        .aliases
        .iter()
        .find(|a| {
            a.site == st.id
                && a.real.contains(&match svc.addr {
                    std::net::IpAddr::V4(a) => a,
                    _ => std::net::Ipv4Addr::UNSPECIFIED,
                })
        })
        .map(|a| a.alias.to_string());
    let conflicts = sh
        .conflicts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let (route_ok, route_code, route_detail) = match (&block, &hs) {
        (Some(b), Some(s)) => {
            if s.owned_routes.contains(b) {
                (
                    true,
                    Code::Ok,
                    format!("route {b} via {} installed (proto 201)", sh.cfg.net.tun),
                )
            } else if let Some(cf) = conflicts.iter().find(|x| x.contains(b.as_str())) {
                (false, Code::RouteConflict, cf.clone())
            } else if !conn.allow {
                (false, Code::RouteMissing, format!("no route to {b}: policy gives this node no traffic grant for the site, so none was installed"))
            } else {
                (
                    false,
                    Code::RouteMissing,
                    format!("route {b} is not installed"),
                )
            }
        }
        (None, _) => (true, Code::Ok, "IPv6 or routed export: native route".into()),
        (_, None) => (
            false,
            Code::RouteMissing,
            "privileged helper unreachable".into(),
        ),
    };
    done(&mut checks, check("route", route_ok, route_code, route_detail), Some("run `outsy doctor`; the helper reconciles missing routes, conflicts need a different alias pool"), &mut fix);
    // 8. path
    let gw = c.policy.gateway_of(&st.id).map(|n| n.id.clone());
    let own_site = c.nodes.get(&sh.node_id).and_then(|n| n.site.clone());
    if own_site.as_deref() == Some(st.id.as_str()) {
        done(
            &mut checks,
            check("path", true, Code::Ok, "service is on this node's own site"),
            None,
            &mut fix,
        );
    } else {
        let pc = gw.as_deref().and_then(|g| sh.conn(g));
        match pc {
            Some(pc) => {
                let max = outsy_transport::max_inner_packet(&pc.conn).unwrap_or(0);
                let v6 = svc.addr.is_ipv6();
                let ok = !v6 || max >= 1280;
                done(
                    &mut checks,
                    check("path", ok, Code::PathUnavailable, format!("{} via {} rtt {:.1}ms, key agreement {KX_GROUP}, max inner packet {max}", if pc.via_relay { "relay" } else { "direct" }, pc.conn.remote_address(), pc.conn.rtt().as_secs_f64() * 1e3)),
                    Some("IPv6 needs a path that carries 1280-byte packets"),
                    &mut fix,
                );
            }
            None => done(
                &mut checks,
                check(
                    "path",
                    false,
                    Code::PathUnavailable,
                    "no live session to the site gateway (direct or relay)",
                ),
                Some(
                    "check the gateway is reachable on its endpoint or that a relay is configured",
                ),
                &mut fix,
            ),
        }
    }
    // 9. optional bounded probe done by the gateway
    if probe {
        match gw {
            Some(g) if own_site.as_deref() != Some(st.id.as_str()) => match peers::probe(sh, &g, &svc.id).await {
                Ok((ok, d)) => done(&mut checks, check("endpoint", ok, Code::EndpointUnreachable, d), Some("the gateway cannot reach the device on its LAN: is it powered and on the exported subnet?"), &mut fix),
                Err((code, m)) => done(&mut checks, check("endpoint", false, code, m), None, &mut fix),
            },
            _ => {
                let addr = std::net::SocketAddr::new(svc.addr, svc.port);
                let r = tokio::time::timeout(std::time::Duration::from_secs(2), tokio::net::TcpStream::connect(addr)).await;
                let ok = matches!(r, Ok(Ok(_)));
                done(&mut checks, check("endpoint", ok, Code::EndpointUnreachable, format!("local tcp connect to {addr}: {}", if ok { "ok" } else { "failed" })), Some("device unreachable on the LAN"), &mut fix);
            }
        }
    }
    finish(site, service, checks, fix)
}

fn finish(site: &str, service: &str, checks: Vec<Check>, fix: Option<String>) -> Explain {
    let first = checks.iter().find(|c| !c.ok);
    let (result, summary) = match first {
        Some(c) => (c.code, format!("{}: {}", c.name, c.detail)),
        None => (Code::Ok, "every check passed".to_string()),
    };
    Explain {
        schema: JSON_SCHEMA,
        site: site.into(),
        service: service.into(),
        result,
        summary,
        checks,
        fix,
    }
}

async fn doctor(sh: &Arc<Shared>) -> Vec<Check> {
    let mut v = vec![];
    let live = sh.engine.live();
    v.push(check(
        "policy_lease",
        live,
        Code::PolicyExpired,
        format!(
            "generation {} remaining {}s",
            sh.policy().policy.generation,
            sh.engine.lease_remaining()
        ),
    ));
    let hs = {
        let h = sh.clone();
        tokio::task::spawn_blocking(move || h.helper.status())
            .await
            .ok()
    };
    match hs {
        Some(Ok(s)) => {
            v.push(check("helper", true, Code::Ok, "reachable"));
            v.push(check(
                "tunnel",
                s.tun_present,
                Code::RouteMissing,
                if s.tun_present {
                    "present"
                } else {
                    "owned tunnel missing"
                },
            ));
            v.push(check(
                "firewall",
                s.firewall_present,
                Code::RouteMissing,
                "table inet outsy",
            ));
            v.push(check(
                "routes",
                s.missing_routes.is_empty(),
                Code::RouteMissing,
                format!(
                    "{} owned, missing {:?}",
                    s.owned_routes.len(),
                    s.missing_routes
                ),
            ));
            if let Some(r) = s.repair {
                v.push(check("repair", false, Code::RouteConflict, r));
            }
        }
        Some(Err(e)) => v.push(check("helper", false, Code::Unsupported, e)),
        None => v.push(check("helper", false, Code::Unsupported, "join error")),
    }
    let dns = dns_query(
        sh,
        &format!("probe.invalid.{}", sh.policy().policy.dns_suffix),
    )
    .await;
    v.push(check(
        "scoped_dns",
        dns.is_ok(),
        Code::DnsMismatch,
        dns.unwrap_or_else(|e| e),
    ));
    let np = sh.conns.read().unwrap_or_else(|e| e.into_inner()).len();
    // A gateway that only serves roaming devices dials nobody, so having no
    // session is normal for it; devices connect when they need something.
    let dials = peers::desired(sh).len();
    v.push(check(
        "peers",
        np > 0 || dials == 0,
        Code::PathUnavailable,
        match (np, dials) {
            (0, 0) => "nobody connected, waiting for devices".to_string(),
            (0, d) => format!("0 live session(s), {d} expected"),
            _ => format!("{np} live session(s)"),
        },
    ));
    if let Ok((_, chain, _)) = sh.store.identity() {
        let days = outsy_trust::cert_days_left(&chain).unwrap_or(-1);
        v.push(check(
            "certificate",
            days >= 14,
            Code::AuthFailed,
            format!("device certificate expires in {days} days"),
        ));
    }
    let k = outsy_transport::kx_stats();
    v.push(check(
        "key_agreement",
        k.other_completed == 0,
        Code::AuthFailed,
        format!(
            "{} hybrid handshakes, {} other",
            k.hybrid_completed, k.other_completed
        ),
    ));
    v
}
