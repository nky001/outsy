//! Membership: joining a network, delegating to an operator, listing members
//! and talking to a coordinator's admin socket.

use crate::admin::{parse_duration, Admin};
use crate::{fail, remote};
use outsy_model::*;
use outsy_node::adminproto::{AdminReq, AdminResp};
use outsy_node::ctlproto::{CtlReq, CtlResp};
use outsy_node::state::{clock_note, write_atomic};
use outsy_node::{Paths, Store};
use outsy_policy::{adopt_claims, wall_secs};
use outsy_trust::{InviteSecret, JoinToken, Scope, SignedPolicy, TrustBundle};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;

fn pretty<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

/// Redeem an invite and write this device's identity, trust and first policy.
pub fn enroll(
    paths: &Paths,
    b: &TrustBundle,
    control: SocketAddr,
    server_name: &str,
    inv: InviteSecret,
    tpm: Option<&str>,
) {
    let store = Store::new(&paths.state);
    if store.identity().is_ok() {
        fail(
            Code::Invalid,
            "this node already has an identity; refusing to replace it",
        );
    }
    let key = match tpm {
        Some(device) => outsy_trust::DeviceKey::generate_tpm(device),
        None => outsy_trust::DeviceKey::generate(),
    }
    .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    let node_id = key.node_id();
    // On a hybrid network the device gets an ML-DSA-65 key as well.
    let (key_pem, csr_pem, pq) = outsy_trust::hybrid::request(&key.to_pem(), b.pq_signer.is_some())
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    let req = CtlReq::Enroll {
        invite: inv.id.clone(),
        csr_pem,
        proof: inv.prove(&b.tenant, &node_id),
        pq,
    };
    match remote::call(b, control, server_name, &req) {
        CtlResp::Enrolled {
            chain_pem,
            signed,
            now,
        } => {
            let leaf = outsy_trust::pem_to_der(&chain_pem)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            if outsy_trust::node_id_from_cert(&leaf).ok().as_deref() != Some(node_id.as_str()) {
                fail(
                    Code::IdentityMismatch,
                    "the coordinator returned a certificate for a different key",
                );
            }
            if signed.verify(b).is_err() {
                fail(
                    Code::AuthFailed,
                    "the coordinator returned a policy that does not verify against the trust bundle",
                );
            }
            store
                .save_trust(b)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            store
                .save_identity(&key_pem, &chain_pem, &node_id)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            match store.accept_policy(&signed) {
                Ok(c) => println!(
                    "enrolled as {node_id} in tenant {}; policy generation {} installed",
                    b.tenant, c.policy.generation
                ),
                Err(e) => {
                    let hint = clock_note(now)
                        .map(|n| format!(" ({n})"))
                        .unwrap_or_default();
                    fail(
                        Code::Stale,
                        &format!("enrolled as {node_id} but the policy was refused: {e}{hint}"),
                    )
                }
            }
        }
        CtlResp::Err { code, message } => fail(code, &message),
        _ => fail(Code::Invalid, "unexpected coordinator response"),
    }
}

/// The token from a hidden prompt, or from stdin when piped. Never from argv.
fn read_token() -> String {
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return dialoguer::Password::new()
            .with_prompt("Join token")
            .interact()
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    }
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    line
}

pub fn join(paths: &Paths, name: Option<&str>, tpm: Option<&str>) {
    // Checksum and expiry are settled before anything leaves this machine, and
    // the connection is checked against the token's root before anything is sent.
    let t = JoinToken::parse(&read_token(), wall_secs())
        .unwrap_or_else(|e| fail(Code::AuthFailed, &e.to_string()));
    let inv = InviteSecret::parse(&t.invite)
        .unwrap_or_else(|e| fail(Code::Invalid, &format!("invite: {e}")));
    let control = t
        .control
        .iter()
        .find_map(|a| a.to_socket_addrs().ok().and_then(|mut i| i.next()))
        .unwrap_or_else(|| {
            fail(
                Code::ControlUnreachable,
                &format!("cannot resolve {}", t.control.join(", ")),
            )
        });
    enroll(paths, &t.trust, control, &t.server_name, inv, tpm);
    if !paths.config.exists() {
        let name = name
            .map(str::to_string)
            .or_else(|| std::env::var("HOSTNAME").ok())
            .filter(|n| valid_label(n))
            .unwrap_or_else(|| "device".into());
        let config = format!(
            "name = \"{name}\"\nrole = \"roaming\"\n\n[control]\naddr = \"{control}\"\nserver_name = \"{}\"\n",
            t.server_name.replace(['"', '\\'], "")
        );
        match write_atomic(&paths.config, config.as_bytes(), false) {
            Ok(()) => println!("wrote {}", paths.config.display()),
            Err(e) => eprintln!(
                "note: could not write {} ({e}); create it before starting outsyd:\n{config}",
                paths.config.display()
            ),
        }
    }
}

pub fn operator_issue(a: &Admin, scopes: &[String], valid_for: &str, out: &Path) {
    let scopes: Vec<Scope> = scopes
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| {
            s.parse()
                .unwrap_or_else(|e: String| fail(Code::Invalid, &e))
        })
        .collect();
    if scopes.is_empty() {
        fail(Code::Invalid, "name at least one --scope");
    }
    if out.exists() {
        fail(Code::Invalid, &format!("{} already exists", out.display()));
    }
    let now = wall_secs();
    let (cert, credential) = a
        .secrets()
        .issue_operator(scopes, now, now.saturating_add(parse_duration(valid_for)))
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    write_atomic(out, pretty(&credential).as_bytes(), true)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    println!(
        "operator {} ({:?}) written to {}",
        cert.id,
        cert.scopes,
        out.display()
    );
    println!("give this file to outsy-control with --operator; keep tenant.json off that server");
}

pub fn operator_revoke(a: &Admin, id: &str) {
    let mut p = a.draft();
    if p.revoked_operators.iter().any(|o| o == id) {
        fail(Code::Invalid, &format!("{id} is already revoked"));
    }
    p.revoked_operators.push(id.to_string());
    a.save_draft(&p);
    println!("operator {id} revoked in the draft; sign and publish the policy to enforce it");
}

pub fn set_addresses(a: &Admin, addresses: &[String]) {
    let mut p = a.draft();
    p.control = addresses.to_vec();
    let problem = crate::admin::policy_check_control(&p);
    if let Some(problem) = problem {
        fail(Code::Invalid, &problem);
    }
    a.save_draft(&p);
    println!("coordinator addresses set in the draft; sign and publish the policy");
}

#[cfg(unix)]
fn ask(socket: &Path, req: &AdminReq) -> AdminResp {
    use std::io::{BufRead, BufReader, Write};
    let mut s = std::os::unix::net::UnixStream::connect(socket).unwrap_or_else(|e| {
        fail(
            Code::ControlUnreachable,
            &format!("{}: {e}", socket.display()),
        )
    });
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(15)));
    let mut line = serde_json::to_vec(req).unwrap_or_default();
    line.push(b'\n');
    s.write_all(&line)
        .unwrap_or_else(|e| fail(Code::ControlUnreachable, &e.to_string()));
    let mut reply = String::new();
    BufReader::new(s)
        .read_line(&mut reply)
        .unwrap_or_else(|e| fail(Code::ControlUnreachable, &e.to_string()));
    match serde_json::from_str(&reply) {
        Ok(AdminResp::Err { message }) => fail(Code::Invalid, &message),
        Ok(r) => r,
        Err(e) => fail(Code::Invalid, &format!("coordinator reply: {e}")),
    }
}

#[cfg(not(unix))]
fn ask(_socket: &Path, _req: &AdminReq) -> AdminResp {
    fail(Code::Unsupported, "the admin socket needs a Unix system")
}

/// One request to a running coordinator, printed.
pub fn server(socket: &Path, req: AdminReq, json: bool) {
    let r = ask(socket, &req);
    if json {
        println!("{}", pretty(&r));
        return;
    }
    match r {
        AdminResp::Status(s) => {
            println!("tenant        {}", s.tenant);
            println!(
                "policy        generation {} (root {}), lease {}s left",
                s.generation, s.root_generation, s.lease_secs_left
            );
            println!(
                "members       {} ({} watching), {} open invites",
                s.members, s.watching, s.invites_open
            );
            println!(
                "expires in    certificate {}d, issuer {}d, operator {}",
                s.certificate_days_left,
                s.issuer_days_left,
                s.operator_days_left
                    .map_or("none".into(), |d| format!("{d}d"))
            );
        }
        AdminResp::Invite { secret, expires_at } => {
            println!("{secret}");
            eprintln!(
                "valid for {}s; the secret is shown only once",
                expires_at.saturating_sub(wall_secs())
            );
        }
        AdminResp::Claims { claims } => {
            for c in claims {
                println!("{} {} {}", c.invite, c.node_id, c.redeemed_at.unwrap_or(0));
            }
        }
        AdminResp::Ok { message } => println!("{message}"),
        other => println!("{}", pretty(&other)),
    }
}

fn read_current(from: Option<&Path>, socket: Option<&Path>) -> Option<SignedPolicy> {
    if let Some(f) = from {
        return Some(crate::admin::read_signed(&f.to_string_lossy()));
    }
    let socket = socket?;
    match ask(socket, &AdminReq::Current) {
        AdminResp::Current { signed: Some(s) } => Some(s),
        _ => fail(Code::NotFound, "the coordinator holds no policy"),
    }
}

fn verified(a: &Admin, signed: &SignedPolicy) -> Policy {
    let b = remote::load_bundle(&a.dir.join("trust.json"));
    signed
        .verify(&b)
        .unwrap_or_else(|e| fail(Code::AuthFailed, &e.to_string()))
}

/// Bring what happened on the coordinator since the last signature into the
/// draft: devices that joined, members invited or revoked there.
pub fn pull(a: &Admin, from: Option<&Path>, socket: Option<&Path>) {
    let Some(signed) = read_current(from, socket) else {
        fail(
            Code::Invalid,
            "pass --from <current.json> or --socket <path>",
        );
    };
    adopt(a, &signed);
}

/// The same, for a policy already in hand.
pub fn adopt(a: &Admin, signed: &SignedPolicy) {
    let held = verified(a, signed);
    let mut draft = a.draft();
    let now = wall_secs();
    let before = draft.nodes.len();
    adopt_claims(&mut draft, &signed.memberships, now);
    for id in &held.revoked_nodes {
        if !draft.revoked_nodes.contains(id) {
            draft.revoked_nodes.push(id.clone());
        }
        draft.nodes.retain(|n| &n.id != id);
    }
    for n in held.nodes.iter().filter(|n| n.invited.is_some()) {
        if !draft.revoked_nodes.contains(&n.id) && !draft.nodes.iter().any(|x| x.id == n.id) {
            draft.nodes.push(n.clone());
        }
        if let Some(j) = &n.invited {
            draft.invites.retain(|i| i.id != j.invite);
        }
    }
    for i in &held.invites {
        if i.expires_at > now
            && !draft.invites.iter().any(|x| x.id == i.id)
            && !draft.nodes.iter().any(|n| n.name == i.name)
        {
            draft.invites.push(i.clone());
        }
    }
    let after = draft.nodes.len();
    a.save_draft(&draft);
    // The next signature must order after everything the coordinator holds.
    a.raise_generation(held.generation);
    println!(
        "draft updated from generation {}: {before} -> {after} nodes",
        held.generation
    );
}

pub fn list(a: &Admin, from: Option<&Path>, socket: Option<&Path>, json: bool) {
    let (p, claims) = match read_current(from, socket) {
        Some(s) => (verified(a, &s), s.memberships),
        None => (a.draft(), vec![]),
    };
    let mut all = p.clone();
    let waiting = adopt_claims(&mut all, &claims, wall_secs());
    let now = wall_secs();
    let age = |t: u64| {
        let s = now.saturating_sub(t);
        match s {
            0..=119 => format!("{s}s ago"),
            120..=7_199 => format!("{}m ago", s / 60),
            7_200..=172_799 => format!("{}h ago", s / 3_600),
            _ => format!("{}d ago", s / 86_400),
        }
    };
    if json {
        println!("{}", pretty(&all.nodes));
        return;
    }
    println!(
        "{:<20} {:<24} {:<10} {:<18} JOINED",
        "NAME", "NODE", "ROLE", "FROM"
    );
    for n in &all.nodes {
        let (from, joined) = match &n.invited {
            Some(j) if waiting.contains(&n.id) => (format!("{} (unsigned)", j.invite), age(j.at)),
            Some(j) => (j.invite.clone(), age(j.at)),
            None => ("operator".to_string(), "-".to_string()),
        };
        let role = match n.role {
            Role::Gateway => "gateway",
            Role::Roaming => "roaming",
        };
        println!(
            "{:<20} {:<24} {:<10} {:<18} {joined}",
            n.name, n.id, role, from
        );
    }
}
