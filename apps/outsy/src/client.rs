//! Talking to the local daemon and rendering its answers.

use crate::fail;
use outsy_model::Code;
use outsy_node::ipc::*;
use outsy_node::Paths;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// None when the daemon is not running (or this platform cannot host one).
#[cfg(not(unix))]
pub fn try_call(_paths: &Paths, _req: &Request) -> Option<Response> {
    None
}

/// None when the daemon is not running.
#[cfg(unix)]
pub fn try_call(paths: &Paths, req: &Request) -> Option<Response> {
    let sock = std::env::var("OUTSY_IPC_SOCKET")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| paths.ipc_socket());
    let mut s = UnixStream::connect(&sock).ok()?;
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(20)));
    let mut line = serde_json::to_string(req).ok()?;
    line.push('\n');
    s.write_all(line.as_bytes()).ok()?;
    let mut out = String::new();
    BufReader::new(s).read_line(&mut out).ok()?;
    serde_json::from_str(&out).ok()
}

/// This machine's node id, when a daemon here is a member.
pub fn node_id(paths: &Paths) -> Option<String> {
    if !cfg!(unix) {
        return None;
    }
    match try_call(paths, &Request::Status)? {
        Response::Status(s) => Some(s.node_id),
        _ => None,
    }
}

pub fn run(paths: &Paths, req: &Request, json: bool) {
    if !cfg!(unix) {
        fail(
            Code::Unsupported,
            "unsupported on this platform: the node daemon runs on Linux. Run this command on a Linux node (on Windows: `wsl -d outsy -- outsy ...`)",
        );
    }
    match try_call(paths, req) {
        Some(r) => {
            if !json {
                crate::ui::suggest::hint(paths, req, &r);
            }
            print(r, json)
        }
        None => fail(
            Code::ControlUnreachable,
            &format!("outsyd is not running (no answer on {}). Start it with `systemctl start outsyd` or `outsyd run`", paths.ipc_socket().display()),
        ),
    }
}

fn yn(b: bool) -> &'static str {
    if b {
        "ok  "
    } else {
        "FAIL"
    }
}

pub fn print(r: Response, json: bool) {
    let code = match &r {
        Response::Resolve(a) => a.code,
        Response::Explain(e) => e.result,
        Response::Err { code, .. } => *code,
        _ => Code::Ok,
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
        std::process::exit(code.exit_code());
    }
    if crate::ui::fancy() {
        let th = crate::ui::render::Theme::auto();
        match &r {
            Response::Explain(e) => {
                print!("{}", crate::ui::render::render_explain(e, &th));
                std::process::exit(code.exit_code());
            }
            Response::Status(s) => {
                print!("{}", crate::ui::render::render_status(s, &th));
                std::process::exit(code.exit_code());
            }
            Response::Discover { entries, .. } => {
                print!("{}", crate::ui::render::render_discover(entries, &th));
                std::process::exit(code.exit_code());
            }
            _ => {}
        }
    }
    match r {
        Response::Status(s) => {
            println!("node      {} ({}, {})", s.name, s.node_id, s.role);
            println!(
                "tenant    {}   site {}",
                s.tenant,
                s.site.as_deref().unwrap_or("-")
            );
            println!(
                "policy    generation {}  lease {}s left  [{}]",
                s.policy_generation, s.policy_lease_remaining_secs, s.state
            );
            println!("profile   {}", s.profile);
            println!(
                "crypto    key agreement {} ({} hybrid, {} other handshakes); device auth {}",
                s.kx_group, s.kx_hybrid_handshakes, s.kx_other_handshakes, s.auth_profile
            );
            println!("overlay   {}", s.overlay_v4);
            println!("dns       {}", s.resolver);
            println!("host      {}", s.helper);
            println!(
                "traffic   out {} in {} packets",
                s.forwarded_out, s.forwarded_in
            );
            for (k, n) in &s.drops {
                println!("  dropped {n} ({k})");
            }
            for p in &s.peers {
                println!(
                    "peer      {} ({}) {} via {} rtt {:.1}ms ipv6 {}",
                    p.name, p.node_id, p.path, p.remote, p.rtt_ms, p.ipv6
                );
            }
            for n in &s.notes {
                println!("note      {n}");
            }
        }
        Response::Peers { peers, .. } => {
            for p in peers {
                println!(
                    "{:<14} {:<22} {:<7} {:<22} rtt {:>6.1}ms  max-packet {}  ipv6 {}",
                    p.name, p.node_id, p.path, p.remote, p.rtt_ms, p.max_inner_packet, p.ipv6
                );
            }
        }
        Response::Counters { counters, .. } => {
            for (k, n) in counters {
                println!("{k} {n}");
            }
        }
        Response::Discover { entries, .. } => {
            if entries.is_empty() {
                println!("nothing visible to this node");
            }
            for e in entries {
                println!(
                    "{:<34} -> {:<15} :{:<5} {:<4} {}",
                    e.fqdn, e.alias, e.port, e.proto, e.connect
                );
                println!("    {}   [{}]", e.binding, e.source);
            }
        }
        Response::Resolve(a) => {
            println!("{}: {}", a.fqdn, a.detail);
            if let Some(d) = &a.dns_answer {
                println!("  resolver: {d}");
            }
            if a.code != Code::Ok {
                println!("  result: {}", a.code);
            }
        }
        Response::Explain(e) => {
            println!(
                "{}.{}: {}",
                e.service,
                e.site,
                if e.result == Code::Ok {
                    "reachable".to_string()
                } else {
                    format!("NOT reachable ({})", e.result)
                }
            );
            for c in &e.checks {
                println!("  [{}] {:<16} {}", yn(c.ok), c.name, c.detail);
            }
            if e.result != Code::Ok {
                println!("cause: {}", e.summary);
                if let Some(f) = &e.fix {
                    println!("fix:   {f}");
                }
            }
        }
        Response::Doctor { checks, .. } => {
            for c in &checks {
                println!("[{}] {:<14} {}", yn(c.ok), c.name, c.detail);
            }
            if checks.iter().any(|c| !c.ok) {
                std::process::exit(Code::Unsupported.exit_code());
            }
        }
        Response::Ok { message } => println!("{message}"),
        Response::Err { code, message } => {
            eprintln!("outsy: {message} ({code})");
        }
    }
    std::process::exit(code.exit_code());
}
