//! Privileged helper: the only Outsy process that changes host networking.
//!
//! It accepts typed requests from the unprivileged daemon on a unix socket,
//! checks the caller's credentials, and applies them through the journaled
//! reconciler in `outsy-platform`. There is no shell, no free-form path and
//! no arbitrary command surface.

use clap::{Parser, Subcommand};
use outsy_platform::apply::Applier;
use outsy_platform::exec::SystemRunner;
use outsy_platform::proto::{Request, Response, HELPER_VERSION};
use outsy_platform::tun;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Parser)]
#[command(
    name = "outsy-helper",
    version,
    about = "Privileged network helper for outsyd",
    long_about = "Applies host networking changes (TUN, routes, nftables table 'inet outsy', forwarding, per-link DNS) on behalf of outsyd.\n\nOwnership: routes carry kernel protocol 201, the firewall lives in the single table 'inet outsy', and the tunnel is recorded in the journal with its ifindex. Foreign objects are never modified. Every change is journaled so a crash or restart converges to the last valid plan or to a closed state."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve requests from outsyd until stopped. Recovers journaled state first.
    Serve {
        /// Unix socket to listen on.
        #[arg(long, default_value = "/run/outsy/helper.sock")]
        socket: PathBuf,
        /// Journal file (state survives restarts and crashes).
        #[arg(long, default_value = "/var/lib/outsy/helper-journal.json")]
        journal: PathBuf,
        /// uid of the daemon allowed to connect (root is always allowed).
        #[arg(long)]
        allow_uid: Option<u32>,
        /// Permit plans that route or forward public address space.
        #[arg(long)]
        allow_public_prefixes: bool,
        /// Only route or forward inside this prefix (repeatable).
        #[arg(long = "allow-prefix")]
        allow_prefix: Vec<ipnet::IpNet>,
        /// group allowed to connect (for operators using the CLI).
        #[arg(long)]
        allow_gid: Option<u32>,
    },
    /// Remove everything Outsy owns (routes, firewall table, tunnel, resolver
    /// settings, forwarding change). Used by uninstall. Foreign objects stay.
    Teardown {
        #[arg(long, default_value = "/var/lib/outsy/helper-journal.json")]
        journal: PathBuf,
    },
    /// Print what the journal says Outsy owns and whether the host matches it.
    Status {
        #[arg(long, default_value = "/var/lib/outsy/helper-journal.json")]
        journal: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Serve {
            socket,
            journal,
            allow_uid,
            allow_gid,
            allow_public_prefixes,
            allow_prefix,
        } => serve(
            socket,
            journal,
            allow_uid,
            allow_gid,
            allow_public_prefixes,
            allow_prefix,
        ),
        Cmd::Teardown { journal } => {
            let mut a = Applier::open(SystemRunner, journal);
            match a.teardown() {
                Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default()),
                Err(e) => {
                    eprintln!("teardown failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Status { journal } => {
            let a = Applier::open(SystemRunner, journal);
            match a.status() {
                Ok(s) => println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default()),
                Err(e) => {
                    eprintln!("status failed: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}

fn serve(
    socket: PathBuf,
    journal: PathBuf,
    allow_uid: Option<u32>,
    allow_gid: Option<u32>,
    allow_public: bool,
    only: Vec<ipnet::IpNet>,
) {
    if let Some(d) = journal.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Some(d) = socket.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let mut a = Applier::open(SystemRunner, &journal);
    a.allow_public = allow_public;
    a.only = only;
    match a.recover() {
        Ok(m) => eprintln!("recovery: {m}"),
        Err(e) => eprintln!("recovery failed (forwarding stays as journaled): {e}"),
    }
    let a = Arc::new(Mutex::new(a));
    let _ = std::fs::remove_file(&socket);
    let l = match UnixListener::bind(&socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind {}: {e}", socket.display());
            std::process::exit(1);
        }
    };
    let _ = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660));
    if let Some(gid) = allow_gid {
        // SAFETY: path is a valid NUL-terminated string for the call's duration.
        if let Ok(c) = std::ffi::CString::new(socket.as_os_str().as_encoded_bytes()) {
            unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) };
        }
    }
    if let Some(uid) = allow_uid {
        if let Ok(c) = std::ffi::CString::new(socket.as_os_str().as_encoded_bytes()) {
            // SAFETY: as above; gid -1 leaves the group unchanged.
            unsafe { libc::chown(c.as_ptr(), uid, u32::MAX) };
        }
    }

    // Watchdog: the single owner of unconfirmed-plan rollback.
    let aw = a.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if let Ok(mut g) = aw.lock() {
            match g.watchdog() {
                Ok(Some(m)) => eprintln!("watchdog: {m}"),
                Ok(None) => {}
                Err(e) => eprintln!("watchdog error: {e}"),
            }
        }
    });

    eprintln!(
        "outsy-helper {} listening on {}",
        env!("CARGO_PKG_VERSION"),
        socket.display()
    );
    for conn in l.incoming() {
        let Ok(conn) = conn else { continue };
        let a = a.clone();
        std::thread::spawn(move || handle(conn, a, allow_uid, allow_gid));
    }
}

fn reply(conn: &mut UnixStream, r: &Response) {
    let mut s = serde_json::to_string(r).unwrap_or_default();
    s.push('\n');
    let _ = conn.write_all(s.as_bytes());
}

fn handle(
    mut conn: UnixStream,
    a: Arc<Mutex<Applier<SystemRunner>>>,
    allow_uid: Option<u32>,
    allow_gid: Option<u32>,
) {
    match tun::peer_cred(conn.as_raw_fd()) {
        Ok((uid, gid, _)) => {
            let ok = uid == 0 || Some(uid) == allow_uid || Some(gid) == allow_gid;
            if !ok {
                reply(
                    &mut conn,
                    &Response::Err {
                        message: format!("uid {uid} may not use the helper"),
                        code: "denied".into(),
                    },
                );
                return;
            }
        }
        Err(e) => {
            reply(
                &mut conn,
                &Response::Err {
                    message: format!("cannot read peer credentials: {e}"),
                    code: "denied".into(),
                },
            );
            return;
        }
    }
    let mut rd = BufReader::new(conn.try_clone().expect("clone socket"));
    loop {
        let mut line = String::new();
        // bounded request size
        match rd.by_ref().take(1 << 20).read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let req: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                reply(
                    &mut conn,
                    &Response::Err {
                        message: format!("bad request: {e}"),
                        code: "invalid".into(),
                    },
                );
                continue;
            }
        };
        let resp = dispatch(&a, &mut conn, req);
        if let Some(r) = resp {
            reply(&mut conn, &r);
        }
    }
}

fn err(e: impl std::fmt::Display, code: &str) -> Response {
    Response::Err {
        message: e.to_string(),
        code: code.into(),
    }
}

fn dispatch(
    a: &Arc<Mutex<Applier<SystemRunner>>>,
    conn: &mut UnixStream,
    req: Request,
) -> Option<Response> {
    let mut g = a.lock().unwrap_or_else(|e| e.into_inner());
    Some(match req {
        Request::Hello => Response::Hello {
            version: HELPER_VERSION,
            pid: std::process::id(),
        },
        Request::OpenTun { name } => {
            let owned = g.j.tun.as_ref().map(|t| t.0 == name).unwrap_or(false);
            if !owned {
                return Some(err(
                    format!("{name} is not an Outsy-owned tunnel; apply a plan first"),
                    "not_owned",
                ));
            }
            match tun::open_tun(&name, None) {
                Ok(fd) => {
                    let ok = serde_json::to_string(&Response::Ok {
                        message: format!("tun {name}"),
                    })
                    .unwrap_or_default()
                        + "\n";
                    if let Err(e) = tun::send_fd(conn.as_raw_fd(), ok.as_bytes(), fd.as_raw_fd()) {
                        return Some(err(e, "failed"));
                    }
                    return None;
                }
                Err(e) => err(e, "failed"),
            }
        }
        Request::Preview { plan } => match g.preview(&plan) {
            Ok(p) => Response::Preview(p),
            Err(e) => err(&e, e.code()),
        },
        Request::Apply {
            plan,
            expect_digest,
            confirm_within,
        } => match g.apply(&plan, expect_digest.as_deref(), confirm_within) {
            Ok(r) => Response::Report(r),
            Err(e) => err(&e, e.code()),
        },
        Request::Confirm { id } => match g.confirm(&id) {
            Ok(()) => Response::Ok {
                message: format!("plan {id} confirmed"),
            },
            Err(e) => err(&e, e.code()),
        },
        Request::Status => match g.status() {
            Ok(s) => Response::Status(s),
            Err(e) => err(&e, e.code()),
        },
        Request::Reconcile => match g.recover() {
            Ok(m) => Response::Ok { message: m },
            Err(e) => err(&e, e.code()),
        },
        Request::Floor { generation } => match g.raise_floor(generation) {
            Ok(()) => Response::Ok {
                message: format!("floor {generation}"),
            },
            Err(e) => err(&e, e.code()),
        },
        Request::Close => match g.close() {
            Ok(()) => Response::Ok {
                message: "closed".into(),
            },
            Err(e) => err(&e, e.code()),
        },
        Request::Teardown => match g.teardown() {
            Ok(r) => Response::Report(r),
            Err(e) => err(&e, e.code()),
        },
    })
}
