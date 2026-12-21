//! The local administration socket. Only the user the coordinator runs as, and
//! root, may talk to it: the file mode says so and the peer's credentials are
//! checked as well.

use crate::coord::Coord;
use outsy_node::adminproto::{AdminReq, AdminResp, MAX_LINE};
use outsy_node::ctlproto::CtlResp;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

pub struct Listener {
    socket: UnixListener,
    owner: u32,
}

pub fn bind(path: &Path) -> std::io::Result<Listener> {
    // A socket left behind by an earlier run; anything else is not ours to remove.
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_socket() {
            std::fs::remove_file(path)?;
        }
    }
    let socket = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let owner = std::fs::metadata(path)?.uid();
    Ok(Listener { socket, owner })
}

pub async fn serve(co: Arc<Coord>, listener: Listener) {
    loop {
        let Ok((stream, _)) = listener.socket.accept().await else {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        };
        match stream.peer_cred() {
            Ok(c) if c.uid() == 0 || c.uid() == listener.owner => {
                tokio::spawn(session(co.clone(), stream));
            }
            _ => tracing::warn!("admin socket: refused a connection from another user"),
        }
    }
}

async fn send(w: &mut (impl AsyncWriteExt + Unpin), r: &AdminResp) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(r).map_err(std::io::Error::other)?;
    line.push(b'\n');
    w.write_all(&line).await
}

async fn session(co: Arc<Coord>, stream: UnixStream) {
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    loop {
        let mut line = Vec::new();
        match (&mut r)
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut line)
            .await
        {
            Ok(n) if n > 0 && line.ends_with(b"\n") => {}
            _ => return,
        }
        let req: AdminReq = match serde_json::from_slice(&line) {
            Ok(q) => q,
            Err(e) => {
                let message = e.to_string();
                let _ = send(&mut w, &AdminResp::Err { message }).await;
                return;
            }
        };
        if let AdminReq::WatchClaims = req {
            let mut claims = co.subscribe_claims();
            let ok = AdminResp::Ok {
                message: "watching".into(),
            };
            if send(&mut w, &ok).await.is_err() {
                return;
            }
            while let Ok(claim) = claims.recv().await {
                if send(&mut w, &AdminResp::Claim { claim }).await.is_err() {
                    return;
                }
            }
            return;
        }
        let c = co.clone();
        let resp = tokio::task::spawn_blocking(move || answer(&c, req))
            .await
            .unwrap_or_else(|e| AdminResp::Err {
                message: e.to_string(),
            });
        if send(&mut w, &resp).await.is_err() {
            return;
        }
    }
}

fn answer(co: &Coord, req: AdminReq) -> AdminResp {
    let failed = |message| AdminResp::Err { message };
    match req {
        AdminReq::Status => AdminResp::Status(co.status()),
        AdminReq::Claims { since } => AdminResp::Claims {
            claims: co.claims_since(since),
        },
        AdminReq::Current => AdminResp::Current {
            signed: co.current(),
        },
        AdminReq::Publish { signed } => match co.publish(signed) {
            CtlResp::Ok { message } => AdminResp::Ok { message },
            CtlResp::Err { message, .. } => failed(message),
            _ => failed("unexpected result".into()),
        },
        AdminReq::Invite {
            name,
            role,
            groups,
            site,
            valid_secs,
        } => match co.invite(&name, role, groups, site, valid_secs) {
            Ok((secret, expires_at)) => AdminResp::Invite { secret, expires_at },
            Err(e) => failed(e),
        },
        AdminReq::Revoke { node } => match co.revoke(&node) {
            Ok(message) => AdminResp::Ok { message },
            Err(e) => failed(e),
        },
        AdminReq::WatchClaims => failed("handled by the session".into()),
    }
}
