//! Scoped DNS server (UDP + TCP). Every answer is computed from the current
//! policy for this node's principals, so cached catalog data can never grant
//! more than policy allows right now.

use crate::shared::Shared;
use outsy_discovery::dns::{answer, formerr, notimp, parse_question};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn reply(sh: &Shared, raw: &[u8], max_udp: Option<usize>) -> Option<Vec<u8>> {
    let q = match parse_question(raw) {
        Ok(q) => q,
        Err(_) => return formerr(raw),
    };
    if !sh.engine.live() {
        // Lease expired: names are withdrawn. REFUSED, never a stale answer.
        let mut r = notimp(&q);
        if r.len() > 3 {
            r[3] = (r[3] & 0xf0) | 5;
        }
        return Some(r);
    }
    let c = sh.policy();
    let who = c
        .nodes
        .get(&sh.node_id)
        .map(|n| c.principals_of(n))
        .unwrap_or_default();
    let ttl = sh.engine.lease_remaining().min(60) as u32;
    Some(answer(&c, &who, &q, ttl, max_udp))
}

pub async fn serve(sh: Arc<Shared>) -> std::io::Result<()> {
    let addr = sh.cfg.net.dns_listen;
    let udp = tokio::net::UdpSocket::bind(addr).await?;
    let tcp = tokio::net::TcpListener::bind(addr).await?;
    let sh2 = sh.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = tcp.accept().await else {
                continue;
            };
            let sh = sh2.clone();
            tokio::spawn(async move {
                let mut s = s;
                let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    loop {
                        let mut l = [0u8; 2];
                        if s.read_exact(&mut l).await.is_err() {
                            break;
                        }
                        let n = u16::from_be_bytes(l) as usize;
                        if n == 0 || n > 4096 {
                            break;
                        }
                        let mut b = vec![0u8; n];
                        if s.read_exact(&mut b).await.is_err() {
                            break;
                        }
                        let Some(r) = reply(&sh, &b, None) else { break };
                        let mut out = (r.len() as u16).to_be_bytes().to_vec();
                        out.extend_from_slice(&r);
                        if s.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            });
        }
    });
    let mut buf = [0u8; 1500];
    loop {
        let (n, from) = udp.recv_from(&mut buf).await?;
        if let Some(r) = reply(&sh, &buf[..n], Some(512)) {
            let _ = udp.send_to(&r, from).await;
        }
    }
}
