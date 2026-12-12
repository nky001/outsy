//! TUN <-> peer datagram loops.

use crate::shared::Shared;
use bytes::{Bytes, BytesMut};
use outsy_net::{icmp, DropReason};
use outsy_transport::{max_inner_packet, FRAME_IP};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::unix::AsyncFd;

const BUF: usize = 2048;

fn sys_read(fd: i32, buf: &mut [u8]) -> std::io::Result<usize> {
    // SAFETY: `buf` is valid for writes of its length for the call duration.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn sys_write(fd: i32, buf: &[u8]) -> std::io::Result<usize> {
    // SAFETY: `buf` is valid for reads of its length for the call duration.
    let n = unsafe { libc::write(fd, buf.as_ptr() as *const _, buf.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[allow(deprecated)] // AsyncFd::register needs the newer tokio; the fd is owned and non-blocking.
pub fn wrap(fd: OwnedFd) -> std::io::Result<Arc<AsyncFd<OwnedFd>>> {
    Ok(Arc::new(AsyncFd::new(fd)?))
}

pub async fn write_packet(tun: &AsyncFd<OwnedFd>, pkt: &[u8]) -> std::io::Result<()> {
    loop {
        let mut g = tun.writable().await?;
        match g.try_io(|i| sys_write(i.as_raw_fd(), pkt)) {
            Ok(r) => return r.map(|_| ()),
            Err(_would_block) => continue,
        }
    }
}

/// Read packets from the TUN, authorize and forward them to the right peer.
pub async fn read_loop(sh: Arc<Shared>, tun: Arc<AsyncFd<OwnedFd>>) {
    let mut pool = BytesMut::new();
    loop {
        let mut g = match tun.readable().await {
            Ok(g) => g,
            Err(e) => {
                tracing::error!("tun readable: {e}");
                return;
            }
        };
        // Drain everything that is ready before awaiting again. Packets are cut
        // from one pre-zeroed buffer, so there is one allocation per 64 packets
        // instead of one per packet.
        loop {
            if pool.len() < BUF {
                pool = BytesMut::zeroed(BUF * 64);
            }
            // One byte of headroom so the frame tag needs no copy.
            match g.try_io(|i| sys_read(i.as_raw_fd(), &mut pool[1..BUF])) {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    let mut buf = pool.split_to(n + 1);
                    buf[0] = FRAME_IP;
                    forward(&sh, &tun, buf).await;
                }
                Ok(Err(e)) => {
                    tracing::error!("tun read: {e}");
                    return;
                }
                Err(_would_block) => break,
            }
        }
    }
}

async fn forward(sh: &Arc<Shared>, tun: &Arc<AsyncFd<OwnedFd>>, mut buf: BytesMut) {
    let now = Instant::now();
    // Keep the packet's header as the local stack sent it: outbound() may rewrite
    // addresses (alias <-> real), but a "too big" error must quote the original
    // header or the sender's (or conntrack's) flow lookup will not match it.
    let mut orig_hdr = [0u8; 48];
    let hl = (buf.len() - 1).min(orig_hdr.len());
    orig_hdr[..hl].copy_from_slice(&buf[1..1 + hl]);
    let peer = match sh.engine.outbound(&mut buf[1..], now) {
        Ok(p) => p,
        Err(d) => {
            tracing::debug!(reason = d.reason.as_str(), detail = %d.detail, "drop outbound");
            return;
        }
    };
    let Some(pc) = sh.conn(&peer.id) else {
        tracing::debug!(peer = %peer.id, "no session to peer; dropping");
        return;
    };
    let max = max_inner_packet(&pc.conn);
    let inner = buf.len() - 1;
    let is_v6 = buf[1] >> 4 == 6;
    match max {
        None => return,
        Some(m) if is_v6 && m < 1280 => {
            // This path cannot carry the IPv6 minimum; IPv6 is unavailable here.
            sh.engine.stats.count_drop(DropReason::Ipv6Unavailable);
            return;
        }
        Some(m) if inner > m => {
            sh.engine.stats.count_drop(DropReason::TooBig);
            if let Some(err) = icmp::too_big(&orig_hdr[..hl], m) {
                let _ = write_packet(tun, &err).await;
            }
            return;
        }
        _ => {}
    }
    // Quinn may discard an older queued datagram to make room; that is visible
    // as `datagram_drops` in `outsy counters` via connection stats.
    if let Err(e) = pc.conn.send_datagram(buf.freeze()) {
        tracing::debug!("send_datagram: {e}");
    }
}

/// Receive datagrams from one peer and inject authorized packets into the TUN.
pub async fn recv_loop(
    sh: Arc<Shared>,
    tun: Arc<AsyncFd<OwnedFd>>,
    peer: String,
    conn: outsy_transport::quinn::Connection,
) {
    while let Ok(d) = conn.read_datagram().await {
        handle_datagram(&sh, &tun, &peer, d).await;
    }
}

async fn handle_datagram(sh: &Arc<Shared>, tun: &Arc<AsyncFd<OwnedFd>>, peer: &str, d: Bytes) {
    if d.first() != Some(&FRAME_IP) {
        return;
    }
    let mut buf = match d.try_into_mut() {
        Ok(b) => b,
        Err(b) => BytesMut::from(&b[..]),
    };
    if let Err(r) = sh.engine.inbound(peer, &mut buf[1..], Instant::now()) {
        tracing::debug!(peer, reason = r.reason.as_str(), detail = %r.detail, "drop inbound");
        return;
    }
    if let Err(e) = write_packet(tun, &buf[1..]).await {
        tracing::debug!("tun write: {e}");
    }
}
