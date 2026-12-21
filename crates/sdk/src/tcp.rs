//! A way through networks that block UDP: QUIC datagrams carried in a TCP
//! stream, each behind a two-byte length.
//!
//! The session inside is the same end-to-end authenticated and encrypted one;
//! this only moves its packets, and whoever runs the TCP side learns nothing
//! more than a router would. It is a fallback, not an equal: a lost TCP segment
//! holds back every packet behind it.
//!
//! The server runs [`serve`] in front of a node; the client calls [`dial`] and
//! connects its node to the address returned.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;

/// A connection that carries nothing for this long is closed. A live session
/// sends keep-alives far more often.
const IDLE: Duration = Duration::from_secs(30);
/// Packets waiting to be written. Beyond this they are dropped, as a router
/// would, so that a slow link does not build seconds of delay.
const BACKLOG: usize = 64;

fn loopback_for(a: SocketAddr) -> SocketAddr {
    let ip = if a.is_ipv4() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    };
    SocketAddr::new(ip, 0)
}

async fn write_frames(
    mut to: tokio::net::tcp::OwnedWriteHalf,
    mut from: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    while let Some(packet) = from.recv().await {
        to.write_all(&(packet.len() as u16).to_be_bytes()).await?;
        to.write_all(&packet).await?;
    }
    Ok(())
}

async fn read_frame(from: &mut tokio::net::tcp::OwnedReadHalf) -> io::Result<Vec<u8>> {
    let n = tokio::time::timeout(IDLE, from.read_u16()).await??;
    let mut packet = vec![0; usize::from(n)];
    tokio::time::timeout(IDLE, from.read_exact(&mut packet)).await??;
    Ok(packet)
}

/// Carry packets between one TCP connection and one UDP socket until either
/// side fails or falls silent. `peer` is where received TCP packets go; when
/// `None`, it is learned from the first datagram and kept.
async fn pump(tcp: TcpStream, udp: UdpSocket, peer: Option<SocketAddr>) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    let (mut read, write) = tcp.into_split();
    let (tx, rx) = mpsc::channel(BACKLOG);
    let udp = Arc::new(udp);
    let (learned, mut known) = tokio::sync::watch::channel(peer);

    let outbound = {
        let udp = udp.clone();
        async move {
            let mut buf = vec![0; usize::from(u16::MAX)];
            loop {
                let (n, from) = match udp.recv_from(&mut buf).await {
                    Ok(got) => got,
                    // Windows reports an earlier undeliverable datagram here.
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(e),
                };
                let expected = *learned.borrow();
                match expected {
                    None => {
                        let _ = learned.send(Some(from));
                    }
                    Some(p) if p != from => continue,
                    Some(_) => {}
                }
                let _ = tx.try_send(buf[..n].to_vec());
            }
            #[allow(unreachable_code)]
            io::Result::Ok(())
        }
    };
    let inbound = async move {
        loop {
            let packet = read_frame(&mut read).await?;
            let to = *known.borrow_and_update();
            if let Some(to) = to {
                // A datagram that cannot be delivered is a lost datagram.
                let _ = udp.send_to(&packet, to).await;
            }
        }
        #[allow(unreachable_code)]
        io::Result::Ok(())
    };
    tokio::select! {
        r = outbound => r,
        r = inbound => r,
        r = write_frames(write, rx) => r,
    }
}

/// Accept TCP connections and relay each to `node` from its own UDP socket.
/// At most `limit` at a time; more are closed at once.
pub async fn serve(listener: TcpListener, node: SocketAddr, limit: usize) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(limit));
    loop {
        let (tcp, from) = match listener.accept().await {
            Ok(accepted) => accepted,
            // Out of descriptors, or a caller that gave up: neither should
            // end the relay for everyone else.
            Err(e) => {
                tracing::warn!(error = %e, "tcp relay: accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        // A node bound to "any address" is reached over loopback.
        let mut to = node;
        if to.ip().is_unspecified() {
            to.set_ip(loopback_for(node).ip());
        }
        let local = if to.ip().is_loopback() {
            loopback_for(to)
        } else if to.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let udp = match UdpSocket::bind(local).await {
            Ok(udp) => udp,
            Err(e) => {
                tracing::warn!(error = %e, "tcp relay: no socket for this caller");
                continue;
            }
        };
        tokio::spawn(async move {
            if let Err(e) = pump(tcp, udp, Some(to)).await {
                tracing::debug!(%from, error = %e, "tcp relay ended");
            }
            drop(slot);
        });
    }
}

/// Carry one accepted TCP connection to the UDP address `to`, for a server
/// that decides the destination itself.
pub async fn carry(tcp: TcpStream, to: SocketAddr) -> io::Result<()> {
    let local = if to.ip().is_loopback() {
        loopback_for(to)
    } else if to.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    pump(tcp, UdpSocket::bind(local).await?, Some(to)).await
}

/// Like [`dial`], through `outsy-relay --tcp`, to the member `node`.
pub async fn dial_node(server: SocketAddr, node: &str) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    let len = u8::try_from(node.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "node id too long"))?;
    let mut tcp = TcpStream::connect(server).await?;
    tcp.write_all(&[len]).await?;
    tcp.write_all(node.as_bytes()).await?;
    path_over(tcp).await
}

async fn path_over(tcp: TcpStream) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let local = udp.local_addr()?;
    let task = tokio::spawn(async move {
        if let Err(e) = pump(tcp, udp, None).await {
            tracing::debug!(error = %e, "tcp path ended");
        }
    });
    Ok((local, task))
}

/// Connect to a [`serve`] relay. Returns the local address to connect a node
/// to, and the task carrying the packets; abort it to close the path.
pub async fn dial(server: SocketAddr) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    path_over(TcpStream::connect(server).await?).await
}
