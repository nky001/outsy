//! Real certificates, real QUIC: audio and video between two peers.

use outsy_media::*;
use outsy_sdk::{Config, Node, Session};
use outsy_transport::{Admit, Identity};
use outsy_trust::{DeviceKey, TenantSecrets};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn device(t: &TenantSecrets, issuer: &outsy_trust::IssuerCredential) -> (String, Identity) {
    let k = DeviceKey::generate().unwrap();
    let cert = issuer.sign_csr(&k.csr_pem().unwrap(), 30).unwrap();
    let chain = format!("{cert}{}", issuer.cert_pem);
    let _ = t;
    (
        k.node_id(),
        Identity::from_pem(&chain, &k.to_pem()).unwrap(),
    )
}

async fn pair() -> (Arc<Session>, Arc<Session>, Node, Node) {
    let t = TenantSecrets::generate().unwrap();
    let issuer = t.issue_issuer(30).unwrap();
    let root = t.bundle().root_der().unwrap();
    let admit: Admit = Arc::new(|_| Ok(()));
    let allow = |_: &str, s: &str| s.starts_with("media.");
    let mk = |id: Identity| {
        let cfg = Config::new(id, root.clone(), admit.clone(), Arc::new(allow));
        Node::bind("127.0.0.1:0".parse().unwrap(), cfg).unwrap()
    };
    let (sid, sident) = device(&t, &issuer);
    let (_, cident) = device(&t, &issuer);
    let (server, client) = (mk(sident), mk(cident));
    let addr = server.local_addr().unwrap();
    let (c, s) = tokio::join!(client.connect(addr, &sid), server.accept());
    (Arc::new(c.unwrap()), Arc::new(s.unwrap()), client, server)
}

#[tokio::test]
async fn video_and_audio_arrive_in_order_and_complete() {
    let (a, b, _x, _y) = pair().await;
    let (tx, _tx_play) = MediaPeer::start(a, MediaConfig::interactive());
    let (_rx, mut play) = MediaPeer::start(b, MediaConfig::interactive());

    let sender = tokio::spawn(async move {
        let t0 = Instant::now();
        for i in 0..60u64 {
            let pts = t0.elapsed().as_micros() as u64;
            let big: Vec<u8> = (0..20_000).map(|n| (n as u64 + i) as u8).collect();
            tx.send(Kind::Video, pts, i % 30 == 0, &big).await.unwrap();
            tx.send(Kind::Audio, pts, true, &[i as u8; 120])
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(16)).await;
        }
        tx
    });

    let (mut video, mut audio) = (Vec::new(), Vec::new());
    while video.len() < 60 || audio.len() < 60 {
        let f = tokio::time::timeout(Duration::from_secs(5), play.next())
            .await
            .expect("timed out waiting for media")
            .expect("connection ended");
        match f.kind {
            Kind::Video => {
                assert_eq!(f.data.len(), 20_000);
                assert_eq!(f.key, f.seq % 30 == 0);
                video.push(f.seq);
            }
            Kind::Audio => {
                assert_eq!(f.data.len(), 120);
                audio.push(f.seq);
            }
            Kind::Data => unreachable!(),
        }
    }
    assert_eq!(video, (0..60).collect::<Vec<_>>());
    assert_eq!(audio, (0..60).collect::<Vec<_>>());
    let tx = sender.await.unwrap();
    assert!(tx.stats().sent_packets >= 60 * 17);
}

#[tokio::test]
async fn the_sender_learns_the_rate_and_data_messages_pass() {
    let (a, b, _x, _y) = pair().await;
    let (tx, mut p1) = MediaPeer::start(a, MediaConfig::interactive());
    let (rx, _p2) = MediaPeer::start(b, MediaConfig::interactive());
    let start = tx.target_bitrate();
    // Let the controller see a clean loopback for a while.
    for i in 0..30u8 {
        rx.send(Kind::Data, u64::from(i), false, b"cursor")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let f = tokio::time::timeout(Duration::from_secs(2), p1.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.kind, Kind::Data);
    assert_eq!(&f.data[..], b"cursor");
    assert!(
        tx.target_bitrate() > start,
        "{} vs {start}",
        tx.target_bitrate()
    );
    assert_eq!(tx.stats().fec_group, 0, "a clean path pays no parity");
}
