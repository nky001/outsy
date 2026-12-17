//! What a viewer sees: a simulated video and audio stream across a shaped
//! network, measured at the playout point. Run it inside labs/media.sh.
//!
//!   stream_quality <adaptive|fixed> <seconds> <fixed-mbit> <fps>
//!
//! `adaptive` encodes at the rate the controller gives. `fixed` ignores it and
//! encodes at a constant rate, as an encoder without feedback does. Latency is
//! capture-to-playout, measured on one clock because both ends run here.

use outsy_media::*;
use outsy_sdk::{Config, Node};
use outsy_transport::{Admit, Identity};
use outsy_trust::{DeviceKey, TenantSecrets};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn device(issuer: &outsy_trust::IssuerCredential) -> (String, Identity) {
    let k = DeviceKey::generate().unwrap();
    let cert = issuer.sign_csr(&k.csr_pem().unwrap(), 30).unwrap();
    let chain = format!("{cert}{}", issuer.cert_pem);
    (
        k.node_id(),
        Identity::from_pem(&chain, &k.to_pem()).unwrap(),
    )
}

fn pct(v: &[f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v[((v.len() - 1) as f64 * p).round() as usize]
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let adaptive = a.get(1).is_none_or(|m| m == "adaptive");
    let secs: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(15);
    let fixed_bps = (a.get(3).and_then(|s| s.parse::<f64>().ok()).unwrap_or(8.0) * 1e6) as u64;
    let fps: u64 = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(30);

    let secrets = TenantSecrets::generate().unwrap();
    let issuer = secrets.issue_issuer(30).unwrap();
    let root = secrets.bundle().root_der().unwrap();
    let admit: Admit = Arc::new(|_| Ok(()));
    let mk = |ident: Identity| {
        let cfg = Config::new(
            ident,
            root.clone(),
            admit.clone(),
            Arc::new(|_: &str, s: &str| s.starts_with("media.")),
        );
        Node::bind("127.0.0.1:0".parse().unwrap(), cfg).unwrap()
    };
    let (sid, sident) = device(&issuer);
    let (_, cident) = device(&issuer);
    let (server, client) = (mk(sident), mk(cident));
    let addr = server.local_addr().unwrap();
    let (c, s) = tokio::join!(client.connect(addr, &sid), server.accept());
    let (sender_sess, viewer_sess) = (Arc::new(c.unwrap()), Arc::new(s.unwrap()));

    let (tx, _unused) = MediaPeer::start(sender_sess, MediaConfig::interactive());
    let (viewer, mut play) = MediaPeer::start(viewer_sess, MediaConfig::interactive());

    let t0 = Instant::now();
    let period = Duration::from_micros(1_000_000 / fps);
    let sender = {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut next = Instant::now();
            let (mut n, mut last_key, mut key_requests) = (0u64, Instant::now(), 0u64);
            let mut dropped = 0u64;
            let mut bps_sum = 0u128;
            while t0.elapsed() < Duration::from_secs(secs) {
                next += period;
                let pts = t0.elapsed().as_micros() as u64;
                let want_key = tx.take_keyframe_request();
                key_requests += u64::from(want_key);
                let key = n == 0 || want_key || last_key.elapsed() > Duration::from_secs(4);
                if key {
                    last_key = Instant::now();
                }
                let bps = if adaptive {
                    tx.target_bitrate()
                } else {
                    fixed_bps
                };
                bps_sum += u128::from(bps);
                // Key frames are 3x a delta frame; delta frames carry the rest.
                let mean = (bps / 8 / fps) as usize;
                let size = if key { mean * 3 } else { mean * 3 / 4 }.max(200);
                let body = vec![n as u8; size];
                match tx.send(Kind::Video, pts, key, &body).await {
                    Ok(_) => {}
                    Err(MediaError::Send(_)) => dropped += 1,
                    Err(e) => panic!("{e}"),
                }
                let _ = tx.send(Kind::Audio, pts, true, &[0u8; 160]).await;
                n += 1;
                tokio::time::sleep_until(next.into()).await;
            }
            (
                n,
                dropped,
                key_requests,
                (bps_sum / u128::from(n.max(1))) as u64,
            )
        })
    };

    let mut lat: Vec<f64> = Vec::new();
    let (mut frames, mut freezes) = (0u64, 0u64);
    let mut last_video = Instant::now();
    let end = t0 + Duration::from_secs(secs + 2);
    while let Ok(Some(f)) = tokio::time::timeout_at(end.into(), play.next()).await {
        if f.kind != Kind::Video {
            continue;
        }
        let now = Instant::now();
        if now.duration_since(last_video) > period * 3 && frames > 0 {
            freezes += 1;
        }
        last_video = now;
        frames += 1;
        lat.push((now.duration_since(t0).as_micros() as f64 - f.pts_us as f64) / 1000.0);
    }
    let (sent, dropped, key_requests, mean_bps) = sender.await.unwrap();
    lat.sort_by(|x, y| x.total_cmp(y));
    let st = viewer.stats();
    let c = tx.stats().cuts;
    println!(
        "{{\"mode\":\"{}\",\"frames_sent\":{sent},\"frames_shown\":{frames},\"shown_pct\":{:.1},\"dropped_at_sender\":{dropped},\"freezes\":{freezes},\"latency_p50_ms\":{:.1},\"latency_p95_ms\":{:.1},\"latency_p99_ms\":{:.1},\"mean_encode_mbit\":{:.2},\"recovered_by_parity\":{},\"key_requests\":{key_requests},\"cuts_queue\":{},\"cuts_heavy\":{}}}",
        if adaptive { "adaptive" } else { "fixed" },
        100.0 * frames as f64 / sent.max(1) as f64,
        pct(&lat, 0.5),
        pct(&lat, 0.95),
        pct(&lat, 0.99),
        mean_bps as f64 / 1e6,
        st.video.recovered,
        c.queue,
        c.heavy_loss,
    );
}
