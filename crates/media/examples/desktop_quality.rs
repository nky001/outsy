//! What a remote desktop feels like on a bad link: how long a keystroke takes
//! and how much audio goes missing. Run it inside labs/media.sh.
//!
//!   desktop_quality <seconds>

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
    let secs: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(15);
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

    let start = |s| MediaPeer::start(Arc::new(s), MediaConfig::interactive());
    let (user, _user_play) = start(c.unwrap());
    let (_desktop, mut play) = start(s.unwrap());
    let mut input = play.take_input().unwrap();

    let t0 = Instant::now();
    let sender = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        let (mut keys, mut audio) = (0u32, 0u64);
        while t0.elapsed() < Duration::from_secs(secs) {
            tick.tick().await;
            // The event carries its own send time; both ends share a clock here.
            let code = t0.elapsed().as_micros() as u32;
            user.send_input(InputEvent::Key { code, down: false })
                .await
                .unwrap();
            keys += 1;
            if user
                .send(Kind::Audio, audio * 20_000, false, &[0u8; 160])
                .await
                .is_ok()
            {
                audio += 1;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        (user, keys, audio)
    });

    let (mut lat, mut heard) = (Vec::new(), 0u64);
    let mut slow: Vec<u32> = Vec::new();
    let end = tokio::time::sleep(Duration::from_millis(secs * 1000 + 700));
    tokio::pin!(end);
    loop {
        tokio::select! {
            Some(e) = input.recv() => if let InputEvent::Key { code, .. } = e {
                let ms = (t0.elapsed().as_micros() as f64 - f64::from(code)) / 1000.0;
                if ms > 60.0 {
                    slow.push(code / 1000);
                }
                lat.push(ms);
            },
            Some(f) = play.next() => heard += u64::from(f.kind == Kind::Audio),
            _ = &mut end => break,
        }
    }
    let (_user, keys, audio) = sender.await.unwrap();
    // When the slow keys were sent, in milliseconds from the start.
    eprintln!(
        "slow (>60 ms): {} keys, {} of them in the first second, last at {:?} ms",
        slow.len(),
        slow.iter().filter(|&&t| t < 1000).count(),
        slow.iter().max()
    );
    lat.sort_by(f64::total_cmp);
    println!(
        "{{\"keys_sent\":{keys},\"keys_delivered\":{},\"key_ms_p50\":{:.1},\"key_ms_p99\":{:.1},\"key_ms_max\":{:.1},\"audio_sent\":{audio},\"audio_played\":{heard}}}",
        lat.len(),
        pct(&lat, 0.5),
        pct(&lat, 0.99),
        pct(&lat, 1.0),
    );
}
