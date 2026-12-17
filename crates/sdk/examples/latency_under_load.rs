//! How long does a small, urgent message take while bulk traffic saturates the
//! link? Run it inside a shaped network (see labs/latency.sh).
//!
//!   latency_under_load <raw|sdk> <send-buffer-kb> <seconds> <bulk-mbit>
//!
//! `raw` hands every datagram straight to the transport. `sdk` goes through the
//! scheduler. Both use the same connection, certificates and congestion
//! controller; only the way datagrams are queued differs.

use outsy_sdk::{wire::FRAME_FLOW, Config, FlowSpec, Node};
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
    let (mode, buf_kb, secs, bulk_mbit): (&str, usize, u64, f64) = (
        a.get(1).map_or("sdk", String::as_str),
        a.get(2).and_then(|s| s.parse().ok()).unwrap_or(64),
        a.get(3).and_then(|s| s.parse().ok()).unwrap_or(8),
        a.get(4).and_then(|s| s.parse().ok()).unwrap_or(40.0),
    );
    let raw = mode == "raw";

    let secrets = TenantSecrets::generate().unwrap();
    let issuer = secrets.issue_issuer(30).unwrap();
    let root = secrets.bundle().root_der().unwrap();
    let admit: Admit = Arc::new(|_| Ok(()));
    let mk = |ident: Identity| {
        let mut cfg = Config::new(
            ident,
            root.clone(),
            admit.clone(),
            Arc::new(|_: &str, _: &str| true),
        );
        cfg.tuning.datagram_send_buffer = buf_kb << 10;
        cfg.interactive_budget = None;
        Node::bind("127.0.0.1:0".parse().unwrap(), cfg).unwrap()
    };
    let (sid, sident) = device(&issuer);
    let (_, cident) = device(&issuer);
    let server = mk(sident);
    let client = mk(cident);
    let addr = server.local_addr().unwrap();
    let (c, s) = tokio::join!(client.connect(addr, &sid), server.accept());
    let (c, s) = (c.unwrap(), s.unwrap());

    let input = c.open_flow(FlowSpec::interactive("input")).await.unwrap();
    let bulk = c.open_flow(FlowSpec::bulk("bulk")).await.unwrap();
    let (input_id, bulk_id) = (input.id(), bulk.id());
    let t0 = Instant::now();

    let rx = tokio::spawn(async move {
        let mut delays: Vec<(f64, f64)> = Vec::new();
        let mut bulk_bytes = 0u64;
        while let Some(d) = s.recv().await {
            let now = t0.elapsed().as_secs_f64();
            if d.flow == input_id {
                let sent = f64::from_le_bytes(d.payload[..8].try_into().unwrap());
                delays.push((sent, (now - sent) * 1000.0));
            } else if d.flow == bulk_id {
                bulk_bytes += d.payload.len() as u64;
            }
        }
        (delays, bulk_bytes)
    });

    let frame = |id: u16, ts: f64, len: usize| {
        let mut v = vec![FRAME_FLOW, id as u8, (id >> 8) as u8];
        v.extend_from_slice(&ts.to_le_bytes());
        v.resize(3 + len, 0);
        bytes::Bytes::from(v)
    };
    let conn = c.connection().clone();
    let end = Duration::from_secs(secs);

    let conn2 = conn.clone();
    let input_task = tokio::spawn(async move {
        let mut sent = 0u32;
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        while t0.elapsed() < end {
            tick.tick().await;
            let ts = t0.elapsed().as_secs_f64();
            let mut p = ts.to_le_bytes().to_vec();
            p.resize(64, 0);
            if raw {
                let _ = conn2.send_datagram(frame(input_id, ts, 64));
            } else {
                let _ = input.send(&p);
            }
            sent += 1;
        }
        (sent, input)
    });

    let bulk_task = tokio::spawn(async move {
        let per_sec = bulk_mbit * 1e6 / 8.0;
        let mut sent_bytes = 0.0f64;
        let mut tick = tokio::time::interval(Duration::from_millis(1));
        while t0.elapsed() < end {
            tick.tick().await;
            while sent_bytes < per_sec * t0.elapsed().as_secs_f64() {
                let ts = t0.elapsed().as_secs_f64();
                if raw {
                    let _ = conn.send_datagram(frame(bulk_id, ts, 1200));
                } else {
                    let _ = bulk.send(&[0u8; 1200]);
                }
                sent_bytes += 1203.0;
            }
        }
        bulk
    });

    let (sent, input) = input_task.await.unwrap();
    let bulk = bulk_task.await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let m = c.metrics();
    drop((input, bulk));
    c.close();
    let (mut delays, bulk_bytes) = rx.await.unwrap();
    delays.retain(|(sent_at, _)| *sent_at > 2.0);
    let n = delays.len();
    let mut ms: Vec<f64> = delays.iter().map(|d| d.1).collect();
    ms.sort_by(|a, b| a.total_cmp(b));
    let expected = sent.saturating_sub(200) as usize;
    println!(
        "{{\"mode\":\"{mode}\",\"send_buffer_kb\":{buf_kb},\"input_received\":{n},\"input_sent\":{expected},\"input_p50_ms\":{:.1},\"input_p95_ms\":{:.1},\"input_p99_ms\":{:.1},\"input_max_ms\":{:.1},\"bulk_goodput_mbit\":{:.1},\"rtt_ms\":{:.1}}}",
        pct(&ms, 0.5),
        pct(&ms, 0.95),
        pct(&ms, 0.99),
        ms.last().copied().unwrap_or(f64::NAN),
        bulk_bytes as f64 * 8.0 / 1e6 / secs as f64,
        m.rtt.as_secs_f64() * 1000.0,
    );
}
