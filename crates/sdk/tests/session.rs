//! Real certificates, real QUIC over loopback: what the SDK promises.

use outsy_sdk::*;
use outsy_transport::{Admit, Identity};
use outsy_trust::{DeviceKey, TenantSecrets};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

struct Tenant {
    secrets: TenantSecrets,
    issuer: outsy_trust::IssuerCredential,
}

impl Tenant {
    fn new() -> Self {
        let secrets = TenantSecrets::generate().unwrap();
        let issuer = secrets.issue_issuer(30).unwrap();
        Self { secrets, issuer }
    }

    fn device(&self) -> (String, Identity) {
        let k = DeviceKey::generate().unwrap();
        let cert = self.issuer.sign_csr(&k.csr_pem().unwrap(), 30).unwrap();
        let chain = format!("{cert}{}", self.issuer.cert_pem);
        (
            k.node_id(),
            Identity::from_pem(&chain, &k.to_pem()).unwrap(),
        )
    }

    fn root(&self) -> Vec<u8> {
        self.secrets.bundle().root_der().unwrap()
    }
}

fn node(t: &Tenant, allow: impl Fn(&str, &str) -> bool + Send + Sync + 'static) -> (String, Node) {
    let (id, ident) = t.device();
    let admit: Admit = Arc::new(|_| Ok(()));
    let cfg = Config::new(ident, t.root(), admit, Arc::new(allow));
    (id, Node::bind("127.0.0.1:0".parse().unwrap(), cfg).unwrap())
}

async fn connected(
    server_allows: impl Fn(&str, &str) -> bool + Send + Sync + 'static,
) -> (Session, Session, Node, Node) {
    let t = Tenant::new();
    let (sid, server) = node(&t, server_allows);
    let (_, client) = node(&t, |_, _| false);
    let addr = server.local_addr().unwrap();
    let (c, s) = tokio::join!(client.connect(addr, &sid), server.accept());
    (c.unwrap(), s.unwrap(), client, server)
}

const WAIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn datagrams_flow_to_the_service_that_allowed_them() {
    let (c, s, _a, _b) = connected(|_, svc| svc == "display.cast").await;
    let flow = c
        .open_flow(FlowSpec::realtime(
            "display.cast",
            Duration::from_millis(500),
        ))
        .await
        .unwrap();
    for i in 0..50u8 {
        flow.send(&[i; 200]).unwrap();
    }
    let mut got = 0;
    while got < 50 {
        let d = tokio::time::timeout(WAIT, s.recv()).await.unwrap().unwrap();
        assert_eq!(&*d.service, "display.cast");
        assert_eq!(d.flow, flow.id());
        assert_eq!(d.payload.len(), 200);
        got += 1;
    }
}

#[tokio::test]
async fn a_service_the_peer_does_not_allow_is_refused() {
    let (c, _s, _a, _b) = connected(|_, svc| svc == "display.cast").await;
    let denied = c.open_flow(FlowSpec::bulk("display.admin")).await;
    assert!(
        matches!(denied, Err(OpenError::Denied)),
        "{:?}",
        denied.err()
    );
    assert!(matches!(
        c.open_flow(FlowSpec::bulk("bad name!")).await,
        Err(OpenError::BadService)
    ));
    // A refused stream is reset with the denial code.
    let (_tx, mut rx) = c
        .open_stream("display.admin", Class::Interactive)
        .await
        .unwrap();
    let r = tokio::time::timeout(WAIT, rx.read_to_end(16))
        .await
        .unwrap();
    match r {
        Err(quinn_reset) => assert!(
            format!("{quinn_reset:?}").contains("403"),
            "{quinn_reset:?}"
        ),
        Ok(_) => panic!("a refused stream must not read as a clean end"),
    }
}

#[tokio::test]
async fn datagrams_on_a_flow_nobody_opened_are_dropped() {
    let (c, s, _a, _b) = connected(|_, _| true).await;
    let _ = &s;
    // Forge a flow datagram for an id the peer never authorized.
    let mut raw = vec![outsy_sdk::wire::FRAME_FLOW, 9, 0];
    raw.extend_from_slice(b"sneaky");
    c.connection().send_datagram(raw.into()).unwrap();
    // Then a real one, so we know the forged one has been seen and passed over.
    let f = c.open_flow(FlowSpec::bulk("x")).await.unwrap();
    f.send(b"real").unwrap();
    let d = tokio::time::timeout(WAIT, s.recv()).await.unwrap().unwrap();
    assert_eq!(&d.payload[..], b"real");
    assert_eq!(s.metrics().rx_unauthorized, 1);
}

#[tokio::test]
async fn streams_carry_requests_and_replies() {
    let (c, s, _a, _b) = connected(|_, svc| svc == "echo").await;
    tokio::spawn(async move {
        let mut inc = s.accept_stream().await.unwrap();
        assert_eq!(inc.service, "echo");
        assert_eq!(inc.class, Class::Interactive);
        let body = inc.recv.read_to_end(1 << 16).await.unwrap();
        inc.send.write_all(&body).await.unwrap();
        inc.send.finish().unwrap();
        let _ = inc.send.stopped().await;
        drop(s);
    });
    let (mut tx, mut rx) = c.open_stream("echo", Class::Interactive).await.unwrap();
    tx.write_all(b"ping").await.unwrap();
    tx.finish().unwrap();
    let back = tokio::time::timeout(WAIT, rx.read_to_end(64))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, b"ping");
}

#[tokio::test]
async fn latest_only_flows_keep_the_newest_under_a_burst() {
    let (c, s, _a, _b) = connected(|_, _| true).await;
    let f = c
        .open_flow(FlowSpec::interactive("pointer").latest_only())
        .await
        .unwrap();
    for i in 0..200u32 {
        f.send(&i.to_le_bytes()).unwrap();
    }
    let mut last = 0u32;
    let mut count = 0;
    while let Ok(Some(d)) = tokio::time::timeout(Duration::from_millis(300), s.recv()).await {
        last = u32::from_le_bytes(d.payload[..4].try_into().unwrap());
        count += 1;
    }
    assert_eq!(last, 199, "the newest position must arrive");
    assert!(count < 200, "stale positions were skipped, got {count}");
}

#[tokio::test]
async fn oversized_datagrams_are_refused_with_the_path_limit() {
    let (c, _s, _a, _b) = connected(|_, _| true).await;
    let f = c.open_flow(FlowSpec::bulk("x")).await.unwrap();
    match f.send(&vec![0u8; 5000]) {
        Err(SendError::TooLarge { max, .. }) => assert!((1200..=1500).contains(&max)),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn metrics_describe_the_path() {
    let (c, s, _a, _b) = connected(|_, _| true).await;
    let f = c
        .open_flow(FlowSpec::realtime("m", Duration::from_secs(1)))
        .await
        .unwrap();
    let mut rx = c.subscribe_metrics(Duration::from_millis(20));
    for _ in 0..100 {
        f.send(&[7u8; 800]).unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    while tokio::time::timeout(Duration::from_millis(200), s.recv())
        .await
        .is_ok()
    {}
    rx.changed().await.unwrap();
    let m = rx.borrow().clone();
    assert!(m.mtu >= 1200, "{m:?}");
    assert!(m.max_datagram.is_some());
    assert!(m.sent_packets > 0 && m.congestion_window > 0, "{m:?}");
    assert!(m.capacity_estimate_bps.is_some() || m.rtt.is_zero());
    let rt = &m.classes[Class::Realtime as usize];
    assert_eq!(rt.accepted, 100);
    assert_eq!(rt.sent + rt.expired + rt.overflowed + rt.queued, 100);
    assert!(s.metrics().rx_datagrams > 0);
}

#[tokio::test]
async fn the_sdk_and_the_tunnel_refuse_each_other() {
    use outsy_model::ALPN_PEER;
    let t = Tenant::new();
    let (sid, server) = node(&t, |_, _| true);
    let addr = server.local_addr().unwrap();
    // A client that speaks the tunnel protocol must not get in.
    let (_, ident) = t.device();
    let admit: Admit = Arc::new(|_| Ok(()));
    let tls = outsy_transport::tls_pair_for(
        &[ALPN_PEER],
        ALPN_PEER,
        &t.root(),
        &ident,
        admit,
        &outsy_transport::Tuning::default(),
        None,
    )
    .unwrap();
    let ep = outsy_transport::endpoint(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        None,
        Some(tls.client),
    )
    .unwrap();
    let r = tokio::time::timeout(WAIT, outsy_transport::dial(&ep, addr, &sid))
        .await
        .unwrap();
    assert!(
        r.is_err(),
        "a tunnel client must not complete a handshake with an SDK node"
    );
}

#[tokio::test]
async fn connecting_to_the_wrong_node_fails() {
    let t = Tenant::new();
    let (_, server) = node(&t, |_, _| true);
    let (other_id, _) = t.device();
    let (_, client) = node(&t, |_, _| false);
    let addr = server.local_addr().unwrap();
    let r = tokio::time::timeout(WAIT, client.connect(addr, &other_id))
        .await
        .unwrap();
    assert!(r.is_err());
}

#[tokio::test]
async fn a_node_outside_the_tenant_cannot_connect() {
    let t = Tenant::new();
    let (sid, server) = node(&t, |_, _| true);
    let stranger = Tenant::new();
    let (_, client) = node(&stranger, |_, _| false);
    let addr = server.local_addr().unwrap();
    let r = tokio::time::timeout(WAIT, client.connect(addr, &sid))
        .await
        .unwrap();
    assert!(r.is_err());
}

#[tokio::test]
async fn withdrawing_access_stops_a_flow_that_is_already_open() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let open = Arc::new(AtomicBool::new(true));
    let gate = open.clone();
    let (c, s, _a, _b) = connected(move |_, _| gate.load(Ordering::Relaxed)).await;
    let flow = c
        .open_flow(FlowSpec::interactive("display.cast"))
        .await
        .unwrap();
    flow.send(b"before").unwrap();
    let d = tokio::time::timeout(WAIT, s.recv()).await.unwrap().unwrap();
    assert_eq!(&d.payload[..], b"before");

    open.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for _ in 0..10 {
        let _ = flow.send(b"after");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(500), s.recv())
            .await
            .is_err(),
        "a withdrawn flow still delivered"
    );
    assert!(s.metrics().rx_unauthorized > 0);
}
