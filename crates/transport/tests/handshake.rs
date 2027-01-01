//! TRUST-01 step 1 at the transport level: strict hybrid negotiation, rejection
//! of classical-only peers, wrong tenant, unadmitted nodes, no 0-RTT/resumption,
//! on a direct path and through an opaque UDP relay.

use outsy_transport::*;
use outsy_trust::*;
use std::net::SocketAddr;
use std::sync::Arc;

struct Tenant {
    secrets: TenantSecrets,
    issuer: IssuerCredential,
}

struct Node {
    id: String,
    ident: Identity,
}

fn tenant() -> Tenant {
    let secrets = TenantSecrets::generate().unwrap();
    let issuer = secrets.issue_issuer(30).unwrap();
    Tenant { secrets, issuer }
}

fn node(t: &Tenant) -> Node {
    let k = DeviceKey::generate().unwrap();
    let cert = t.issuer.sign_csr(&k.csr_pem().unwrap(), 30).unwrap();
    let chain = format!("{cert}{}", t.issuer.cert_pem);
    Node {
        id: k.node_id(),
        ident: Identity::from_pem(&chain, &k.to_pem()).unwrap(),
    }
}

fn root(t: &Tenant) -> Vec<u8> {
    t.secrets.bundle().root_der().unwrap()
}

fn allow_all() -> Admit {
    Arc::new(|_| Ok(()))
}

fn allow_only(id: String) -> Admit {
    Arc::new(move |n| {
        if n == id {
            Ok(())
        } else {
            Err("not in policy".into())
        }
    })
}

fn ep(tls: TlsPair, server: bool) -> quinn::Endpoint {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    endpoint(
        addr,
        if server { Some(tls.server) } else { None },
        Some(tls.client),
    )
    .unwrap()
}

async fn serve_once(e: quinn::Endpoint) -> tokio::task::JoinHandle<Option<String>> {
    tokio::spawn(async move {
        let inc = e.accept().await?;
        let c = inc.await.ok()?;
        let id = peer_node_id(&c);
        // keep alive briefly so the client can finish
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        id
    })
}

#[tokio::test]
async fn strict_hybrid_succeeds_and_is_observed() {
    let t = tenant();
    let (a, b) = (node(&t), node(&t));
    let tuning = Tuning::default();
    let sa = tls_pair(&root(&t), &a.ident, allow_all(), &tuning, None).unwrap();
    let sb = tls_pair(&root(&t), &b.ident, allow_all(), &tuning, None).unwrap();
    let server = ep(sa, true);
    let addr = server.local_addr().unwrap();
    let h = serve_once(server).await;
    let client = ep(sb, false);
    let before = kx_stats();
    let c = dial(&client, addr, &a.id).await.expect("strict handshake");
    let after = kx_stats();
    assert!(
        after.hybrid_completed >= before.hybrid_completed + 2,
        "both sides complete the hybrid exchange"
    );
    assert_eq!(after.other_completed, before.other_completed);
    assert_eq!(peer_node_id(&c).as_deref(), Some(a.id.as_str()));
    assert!(max_inner_packet(&c).unwrap() >= 1100);
    assert_eq!(h.await.unwrap().as_deref(), Some(b.id.as_str()));
}

#[tokio::test]
async fn classical_only_client_is_rejected() {
    let t = tenant();
    let (a, b) = (node(&t), node(&t));
    let tuning = Tuning::default();
    let sa = tls_pair(&root(&t), &a.ident, allow_all(), &tuning, None).unwrap();
    let sb = tls_pair(
        &root(&t),
        &b.ident,
        allow_all(),
        &tuning,
        Some(provider_classical_only()),
    )
    .unwrap();
    let server = ep(sa, true);
    let addr = server.local_addr().unwrap();
    let _h = serve_once(server).await;
    let client = ep(sb, false);
    assert!(dial(&client, addr, &a.id).await.is_err());
}

#[tokio::test]
async fn classical_only_server_is_rejected() {
    let t = tenant();
    let (a, b) = (node(&t), node(&t));
    let tuning = Tuning::default();
    let sa = tls_pair(
        &root(&t),
        &a.ident,
        allow_all(),
        &tuning,
        Some(provider_classical_only()),
    )
    .unwrap();
    let sb = tls_pair(&root(&t), &b.ident, allow_all(), &tuning, None).unwrap();
    let server = ep(sa, true);
    let addr = server.local_addr().unwrap();
    let _h = serve_once(server).await;
    let client = ep(sb, false);
    assert!(dial(&client, addr, &a.id).await.is_err());
}

#[tokio::test]
async fn permissive_peer_does_not_downgrade_strict_peer() {
    // A peer that offers both groups still lands on the hybrid group when the
    // other side is strict; and never on X25519.
    let t = tenant();
    let (a, b) = (node(&t), node(&t));
    let tuning = Tuning::default();
    let sa = tls_pair(&root(&t), &a.ident, allow_all(), &tuning, None).unwrap();
    let sb = tls_pair(
        &root(&t),
        &b.ident,
        allow_all(),
        &tuning,
        Some(provider_with_classical()),
    )
    .unwrap();
    let server = ep(sa, true);
    let addr = server.local_addr().unwrap();
    let _h = serve_once(server).await;
    let client = ep(sb, false);
    let before = kx_stats();
    dial(&client, addr, &a.id)
        .await
        .expect("hybrid is mutually supported");
    assert_eq!(kx_stats().other_completed, before.other_completed);
}

#[tokio::test]
async fn wrong_tenant_is_rejected() {
    let (t1, t2) = (tenant(), tenant());
    let (a, b) = (node(&t1), node(&t2));
    let tuning = Tuning::default();
    let sa = tls_pair(&root(&t1), &a.ident, allow_all(), &tuning, None).unwrap();
    // b trusts t2's root and presents a t2 chain
    let sb = tls_pair(&root(&t2), &b.ident, allow_all(), &tuning, None).unwrap();
    let server = ep(sa, true);
    let addr = server.local_addr().unwrap();
    let _h = serve_once(server).await;
    let client = ep(sb, false);
    assert!(dial(&client, addr, &a.id).await.is_err());
}

#[tokio::test]
async fn unadmitted_and_revoked_nodes_are_refused() {
    let t = tenant();
    let (a, b, c) = (node(&t), node(&t), node(&t));
    let tuning = Tuning::default();
    // server only admits b
    let sa = tls_pair(&root(&t), &a.ident, allow_only(b.id.clone()), &tuning, None).unwrap();
    let sb = tls_pair(&root(&t), &b.ident, allow_all(), &tuning, None).unwrap();
    let sc = tls_pair(&root(&t), &c.ident, allow_all(), &tuning, None).unwrap();
    let server = ep(sa, true);
    let addr = server.local_addr().unwrap();
    let srv = server.clone();
    let _h = tokio::spawn(async move {
        while let Some(i) = srv.accept().await {
            tokio::spawn(async move {
                if let Ok(c) = i.await {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    drop(c);
                }
            });
        }
    });
    let ok = ep(sb, false);
    assert!(dial(&ok, addr, &a.id).await.is_ok());
    let bad = ep(sc, false);
    // the TLS handshake may complete from the client's view before the
    // server's verdict arrives; the server must close the connection.
    match dial(&bad, addr, &a.id).await {
        Err(_) => {}
        Ok(conn) => {
            let r = tokio::time::timeout(std::time::Duration::from_secs(2), conn.closed()).await;
            assert!(r.is_ok(), "unadmitted peer must be disconnected");
        }
    }
    // A request already waiting for its answer when that happens says why.
    let said = match dial(&bad, addr, &a.id).await {
        Err(e) => e.to_string(),
        Ok(conn) => ctl::call::<_, String>(&conn, &"anything")
            .await
            .unwrap_err()
            .to_string(),
    };
    assert!(said.contains("refused: not in policy"), "{said}");
}

#[tokio::test]
async fn dialing_the_wrong_node_fails_even_with_valid_chain() {
    let t = tenant();
    let (a, b, other) = (node(&t), node(&t), node(&t));
    let tuning = Tuning::default();
    let sa = tls_pair(&root(&t), &a.ident, allow_all(), &tuning, None).unwrap();
    let sb = tls_pair(&root(&t), &b.ident, allow_all(), &tuning, None).unwrap();
    let server = ep(sa, true);
    let addr = server.local_addr().unwrap();
    let _h = serve_once(server).await;
    let client = ep(sb, false);
    assert!(
        dial(&client, addr, &other.id).await.is_err(),
        "impersonation of another node id"
    );
}

#[tokio::test]
async fn no_resumption_or_early_data() {
    let t = tenant();
    let (a, b) = (node(&t), node(&t));
    let tuning = Tuning::default();
    let sa = tls_pair(&root(&t), &a.ident, allow_all(), &tuning, None).unwrap();
    let sb = tls_pair(&root(&t), &b.ident, allow_all(), &tuning, None).unwrap();
    let server = ep(sa, true);
    let addr = server.local_addr().unwrap();
    let srv = server.clone();
    tokio::spawn(async move {
        while let Some(i) = srv.accept().await {
            tokio::spawn(async move {
                if let Ok(c) = i.await {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    drop(c);
                }
            });
        }
    });
    let client = ep(sb, false);
    let c1 = dial(&client, addr, &a.id).await.unwrap();
    drop(c1);
    // second connection: into_0rtt must refuse because no ticket exists
    let connecting = client.connect(addr, &node_server_name(&a.id)).unwrap();
    match connecting.into_0rtt() {
        Ok(_) => panic!("0-RTT must be unavailable"),
        Err(c) => {
            c.await.expect("full 1-RTT handshake instead");
        }
    }
}

/// Opaque UDP forwarder: the relay never sees plaintext and cannot change the
/// outcome of the handshake.
async fn udp_relay(server: SocketAddr) -> SocketAddr {
    let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = front.local_addr().unwrap();
    let client: Arc<tokio::sync::Mutex<Option<SocketAddr>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let (f1, b1, c1) = (front.clone(), back.clone(), client.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((n, from)) = f1.recv_from(&mut buf).await else {
                return;
            };
            *c1.lock().await = Some(from);
            let _ = b1.send_to(&buf[..n], server).await;
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((n, _)) = back.recv_from(&mut buf).await else {
                return;
            };
            if let Some(c) = *client.lock().await {
                let _ = front.send_to(&buf[..n], c).await;
            }
        }
    });
    addr
}

#[tokio::test]
async fn relayed_path_keeps_strict_negotiation() {
    let t = tenant();
    let (a, b, c) = (node(&t), node(&t), node(&t));
    let tuning = Tuning::default();
    let sa = tls_pair(&root(&t), &a.ident, allow_all(), &tuning, None).unwrap();
    let server = ep(sa, true);
    let relay = udp_relay(server.local_addr().unwrap()).await;
    let srv = server.clone();
    tokio::spawn(async move {
        while let Some(i) = srv.accept().await {
            tokio::spawn(async move {
                if let Ok(c) = i.await {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    drop(c);
                }
            });
        }
    });
    let sb = tls_pair(&root(&t), &b.ident, allow_all(), &tuning, None).unwrap();
    let cb = ep(sb, false);
    let before = kx_stats();
    dial(&cb, relay, &a.id)
        .await
        .expect("relayed strict handshake");
    assert!(kx_stats().hybrid_completed >= before.hybrid_completed + 2);
    let sc = tls_pair(
        &root(&t),
        &c.ident,
        allow_all(),
        &tuning,
        Some(provider_classical_only()),
    )
    .unwrap();
    let cc = ep(sc, false);
    assert!(
        dial(&cc, relay, &a.id).await.is_err(),
        "classical-only rejected via relay"
    );
}
