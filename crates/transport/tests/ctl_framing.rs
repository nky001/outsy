//! Control-stream framing: hostile length prefixes and bodies must produce
//! errors, never huge allocations or panics, and the connection stays usable.

use outsy_transport::ctl::{self, CtlError, MAX_MSG};
use outsy_transport::*;
use outsy_trust::*;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct Msg {
    a: u32,
    b: String,
}

struct Pair {
    client: quinn::Connection,
    server: quinn::Connection,
    _eps: (quinn::Endpoint, quinn::Endpoint),
}

async fn pair() -> Pair {
    let secrets = TenantSecrets::generate().unwrap();
    let issuer = secrets.issue_issuer(30).unwrap();
    let mk = || {
        let k = DeviceKey::generate().unwrap();
        let cert = issuer.sign_csr(&k.csr_pem().unwrap(), 30).unwrap();
        let chain = format!("{cert}{}", issuer.cert_pem);
        (
            k.node_id(),
            Identity::from_pem(&chain, &k.to_pem()).unwrap(),
        )
    };
    let (ida, a) = mk();
    let (_, b) = mk();
    let root = secrets.bundle().root_der().unwrap();
    let allow: Admit = Arc::new(|_| Ok(()));
    let t = Tuning::default();
    let sa = tls_pair(&root, &a, allow.clone(), &t, None).unwrap();
    let sb = tls_pair(&root, &b, allow, &t, None).unwrap();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let se = endpoint(bind, Some(sa.server), Some(sa.client)).unwrap();
    let ce = endpoint(bind, None, Some(sb.client)).unwrap();
    let addr = se.local_addr().unwrap();
    let se2 = se.clone();
    let acc = tokio::spawn(async move { se2.accept().await.unwrap().await.unwrap() });
    let client = dial(&ce, addr, &ida).await.unwrap();
    let server = acc.await.unwrap();
    Pair {
        client,
        server,
        _eps: (se, ce),
    }
}

async fn send_raw(c: &quinn::Connection, raw: Vec<u8>) -> quinn::RecvStream {
    let (mut tx, rx) = c.open_bi().await.unwrap();
    tx.write_all(&raw).await.unwrap();
    let _ = tx.finish();
    rx
}

#[tokio::test]
async fn round_trip_and_hostile_frames() {
    let p = pair().await;

    // well-formed
    let c = p.client.clone();
    let call = tokio::spawn(async move {
        ctl::call::<_, Msg>(
            &c,
            &Msg {
                a: 1,
                b: "x".into(),
            },
        )
        .await
    });
    let (mut tx, mut rx) = p.server.accept_bi().await.unwrap();
    let m: Msg = ctl::read_msg(&mut rx).await.unwrap();
    assert_eq!(
        m,
        Msg {
            a: 1,
            b: "x".into()
        }
    );
    ctl::write_msg(
        &mut tx,
        &Msg {
            a: 2,
            b: "y".into(),
        },
    )
    .await
    .unwrap();
    let _ = tx.finish();
    assert_eq!(
        call.await.unwrap().unwrap(),
        Msg {
            a: 2,
            b: "y".into()
        }
    );

    // length prefix far above the cap is rejected before any allocation
    for n in [MAX_MSG as u32 + 1, u32::MAX, 0x8000_0000] {
        send_raw(&p.client, n.to_be_bytes().to_vec()).await;
        let (_tx, mut rx) = p.server.accept_bi().await.unwrap();
        assert!(matches!(
            ctl::read_msg::<Msg>(&mut rx).await,
            Err(CtlError::TooLarge(_))
        ));
    }

    // valid length, garbage and truncated bodies
    let mut rng = 0x1234_5678_9abc_def0u64;
    for i in 0..200 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let len = (rng % 64) as usize;
        let body: Vec<u8> = (0..len).map(|k| (rng >> (k % 8)) as u8).collect();
        let mut raw = (if i % 3 == 0 {
            len as u32 + 10
        } else {
            len as u32
        })
        .to_be_bytes()
        .to_vec();
        raw.extend_from_slice(&body);
        send_raw(&p.client, raw).await;
        let (_tx, mut rx) = p.server.accept_bi().await.unwrap();
        assert!(ctl::read_msg::<Msg>(&mut rx).await.is_err());
    }

    // the connection is still healthy after all of that
    assert!(p.server.close_reason().is_none());
}
