//! Files, clipboard and the TCP fallback over real sessions.

use outsy_sdk::{files, tcp, Config, Node, Path, Session};
use outsy_transport::{Admit, Identity};
use outsy_trust::{DeviceKey, TenantSecrets};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn nodes() -> (Node, String, Node) {
    let secrets = TenantSecrets::generate().unwrap();
    let issuer = secrets.issue_issuer(30).unwrap();
    let root = secrets.bundle().root_der().unwrap();
    let admit: Admit = Arc::new(|_| Ok(()));
    let node = || {
        let key = DeviceKey::generate().unwrap();
        let cert = issuer.sign_csr(&key.csr_pem().unwrap(), 30).unwrap();
        let chain = format!("{cert}{}", issuer.cert_pem);
        let identity = Identity::from_pem(&chain, &key.to_pem()).unwrap();
        let cfg = Config::new(
            identity,
            root.clone(),
            admit.clone(),
            Arc::new(|_: &str, _: &str| true),
        );
        let node = Node::bind("127.0.0.1:0".parse().unwrap(), cfg).unwrap();
        (node, key.node_id())
    };
    let (server, id) = node();
    (server, id, node().0)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("outsy-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn send(from: &Session, to: &Session, src: &std::path::Path, dir: &std::path::Path) {
    let (sent, got) = tokio::join!(files::send_file(from, "files", "data.bin", src), async {
        let incoming = to.accept_stream().await.unwrap();
        files::receive_file(incoming, dir, 10 << 20).await
    });
    sent.unwrap();
    assert_eq!(
        std::fs::read(got.unwrap()).unwrap(),
        std::fs::read(src).unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_arrives_whole_resumes_and_is_never_overwritten() {
    let (server, id, client) = nodes();
    let addr = server.local_addr().unwrap();
    let (c, s) = tokio::join!(client.connect(addr, &id), server.accept());
    let (c, s) = (c.unwrap(), s.unwrap());

    let dir = scratch("files");
    let src = dir.join("source");
    let data: Vec<u8> = (0..1_500_000u32).map(|i| (i * 31 % 251) as u8).collect();
    std::fs::write(&src, &data).unwrap();
    let inbox = dir.join("inbox");
    std::fs::create_dir(&inbox).unwrap();

    send(&c, &s, &src, &inbox).await;
    // again: already there, nothing to do
    send(&c, &s, &src, &inbox).await;

    // a different file under the same name is refused
    std::fs::write(&src, b"something else").unwrap();
    let (sent, got) = tokio::join!(files::send_file(&c, "files", "data.bin", &src), async {
        let incoming = s.accept_stream().await.unwrap();
        files::receive_file(incoming, &inbox, 10 << 20).await
    });
    assert!(
        matches!(sent, Err(files::TransferError::Refused)),
        "{sent:?}"
    );
    assert!(matches!(got, Err(files::TransferError::Exists)), "{got:?}");

    // a partial copy is continued, and a damaged one is caught
    std::fs::write(&src, &data).unwrap();
    std::fs::remove_file(inbox.join("data.bin")).unwrap();
    let tag = {
        send(&c, &s, &src, &inbox).await;
        std::fs::remove_file(inbox.join("data.bin")).unwrap();
        use sha2::Digest;
        sha2::Sha256::digest(&data)[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let part = inbox.join(format!(".{tag}.part"));
    std::fs::write(&part, &data[..700_000]).unwrap();
    send(&c, &s, &src, &inbox).await;
    assert!(!part.exists());

    std::fs::remove_file(inbox.join("data.bin")).unwrap();
    std::fs::write(&part, vec![0; 700_000]).unwrap();
    let (sent, got) = tokio::join!(files::send_file(&c, "files", "data.bin", &src), async {
        let incoming = s.accept_stream().await.unwrap();
        files::receive_file(incoming, &inbox, 10 << 20).await
    });
    assert!(
        matches!(sent, Err(files::TransferError::Corrupt)),
        "{sent:?}"
    );
    assert!(got.is_err());
    assert!(!part.exists() && !inbox.join("data.bin").exists());

    let (sent, got) = tokio::join!(files::send_bytes(&c, "clipboard", b"copied"), async {
        let incoming = s.accept_stream().await.unwrap();
        files::receive_bytes(incoming, 1024).await
    });
    sent.unwrap();
    assert_eq!(got.unwrap(), b"copied");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_works_through_tcp_when_udp_cannot_be_used() {
    let (server, id, client) = nodes();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    tokio::spawn(tcp::serve(listener, server.local_addr().unwrap(), 4));

    let (local, path) = tcp::dial(relay).await.unwrap();
    let (c, s) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(client.connect(local, &id), server.accept())
    })
    .await
    .unwrap();
    let (c, s) = (c.unwrap(), s.unwrap());
    let big = vec![7u8; 300_000];
    let (sent, got) = tokio::join!(files::send_bytes(&c, "clipboard", &big), async {
        let incoming = s.accept_stream().await.unwrap();
        files::receive_bytes(incoming, 1 << 20).await
    });
    sent.unwrap();
    assert_eq!(got.unwrap(), big);
    path.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_is_used_only_when_udp_is_silent() {
    let (server, id, client) = nodes();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(tcp::serve(listener, addr, 4));

    let (c, s) = tokio::join!(client.connect_or_relay(addr, relay, &id), server.accept());
    assert_eq!(c.unwrap().1, Path::Udp);
    drop(s);

    // A firewall that swallows UDP.
    let hole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let blocked = hole.local_addr().unwrap();
    let (c, s) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            client.connect_or_relay(blocked, relay, &id),
            server.accept()
        )
    })
    .await
    .unwrap();
    let ((c, path), s) = (c.unwrap(), s.unwrap());
    assert_eq!(path, Path::Tcp);
    let (sent, got) = tokio::join!(files::send_bytes(&c, "clipboard", b"through"), async {
        let incoming = s.accept_stream().await.unwrap();
        files::receive_bytes(incoming, 64).await
    });
    sent.unwrap();
    assert_eq!(got.unwrap(), b"through");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_comes_back_after_the_session_ends() {
    let (server, id, client) = nodes();
    let client = Arc::new(client);
    let mut link = client.keep_connected(server.local_addr().unwrap(), None, &id);
    let wait = Duration::from_secs(10);
    let mut served = Vec::new();
    for round in 0..3 {
        let (c, s) =
            tokio::time::timeout(wait, async { tokio::join!(link.next(), server.accept()) })
                .await
                .unwrap();
        let (c, s) = (c.unwrap(), s.unwrap());
        assert!(link.session().is_some());
        if round < 2 {
            s.close();
            tokio::time::timeout(wait, c.closed()).await.unwrap();
        }
        served.push(s);
    }
    // Dropping the link closes what it holds.
    drop(link);
    tokio::time::timeout(wait, served[2].closed())
        .await
        .unwrap();
}
