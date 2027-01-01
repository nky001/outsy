//! How long the coordinator takes to get a policy to a thousand members: the
//! real command line and coordinator, and a thousand certified connections that
//! watch as members do. Receivers only count bytes, so what is timed is signing,
//! sending and the network, not a thousand machines checking signatures.
//!
//! cargo test --release -p outsy-control --test push -- --ignored --nocapture

#![cfg(unix)]

mod common;

use common::{outsy_bin, Coordinator};
use outsy_model::ALPN_CONTROL;
use outsy_node::ctlproto::CtlReq;
use outsy_transport::{ctl, endpoint, quinn, service_client, Identity, Tuning};
use outsy_trust::{DeviceKey, TrustBundle};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const MEMBERS: usize = 1_000;
/// Anything this large on a watch stream is a policy, not a punch or a probe.
const POLICY_BYTES: usize = 100_000;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn outsy(dir: &Path, args: &[&str]) -> i32 {
    let out = Command::new(outsy_bin())
        .current_dir(dir)
        .env_remove("OUTSY_PASSPHRASE")
        .env("OUTSY_ADMIN_DIR", dir.join("admin"))
        .env("OUTSY_STATE_DIR", dir.join("no-daemon"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    // 20: a manual trial, published and undecided.
    assert!(
        code == 0 || code == 20,
        "outsy {args:?}:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    code
}

/// When each member got the next policy, counted from `started`.
async fn arrivals(
    got: &mut mpsc::UnboundedReceiver<(Instant, usize)>,
    started: Instant,
) -> (Duration, Duration, usize) {
    let mut first = None;
    let mut last = Duration::ZERO;
    let mut bytes = 0;
    for _ in 0..MEMBERS {
        let (at, len) = tokio::time::timeout(Duration::from_secs(300), got.recv())
            .await
            .expect("a member never got the policy")
            .unwrap();
        let after = at.duration_since(started);
        first.get_or_insert(after);
        last = last.max(after);
        bytes = len;
    }
    (first.unwrap_or_default(), last, bytes)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement, not a check"]
async fn push_to_a_thousand_members() {
    let dir = Dir(std::env::temp_dir().join(format!("outsy-push-{}", std::process::id())));
    let dir = dir.0.as_path();
    std::fs::create_dir_all(dir).unwrap();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let control = format!("127.0.0.1:{port}");

    outsy(dir, &["network", "init"]);
    outsy(dir, &["site", "create", "home"]);
    let mut members = Vec::with_capacity(MEMBERS);
    for i in 0..MEMBERS {
        let key = DeviceKey::generate().unwrap();
        std::fs::write(dir.join("csr.pem"), key.csr_pem().unwrap()).unwrap();
        let name = format!("device-{i}");
        outsy(
            dir,
            &[
                "node",
                "issue",
                "--csr",
                "csr.pem",
                "--name",
                &name,
                "--role",
                "roaming",
                "--out",
                "chain.pem",
            ],
        );
        let chain = std::fs::read_to_string(dir.join("chain.pem")).unwrap();
        members.push((chain, key.to_pem()));
    }
    outsy(dir, &["network", "export-control", "--out", "control"]);
    outsy(
        dir,
        &[
            "service",
            "issue",
            "--name",
            "control.outsy.internal",
            "--out",
            "cert",
        ],
    );
    let _coordinator = Coordinator(
        Command::new(env!("CARGO_BIN_EXE_outsy-control"))
            .current_dir(dir)
            .args(["--listen", &control, "--state", "control"])
            .args(["--cert", "cert/chain.pem", "--key", "cert/key.pem"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    outsy(dir, &["policy", "sign", "--out", "signed.json"]);
    let started = Instant::now();
    outsy(
        dir,
        &["policy", "publish", "signed.json", "--control", &control],
    );
    println!("publish with nobody watching took {:?}", started.elapsed());

    let signed: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("signed.json")).unwrap()).unwrap();
    assert!(signed.is_object());
    let bundle: TrustBundle =
        serde_json::from_slice(&std::fs::read(dir.join("admin/trust.json")).unwrap()).unwrap();
    let root = bundle.root_der().unwrap();
    let address = control.parse().unwrap();

    // The coordinator limits handshakes per source address: use a hundred.
    let (tx, mut got) = mpsc::unbounded_channel();
    let mut endpoints = Vec::new();
    let mut connections = Vec::new();
    for (i, (chain, key)) in members.iter().enumerate() {
        if i % 10 == 0 {
            let bind = format!("127.0.{}.1:0", 1 + i / 10).parse().unwrap();
            endpoints.push(endpoint(bind, None, None).unwrap());
        }
        let id = Identity::from_pem(chain, key).unwrap();
        let config = service_client(&root, Some(&id), ALPN_CONTROL, &Tuning::default()).unwrap();
        let conn: quinn::Connection = endpoints[i / 10]
            .connect_with(config, address, "control.outsy.internal")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let watch = CtlReq::Watch {
            have_root: 0,
            have_generation: 0,
            have_memberships: 0,
            candidates: vec![],
            have_verdicts: 0,
            trials: true,
        };
        ctl::write_msg(&mut send, &watch).await.unwrap();
        send.finish().unwrap();
        let tx = tx.clone();
        tokio::spawn(async move {
            loop {
                let mut len = [0u8; 4];
                if recv.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                if recv.read_exact(&mut body).await.is_err() {
                    return;
                }
                if body.len() >= POLICY_BYTES {
                    let _ = tx.send((Instant::now(), body.len()));
                }
            }
        });
        connections.push(conn);
    }
    // Each was sent the held policy when it began watching.
    arrivals(&mut got, Instant::now()).await;

    // The command's own time is part of what a person waits for, and shows how
    // much of the rest is the coordinator's.
    let report = |what: &str, ran: Duration, (first, last, bytes): (Duration, Duration, usize)| {
        println!(
            "{what}: {bytes} bytes each, command took {ran:?}, first member after {first:?}, \
             all {MEMBERS} after {last:?}"
        );
    };

    outsy(dir, &["policy", "sign", "--out", "next.json"]);
    let started = Instant::now();
    outsy(
        dir,
        &["policy", "publish", "next.json", "--control", &control],
    );
    let ran = started.elapsed();
    report("plain policy", ran, arrivals(&mut got, started).await);

    let started = Instant::now();
    let code = outsy(
        dir,
        &[
            "policy",
            "publish",
            "--confirm",
            "600s",
            "--manual",
            "--control",
            &control,
        ],
    );
    let ran = started.elapsed();
    assert_eq!(code, 20);
    report("policy on trial", ran, arrivals(&mut got, started).await);

    let started = Instant::now();
    outsy(dir, &["policy", "keep", "--control", &control]);
    let ran = started.elapsed();
    report("keep verdict", ran, arrivals(&mut got, started).await);
}
