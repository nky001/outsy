//! Policies on trial, end to end over loopback: the real command line, the real
//! coordinator and real members.

#![cfg(unix)]

use outsy_policy::TrialStatus;
use outsy_sdk::{Member, MemberConfig, Offer};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

struct Coordinator(Child);

impl Drop for Coordinator {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Lab {
    dir: PathBuf,
    control: String,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The `outsy` command line, built from this tree. It belongs to another
/// package, so `cargo test` does not build it for this one: do it here, once.
fn outsy_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let control = Path::new(env!("CARGO_BIN_EXE_outsy-control"));
        let path = control.with_file_name(format!("outsy{}", std::env::consts::EXE_SUFFIX));
        let profile_dir = control.parent().unwrap();
        let mut cargo = Command::new(env!("CARGO"));
        // --workspace keeps the features the tests were built with.
        cargo
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["build", "--locked", "--workspace", "--bin", "outsy"])
            .arg("--target-dir")
            .arg(profile_dir.parent().unwrap());
        if profile_dir.ends_with("release") {
            cargo.arg("--release");
        }
        assert!(cargo.status().unwrap().success(), "cannot build outsy");
        path
    })
}

impl Lab {
    /// Run `outsy` in the lab's directory: exit code and everything it said.
    fn run(&self, args: &[&str]) -> (i32, String) {
        let out = Command::new(outsy_bin())
            .current_dir(&self.dir)
            .env_remove("OUTSY_PASSPHRASE")
            .env("OUTSY_ADMIN_DIR", self.dir.join("admin"))
            .env("OUTSY_STATE_DIR", self.dir.join("no-daemon"))
            .env("OUTSY_RUNTIME_DIR", self.dir.join("no-daemon"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code().unwrap_or(-1), text)
    }

    fn ok(&self, args: &[&str]) -> String {
        let (code, text) = self.run(args);
        assert_eq!(code, 0, "outsy {args:?} failed:\n{text}");
        text
    }

    fn confirm(&self, laptop: &str) -> (i32, String) {
        self.run(&[
            "--json",
            "policy",
            "publish",
            "--confirm",
            "60s",
            "--control",
            &self.control,
            "--me",
            laptop,
        ])
    }

    fn draft(&self) -> Value {
        serde_json::from_str(&std::fs::read_to_string(self.dir.join("admin/draft.json")).unwrap())
            .unwrap()
    }

    fn save_draft(&self, draft: &Value) {
        std::fs::write(
            self.dir.join("admin/draft.json"),
            serde_json::to_vec_pretty(draft).unwrap(),
        )
        .unwrap();
    }

    fn sign_and_publish(&self) {
        self.ok(&["policy", "sign", "--out", "signed.json"]);
        self.ok(&[
            "policy",
            "publish",
            "signed.json",
            "--control",
            &self.control,
        ]);
    }

    async fn join(&self, name: &str, extra: &[&str], offer: Offer) -> Member {
        let mut args = vec![
            "invite",
            "create",
            "--name",
            name,
            "--token",
            "--control",
            &self.control,
        ];
        args.extend_from_slice(extra);
        let out = self.ok(&args);
        let token = out
            .split_whitespace()
            .max_by_key(|w| w.len())
            .unwrap()
            .to_string();
        // The invite is in the draft: members can redeem it once it is published.
        self.sign_and_publish();
        let state = self.dir.join(name);
        Member::join(&state, &token).await.unwrap();
        let config = MemberConfig {
            offer,
            ..Default::default()
        };
        Member::open(&state, config).await.unwrap()
    }
}

/// The last JSON object the command printed.
fn outcome(text: &str) -> Value {
    text.lines()
        .rev()
        .find_map(|l| serde_json::from_str::<Value>(l).ok())
        .unwrap_or(Value::Null)
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

fn has_gateway(m: &Member) -> bool {
    let c = m.policy();
    c.policy
        .site_by_name("home")
        .and_then(|s| c.policy.gateway_of(&s.id))
        .is_some()
}

/// A network with one gateway serving `ssh` and one laptop that may use it,
/// published to a running coordinator and guarded.
async fn network(name: &str) -> (Lab, Coordinator, Member, Member) {
    let dir = std::env::temp_dir().join(format!("outsy-confirm-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let lab = Lab {
        dir,
        control: format!("127.0.0.1:{port}"),
    };
    lab.ok(&["network", "init"]);
    lab.ok(&["site", "create", "home"]);
    lab.ok(&[
        "site",
        "export",
        "home",
        "--cidr",
        "192.168.51.0/24",
        "--interface",
        "lan0",
    ]);
    lab.ok(&[
        "service",
        "add",
        "home",
        "ssh",
        "--addr",
        "192.168.51.10",
        "--port",
        "22",
    ]);
    lab.ok(&[
        "grant",
        "add",
        "--to",
        "group:admins",
        "--action",
        "connect",
        "--site",
        "home",
        "--service",
        "ssh",
    ]);
    lab.ok(&["network", "export-control", "--out", "control"]);
    lab.ok(&[
        "service",
        "issue",
        "--name",
        "control.outsy.internal",
        "--out",
        "cert",
    ]);
    let coordinator = Coordinator(
        Command::new(env!("CARGO_BIN_EXE_outsy-control"))
            .current_dir(&lab.dir)
            .args(["--listen", &lab.control, "--state", "control"])
            .args(["--cert", "cert/chain.pem", "--key", "cert/key.pem"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    lab.sign_and_publish();

    let gateway = lab
        .join(
            "gw",
            &["--role", "gateway", "--site", "home"],
            Offer::Site("home".into()),
        )
        .await;
    let laptop = lab
        .join("laptop", &["--group", "admins"], Offer::Nothing)
        .await;
    lab.ok(&["policy", "pull", "--from", "control/current.json"]);
    lab.sign_and_publish();
    until("the gateway to be listed", || has_gateway(&laptop)).await;
    lab.ok(&[
        "guard",
        "add",
        "--always",
        "group:admins",
        "--site",
        "home",
        "--service",
        "ssh",
    ]);
    (lab, coordinator, gateway, laptop)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_cuts_someone_off_goes_back_by_itself() {
    let (lab, coordinator, gateway, laptop) = network("cut").await;
    let old = lab.join("old", &[], Offer::Nothing).await;
    lab.ok(&["policy", "pull", "--from", "control/current.json"]);
    lab.sign_and_publish();
    let me = laptop.node_id().to_string();

    // A change that breaks nothing is kept.
    let (code, text) = lab.confirm(&me);
    assert_eq!(code, 0, "{text}");
    assert_eq!(outcome(&text)["outcome"], "kept", "{text}");
    let kept = laptop.policy().policy.generation;

    // Taking away a needed rule could never be undone, so it is not published.
    let good = lab.draft();
    let mut locked_out = good.clone();
    locked_out["grants"] = Value::Array(vec![]);
    lab.save_draft(&locked_out);
    let (code, text) = lab.confirm(&me);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("lock someone out"), "{text}");
    assert_eq!(laptop.policy().policy.generation, kept);

    // The gateway loses its role and, in the same change, a device is revoked.
    // On paper the rules still hold; only trying shows the site is gone.
    let mut broken = good.clone();
    for node in broken["nodes"].as_array_mut().unwrap() {
        if node["name"] == "gw" {
            node["role"] = "roaming".into();
            node.as_object_mut().unwrap().remove("site");
        }
    }
    let old_id = old.node_id().to_string();
    broken["nodes"]
        .as_array_mut()
        .unwrap()
        .retain(|n| n["name"] != "old");
    broken["revoked_nodes"] = serde_json::json!([old_id]);
    lab.save_draft(&broken);
    let (code, text) = lab.confirm(&me);
    assert_eq!(code, 19, "{text}");
    assert_eq!(outcome(&text)["outcome"], "dropped", "{text}");
    // Dropped because the connection was tried and found broken.
    assert!(text.contains("the site has no gateway"), "{text}");

    // Both have the dropped policy's revocation and the old wiring.
    for (name, member) in [("laptop", &laptop), ("gateway", &gateway)] {
        until(name, || {
            !member.policy().is_member(&old_id) && has_gateway(member)
        })
        .await;
    }
    let status = lab.ok(&["--json", "policy", "status", "--control", &lab.control]);
    assert_eq!(outcome(&status)["trial"], "dropped", "{status}");

    // A wrong service address, nobody deciding, and the coordinator gone:
    // every member goes back on its own clock, and stays there over a restart.
    let mut moved = good.clone();
    moved["nodes"]
        .as_array_mut()
        .unwrap()
        .retain(|n| n["name"] != "old");
    moved["revoked_nodes"] = serde_json::json!([old_id]);
    moved["services"][0]["addr"] = "192.168.51.99".into();
    lab.save_draft(&moved);
    let (code, text) = lab.run(&[
        "policy",
        "publish",
        "--confirm",
        "30s",
        "--manual",
        "--control",
        &lab.control,
        "--me",
        &me,
    ]);
    assert_eq!(code, 20, "{text}");
    until("the new address", || address(&laptop) == "192.168.51.99").await;
    drop(coordinator);
    tokio::time::sleep(Duration::from_secs(32)).await;
    assert_eq!(address(&laptop), "192.168.51.10");
    assert_eq!(address(&gateway), "192.168.51.10");

    drop(laptop);
    let reopened = Member::open(&lab.dir.join("laptop"), MemberConfig::default())
        .await
        .unwrap();
    assert_eq!(address(&reopened), "192.168.51.10");
    assert!(!reopened.policy().is_member(&old_id));
}

fn address(m: &Member) -> String {
    m.policy().policy.services[0].addr.to_string()
}

/// The names `policy status` says have not confirmed what is held.
fn unconfirmed(lab: &Lab) -> Vec<String> {
    let text = lab.ok(&["--json", "policy", "status", "--control", &lab.control]);
    serde_json::from_value(outcome(&text)["unconfirmed"].clone())
        .unwrap_or_else(|_| panic!("no unconfirmed list: {text}"))
}

fn trial_state(m: &Member) -> Option<TrialStatus> {
    m.policy().trial.as_ref().map(|t| t.status)
}

async fn reopen(lab: &Lab, name: &str) -> Member {
    Member::open(&lab.dir.join(name), MemberConfig::default())
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_that_misses_a_trial_is_named_and_catches_up() {
    let (lab, coordinator, gateway, laptop) = network("late").await;
    let me = laptop.node_id().to_string();

    // A member that never said it can follow a trial, as a 0.4 one cannot,
    // stops the trial: it would keep what the change takes away.
    let token = {
        let out = lab.ok(&[
            "invite",
            "create",
            "--name",
            "quiet",
            "--token",
            "--control",
            &lab.control,
        ]);
        let token = out.split_whitespace().max_by_key(|w| w.len()).unwrap();
        token.to_string()
    };
    lab.sign_and_publish();
    let quiet_id = Member::join(&lab.dir.join("quiet"), &token).await.unwrap();
    lab.ok(&["policy", "pull", "--from", "control/current.json"]);
    lab.sign_and_publish();
    let before = lab.draft()["generation"].as_u64().unwrap();
    until("the laptop to hold what was published", || {
        laptop.policy().policy.generation == before
    })
    .await;
    let (code, text) = lab.confirm(&me);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("quiet"), "{text}");
    assert_eq!(laptop.policy().policy.generation, before);

    let quiet = reopen(&lab, "quiet").await;
    until("quiet to say it can follow trials", || {
        std::fs::read_to_string(lab.dir.join("control/capable.json"))
            .is_ok_and(|s| s.contains(&quiet_id))
    })
    .await;
    let (code, text) = lab.confirm(&me);
    assert_eq!(code, 0, "{text}");
    until("everyone to confirm", || unconfirmed(&lab).is_empty()).await;

    // With no coordinator to reach, nothing is published or changed.
    let kept = laptop.policy().policy.generation;
    let (code, text) = lab.run(&[
        "policy",
        "publish",
        "--confirm",
        "30s",
        "--control",
        "127.0.0.1:1",
        "--me",
        &me,
    ]);
    assert_ne!(code, 0, "{text}");
    assert_eq!(laptop.policy().policy.generation, kept);

    let manual = [
        "policy",
        "publish",
        "--confirm",
        "30s",
        "--manual",
        "--control",
        &lab.control,
        "--me",
        &me,
    ];
    // The command line ends without deciding, one member is away, and the
    // trial is kept by hand: status names the member the verdict has not reached.
    drop(quiet);
    let (code, text) = lab.run(&manual);
    assert_eq!(code, 20, "{text}");
    lab.ok(&["policy", "keep", "--control", &lab.control]);
    until("only quiet to be unconfirmed", || {
        unconfirmed(&lab) == ["quiet"]
    })
    .await;
    let quiet = reopen(&lab, "quiet").await;
    until("quiet to have the keep", || {
        trial_state(&quiet) == Some(TrialStatus::Kept) && unconfirmed(&lab).is_empty()
    })
    .await;

    // A member that gets a trial after its deadline goes straight to the fallback.
    drop(quiet);
    let (code, text) = lab.run(&manual);
    assert_eq!(code, 20, "{text}");
    tokio::time::sleep(Duration::from_secs(32)).await;
    let late = reopen(&lab, "quiet").await;
    until("the late member to fall back", || {
        trial_state(&late) == Some(TrialStatus::Reverted)
    })
    .await;
    assert_eq!(trial_state(&laptop), Some(TrialStatus::Reverted));
    assert_eq!(trial_state(&gateway), Some(TrialStatus::Reverted));
    drop(coordinator);
}
