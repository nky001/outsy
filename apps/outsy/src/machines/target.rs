//! What runs on the machine itself: installation, passing connections to the
//! SSH server, and jobs that outlive the connection that started them.

use super::*;
use outsy_model::Action;
use outsy_policy::{wall_secs, Compiled};
use outsy_sdk::{Event, Member, MemberConfig, Offer, Request};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Most bytes of one output kept on disk; the rest is read and thrown away.
const KEPT_OUTPUT: usize = 10 * 1024 * 1024;
/// Longest one request waits before answering "still running".
const LONGEST_WAIT: u64 = 25;
/// How long a command waits for a person before it is forgotten.
const APPROVAL_SECS: u64 = 3600;
pub const APPROVAL_NAMESPACE: &str = "outsy-approve";

fn share() -> Result<PathBuf> {
    Ok(user_home()?.join(".local/share/outsy/machine"))
}

fn state() -> Result<PathBuf> {
    Ok(user_home()?.join(".local/state/outsy"))
}

#[derive(Serialize, Deserialize)]
pub struct InstallRequest {
    /// The machine's name in the policy.
    pub machine: String,
    /// The certificate authority's public key.
    pub authority: String,
    /// Join token, for a machine not yet a member.
    pub token: Option<String>,
    pub sshd_port: u16,
    pub host_key: Option<String>,
    pub autostart: bool,
}

#[derive(Serialize, Deserialize)]
struct Served {
    name: String,
    sshd_port: u16,
}

fn account() -> Result<String> {
    let out = run_tool("id", &["-un"], None)?;
    let name = String::from_utf8_lossy(&out).trim().to_string();
    if !valid_account(&name) {
        return Err(invalid(format!("unusable account name '{name}'")));
    }
    Ok(name)
}

fn host_key(explicit: Option<&str>) -> Result<String> {
    let usual = ["ed25519", "ecdsa", "rsa"].map(|k| format!("/etc/ssh/ssh_host_{k}_key.pub"));
    let paths: Vec<&str> = match explicit {
        Some(p) => vec![p],
        None => usual.iter().map(String::as_str).collect(),
    };
    for path in &paths {
        if let Ok(text) = std::fs::read_to_string(path) {
            let mut words = text.split_whitespace();
            if let (Some(kind), Some(key)) = (words.next(), words.next()) {
                return Ok(format!("{kind} {key}"));
            }
        }
    }
    Err(invalid(format!(
        "no SSH host key at {}: is the SSH server installed?",
        paths.join(" or ")
    )))
}

/// Let certificates of `authority` log in as this account as `principal`, and
/// only from this machine itself, which is where Outsy hands connections over.
fn trust_authority(authority: &str, principal: &str) -> Result<()> {
    let dir = user_home()?.join(".ssh");
    private_dir(&dir)?;
    let path = dir.join("authorized_keys");
    let line = format!(
        "cert-authority,from=\"127.0.0.1,::1\",principals=\"{principal}\" {authority} outsy"
    );
    let mut held = std::fs::read_to_string(&path).unwrap_or_default();
    if held.lines().any(|l| l == line) {
        return Ok(());
    }
    if !held.is_empty() && !held.ends_with('\n') {
        held.push('\n');
    }
    held.push_str(&line);
    held.push('\n');
    write_private(&path, held.as_bytes())
}

pub fn install() -> Result<()> {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|e| invalid(e.to_string()))?;
    let ask: InstallRequest =
        serde_json::from_str(&text).map_err(|e| invalid(format!("install request: {e}")))?;
    let mut words = ask.authority.split_whitespace();
    let (Some(kind), Some(key), true) = (words.next(), words.next(), valid_id(&ask.machine)) else {
        return Err(invalid("bad install request"));
    };
    let authority = format!("{kind} {key}");
    if authority.contains(['"', '\n']) {
        return Err(invalid("bad authority key"));
    }
    let account = account()?;
    let host_key = host_key(ask.host_key.as_deref())?;
    trust_authority(&authority, &format!("{account}@{}", ask.machine))?;
    write_private(
        &state()?.join("approvers"),
        format!("owner {authority}\n").as_bytes(),
    )?;

    let member = share()?.join("member");
    if let Some(token) = &ask.token {
        if outsy_node::Store::new(&member).identity().is_err() {
            private_dir(&member)?;
            runtime()?
                .block_on(Member::join(&member, token.trim()))
                .map_err(|e| (Code::AuthFailed, format!("join: {e}")))?;
        }
    }
    write_json(
        &share()?.join("serve.json"),
        &Served {
            name: ask.machine.clone(),
            sshd_port: ask.sshd_port,
        },
    )?;
    start_serving()?;
    let autostart = if ask.autostart {
        arrange_autostart()
    } else {
        "not arranged"
    };
    println!(
        "{}",
        json!({"account": account, "host_key": host_key, "autostart": autostart})
    );
    Ok(())
}

fn alive(pid_file: &Path) -> bool {
    let Ok(pid) = std::fs::read_to_string(pid_file) else {
        return false;
    };
    let pid = pid.trim();
    // A number reused by some other program is not ours.
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .is_ok_and(|c| String::from_utf8_lossy(&c).contains("target\0serve"))
}

fn outsy() -> Result<PathBuf> {
    Ok(user_home()?.join(".local/bin/outsy"))
}

fn start_serving() -> Result<()> {
    let dir = share()?;
    let pid_file = dir.join("serve.pid");
    if alive(&pid_file) {
        return Ok(());
    }
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("serve.log"))
        .map_err(|e| invalid(format!("serve.log: {e}")))?;
    let errors = log.try_clone().map_err(|e| invalid(e.to_string()))?;
    let mut child = Command::new(outsy()?)
        .args(["target", "serve"])
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(errors)
        .process_group(0)
        .spawn()
        .map_err(|e| invalid(format!("cannot start the machine service: {e}")))?;
    write_private(&pid_file, child.id().to_string().as_bytes())?;
    std::thread::sleep(Duration::from_millis(700));
    if let Ok(Some(status)) = child.try_wait() {
        return Err(invalid(format!(
            "the machine service stopped at once ({status}): see {}",
            dir.join("serve.log").display()
        )));
    }
    Ok(())
}

/// A user service where the user's systemd is there, otherwise cron.
fn arrange_autostart() -> &'static str {
    let systemd = || -> Result<()> {
        run_tool("systemctl", &["--user", "show-environment"], None)?;
        let unit = user_home()?.join(".config/systemd/user/outsy-machine.service");
        write_private(
            &unit,
            b"[Unit]\nDescription=Outsy machine\n\n[Service]\nExecStart=%h/.local/bin/outsy target serve\nRestart=always\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n",
        )?;
        run_tool("systemctl", &["--user", "daemon-reload"], None)?;
        run_tool(
            "systemctl",
            &["--user", "enable", "outsy-machine.service"],
            None,
        )?;
        // Without lingering the user's services stop at logout.
        let _ = run_tool("loginctl", &["enable-linger"], None);
        Ok(())
    };
    let cron = || -> Result<()> {
        let line = "@reboot $HOME/.local/bin/outsy target serve >>$HOME/.local/share/outsy/machine/serve.log 2>&1";
        let held = run_tool("crontab", &["-l"], None).unwrap_or_default();
        let mut text = String::from_utf8_lossy(&held).into_owned();
        if text.lines().any(|l| l == line) {
            return Ok(());
        }
        text.push_str(line);
        text.push('\n');
        run_tool("crontab", &["-"], Some(text.as_bytes())).map(|_| ())
    };
    if systemd().is_ok() {
        "systemd user service"
    } else if cron().is_ok() {
        "cron at reboot"
    } else {
        "not available: start `outsy target serve` yourself after a reboot"
    }
}

/// Whether the policy in force lets `peer` open this machine's SSH server.
fn admits(c: &Compiled, machine: &str, peer: &str) -> bool {
    if wall_secs() > c.policy.expires_at || !c.nodes.contains_key(peer) {
        return false;
    }
    let Some(site) = c.policy.site_by_name(machine) else {
        return false;
    };
    c.policy
        .services
        .iter()
        .filter(|s| s.site == site.id && s.name == SERVICE)
        .any(|s| {
            c.decide_for(peer, Action::Connect, &c.service_target(s))
                .allow
        })
}

pub fn serve() -> Result<()> {
    let dir = share()?;
    let served: Served = read_json(&dir.join("serve.json"))?;
    let pid_file = dir.join("serve.pid");
    let running = std::fs::read_to_string(&pid_file).unwrap_or_default();
    // Two with one identity would only push each other aside.
    if running.trim() != std::process::id().to_string() && alive(&pid_file) {
        return Err(invalid("the machine service is already running"));
    }
    write_private(&pid_file, std::process::id().to_string().as_bytes())?;
    runtime()?.block_on(async move {
        let cfg = MemberConfig {
            offer: Offer::Site(served.name.clone()),
            ..Default::default()
        };
        let member = Arc::new(
            Member::open(&dir.join("member"), cfg)
                .await
                .map_err(|e| invalid(format!("cannot start: {e}")))?,
        );
        let mut events = member.events();
        let weak = Arc::downgrade(&member);
        let (name, port) = (served.name.clone(), served.sshd_port);
        member.serve(SERVICE, move |request: Request| {
            let (weak, name) = (weak.clone(), name.clone());
            async move {
                let Ok(tcp) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
                    eprintln!("the SSH server on 127.0.0.1:{port} does not answer");
                    return;
                };
                let mut tcp = tcp;
                let mut stream =
                    tokio::io::join(request.incoming.recv, request.incoming.send);
                let copy = tokio::io::copy_bidirectional(&mut stream, &mut tcp);
                tokio::pin!(copy);
                let mut check = tokio::time::interval(Duration::from_secs(2));
                loop {
                    tokio::select! {
                        _ = &mut copy => return,
                        // A grant that ends takes its open sessions with it.
                        _ = check.tick() => {
                            if !weak.upgrade().is_some_and(|m| admits(&m.policy(), &name, &request.peer)) {
                                return;
                            }
                        }
                    }
                }
            }
        });
        println!("serving {} to port {port}", served.name);
        loop {
            match events.recv().await {
                Ok(Event::Revoked) => return Err((Code::AuthFailed, "this machine was removed from the network".into())),
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
                _ => {}
            }
        }
    })
}

#[derive(Serialize, Deserialize)]
struct Job {
    id: String,
    argv: Vec<String>,
    #[serde(default)]
    stdin: Option<String>,
    /// The agent that asked, if one did.
    #[serde(default)]
    agent: Option<String>,
    timeout_secs: u64,
    created: u64,
    machine: String,
    account: String,
}

#[derive(Serialize, Deserialize)]
struct Finished {
    exit: i32,
    timed_out: bool,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Ask {
    Start {
        id: String,
        argv: Vec<String>,
        #[serde(default)]
        stdin: Option<String>,
        timeout_secs: u64,
        limit: usize,
        wait_secs: u64,
    },
    Wait {
        id: String,
        limit: usize,
        wait_secs: u64,
    },
    Pending,
    Approve {
        id: String,
        approval: String,
        signature: String,
    },
    Deny {
        id: String,
    },
}

/// What an agent's certificate is limited to.
pub struct Gate {
    pub agent: String,
    pub confirm: bool,
    pub per_hour: Option<u32>,
}

/// One request on stdin, one JSON answer on stdout.
pub fn jobs(gate: Option<Gate>) {
    let answer = read_request()
        .and_then(|ask| handle(ask, gate.as_ref()))
        .unwrap_or_else(
            |(code, message)| json!({"state": "error", "code": code.as_str(), "error": message}),
        );
    println!("{answer}");
}

fn read_request() -> Result<Ask> {
    let mut text = String::new();
    std::io::stdin()
        .take(1 << 20)
        .read_to_string(&mut text)
        .map_err(|e| invalid(e.to_string()))?;
    serde_json::from_str(&text).map_err(|e| invalid(format!("request: {e}")))
}

fn job_dir(id: &str) -> Result<PathBuf> {
    if !valid_id(id) {
        return Err(invalid(
            "a job name is lowercase letters, digits and '-', at most 64",
        ));
    }
    Ok(state()?.join("jobs").join(id))
}

fn load(id: &str, gate: Option<&Gate>) -> Result<(PathBuf, Job)> {
    let dir = job_dir(id)?;
    let job: Job = read_json(&dir.join("job.json"))
        .map_err(|_| (Code::NotFound, format!("no job '{id}' on this machine")))?;
    // An agent sees its own jobs only.
    if gate.is_some_and(|g| job.agent.as_deref() != Some(g.agent.as_str())) {
        return Err((Code::NotFound, format!("no job '{id}' on this machine")));
    }
    Ok((dir, job))
}

fn all_jobs() -> Result<Vec<(PathBuf, Job)>> {
    let Ok(entries) = std::fs::read_dir(state()?.join("jobs")) else {
        return Ok(Vec::new());
    };
    Ok(entries
        .flatten()
        .filter_map(|e| Some((e.path(), read_json(&e.path().join("job.json")).ok()?)))
        .collect())
}

fn waiting(dir: &Path, job: &Job) -> bool {
    !dir.join("started").exists()
        && !dir.join("denied").exists()
        && wall_secs() < job.created.saturating_add(APPROVAL_SECS)
}

/// Exactly what a person signs: built here, from what this machine holds.
fn approval_text(job: &Job) -> String {
    json!({
        "approve": job.id,
        "machine": job.machine,
        "account": job.account,
        "agent": job.agent,
        "command": job.argv,
        "stdin": job.stdin,
        "timeout_secs": job.timeout_secs,
        "asked_at": job.created,
    })
    .to_string()
}

fn handle(ask: Ask, gate: Option<&Gate>) -> Result<Value> {
    match ask {
        Ask::Start {
            id,
            argv,
            stdin,
            timeout_secs,
            limit,
            wait_secs,
        } => {
            if argv.is_empty() {
                return Err(invalid("no command"));
            }
            let dir = job_dir(&id)?;
            private_dir(&state()?.join("jobs"))?;
            if let Some(per_hour) = gate.and_then(|g| g.per_hour) {
                let agent = gate.map(|g| g.agent.as_str());
                let recent = all_jobs()?
                    .iter()
                    .filter(|(_, j)| j.agent.as_deref() == agent && j.id != id)
                    .filter(|(_, j)| j.created + 3600 > wall_secs())
                    .count();
                if recent >= per_hour as usize {
                    return Err((
                        Code::TrafficDenied,
                        format!("this agent may start {per_hour} commands an hour"),
                    ));
                }
            }
            match std::fs::create_dir(&dir) {
                Ok(()) => {}
                // The same job again: report on it, never run it twice.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let (dir, job) = load(&id, gate)?;
                    if job.argv != argv || job.stdin != stdin {
                        return Err(invalid(format!(
                            "job '{id}' already exists with another command: pick another name"
                        )));
                    }
                    return report(&dir, &job, limit, wait_secs);
                }
                Err(e) => return Err(invalid(format!("{}: {e}", dir.display()))),
            }
            let served: Served = read_json(&share()?.join("serve.json"))?;
            let job = Job {
                id,
                argv,
                stdin,
                agent: gate.map(|g| g.agent.clone()),
                timeout_secs,
                created: wall_secs(),
                machine: served.name,
                account: account()?,
            };
            write_json(&dir.join("job.json"), &job)?;
            if !gate.is_some_and(|g| g.confirm) {
                launch(&dir, &job.id)?;
            }
            report(&dir, &job, limit, wait_secs)
        }
        Ask::Wait {
            id,
            limit,
            wait_secs,
        } => {
            let (dir, job) = load(&id, gate)?;
            report(&dir, &job, limit, wait_secs)
        }
        Ask::Pending => {
            if gate.is_some() {
                return Err((Code::TrafficDenied, "an agent cannot see approvals".into()));
            }
            let pending: Vec<Value> = all_jobs()?
                .iter()
                .filter(|(dir, job)| waiting(dir, job))
                .map(|(_, job)| json!({"id": job.id, "approval": approval_text(job)}))
                .collect();
            Ok(json!({"state": "ok", "pending": pending}))
        }
        Ask::Approve {
            id,
            approval,
            signature,
        } => {
            if gate.is_some() {
                return Err((Code::TrafficDenied, "an agent cannot approve".into()));
            }
            let (dir, job) = load(&id, None)?;
            if !waiting(&dir, &job) {
                return Err((Code::Stale, format!("job '{id}' is not waiting")));
            }
            if approval != approval_text(&job) {
                return Err((Code::Stale, "that approval is for something else".into()));
            }
            verify(&dir, &approval, &signature)?;
            launch(&dir, &job.id)?;
            Ok(json!({"state": "ok", "id": id}))
        }
        Ask::Deny { id } => {
            if gate.is_some() {
                return Err((Code::TrafficDenied, "an agent cannot deny".into()));
            }
            let (dir, job) = load(&id, None)?;
            if !waiting(&dir, &job) {
                return Err((Code::Stale, format!("job '{id}' is not waiting")));
            }
            write_private(&dir.join("denied"), b"")?;
            Ok(json!({"state": "ok", "id": id}))
        }
    }
}

fn verify(dir: &Path, approval: &str, signature: &str) -> Result<()> {
    let sig = dir.join("approval.sig");
    write_private(&sig, signature.as_bytes())?;
    let approvers = state()?.join("approvers");
    run_tool(
        "ssh-keygen",
        &[
            "-Y",
            "verify",
            "-f",
            &approvers.to_string_lossy(),
            "-I",
            "owner",
            "-n",
            APPROVAL_NAMESPACE,
            "-s",
            &sig.to_string_lossy(),
        ],
        Some(approval.as_bytes()),
    )
    .map(|_| ())
    .map_err(|_| (Code::AuthFailed, "the signature is not the owner's".into()))
}

/// Start the job once: whoever creates `started` runs it.
fn launch(dir: &Path, id: &str) -> Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join("started"))
        .map_err(|_| (Code::Stale, format!("job '{id}' already started")))?;
    Command::new(std::env::current_exe().map_err(|e| invalid(e.to_string()))?)
        .args(["target", "exec", id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| invalid(format!("cannot start the job: {e}")))?;
    Ok(())
}

/// Keep the first [`KEPT_OUTPUT`] bytes and drain the rest, so a command that
/// never stops writing neither blocks nor fills the disk.
fn keep(mut from: impl Read + Send + 'static, to: PathBuf) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let Ok(mut file) = std::fs::File::create(to) else {
            return;
        };
        let mut kept = 0;
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n @ 1..) = from.read(&mut buf) {
            let take = n.min(KEPT_OUTPUT - kept);
            if file.write_all(&buf[..take]).is_err() {
                return;
            }
            kept += take;
        }
    })
}

pub fn exec(id: &str) -> Result<()> {
    let dir = job_dir(id)?;
    let job: Job = read_json(&dir.join("job.json"))?;
    let finish = |exit: i32, timed_out: bool| {
        write_json(&dir.join("finished.json"), &Finished { exit, timed_out })
    };
    let Some((program, args)) = job.argv.split_first() else {
        return finish(2, false);
    };
    let spawned = Command::new(program)
        .args(args)
        .current_dir(user_home()?)
        .stdin(if job.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            write_private(&dir.join("stderr"), format!("{program}: {e}\n").as_bytes())?;
            return finish(127, false);
        }
    };
    if let (Some(text), Some(mut pipe)) = (job.stdin.clone(), child.stdin.take()) {
        std::thread::spawn(move || {
            let _ = pipe.write_all(text.as_bytes());
        });
    }
    let readers: Vec<_> = [
        child.stdout.take().map(|s| keep(s, dir.join("stdout"))),
        child.stderr.take().map(|s| keep(s, dir.join("stderr"))),
    ]
    .into_iter()
    .flatten()
    .collect();
    let deadline = Instant::now() + Duration::from_secs(job.timeout_secs);
    let (exit, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                use std::os::unix::process::ExitStatusExt;
                let code = status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
                break (code, false);
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                // The whole group: what the command started goes too.
                let group = format!("-{}", child.id());
                let _ = run_tool("kill", &["-KILL", "--", &group], None);
                let _ = child.wait();
                break (124, true);
            }
        }
    };
    // Something left running may hold the pipes open: do not wait for it.
    let until = Instant::now() + Duration::from_secs(1);
    while readers.iter().any(|r| !r.is_finished()) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    finish(exit, timed_out)
}

/// The start and the end of a file, within `limit` bytes.
fn excerpt(path: &Path, limit: usize) -> (String, bool) {
    let bytes = std::fs::read(path).unwrap_or_default();
    if bytes.len() <= limit {
        return (String::from_utf8_lossy(&bytes).into_owned(), false);
    }
    let head = limit / 2;
    let tail = limit - head;
    let text = format!(
        "{}\n[... {} bytes left out ...]\n{}",
        String::from_utf8_lossy(&bytes[..head]),
        bytes.len() - limit,
        String::from_utf8_lossy(&bytes[bytes.len() - tail..])
    );
    (text, true)
}

/// Where a job stands, waiting a while for it to end.
fn report(dir: &Path, job: &Job, limit: usize, wait_secs: u64) -> Result<Value> {
    let until = Instant::now() + Duration::from_secs(wait_secs.min(LONGEST_WAIT));
    loop {
        if dir.join("denied").exists() {
            return Ok(json!({"id": job.id, "state": "denied"}));
        }
        if !dir.join("started").exists() {
            let state = if waiting(dir, job) {
                "pending"
            } else {
                "expired"
            };
            return Ok(json!({"id": job.id, "state": state}));
        }
        if let Ok(done) = read_json::<Finished>(&dir.join("finished.json")) {
            let limit = limit.clamp(0, 4 << 20);
            let (stdout, cut_out) = excerpt(&dir.join("stdout"), limit);
            let (stderr, cut_err) = excerpt(&dir.join("stderr"), limit);
            return Ok(json!({
                "id": job.id,
                "state": "done",
                "exit": done.exit,
                "timed_out": done.timed_out,
                "stdout": stdout,
                "stderr": stderr,
                "truncated": cut_out || cut_err,
            }));
        }
        if Instant::now() >= until {
            return Ok(json!({"id": job.id, "state": "running"}));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_output_keeps_its_start_and_its_end() {
        let path = std::env::temp_dir().join(format!("outsy-excerpt-{}", std::process::id()));
        std::fs::write(&path, "abcdefghij").unwrap();
        assert_eq!(excerpt(&path, 20), ("abcdefghij".into(), false));
        let (text, cut) = excerpt(&path, 4);
        assert!(cut);
        assert!(text.starts_with("ab") && text.ends_with("ij"), "{text}");
        assert!(text.contains("6 bytes left out"), "{text}");
        std::fs::remove_file(path).unwrap();
    }
}
