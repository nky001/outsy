//! The side that uses machines: the tunnel under `ssh`, a shell, copies,
//! forwarded ports, jobs and approvals.

use super::*;
use crate::admin::Admin;
use outsy_model::Action;
use outsy_node::ipc::JSON_SCHEMA;
use outsy_policy::wall_secs;
use outsy_sdk::{Event, Member, MemberConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

/// How long a member waits to learn of a machine and reach it.
const REACH_SECS: u64 = 20;
/// Said by the proxy and recognised on the other side of `ssh`.
const REMOVED: &str = "this identity was removed from the network";

async fn member(home: &Home) -> Result<Member> {
    Member::open(&home.device(), MemberConfig::default())
        .await
        .map_err(|e| {
            (
                Code::NotFound,
                format!("no identity in {}: {e}", home.device().display()),
            )
        })
}

/// `ssh` discards what its ProxyCommand prints once it keeps connections open,
/// so the proxy leaves the reason here.
fn reason_file(home: &Home, name: &str) -> PathBuf {
    home.device().join(format!("unreachable-{name}"))
}

fn reason(home: &Home, name: &str) -> Option<Error> {
    let text = std::fs::read_to_string(reason_file(home, name)).ok()?;
    let (code, message) = text.split_once('\n')?;
    let code = if code == Code::AuthFailed.as_str() {
        Code::AuthFailed
    } else {
        Code::PathUnavailable
    };
    Some((code, message.to_string()))
}

/// Open the SSH stream to `name`, giving a member that has just started the
/// time to hear of it. An identity that was removed is told at once.
async fn reach(member: &Member, name: &str, within: Duration) -> Result<outsy_sdk::ServiceStream> {
    let mut events = member.events();
    let mut control = String::new();
    let until = tokio::time::Instant::now() + within;
    loop {
        let attempt = tokio::time::timeout_at(until, member.stream(name, SERVICE));
        tokio::pin!(attempt);
        let failed = loop {
            tokio::select! {
                r = &mut attempt => break match r {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(e)) => e.to_string(),
                    Err(_) => "no answer".into(),
                },
                Ok(event) = events.recv() => match event {
                    Event::Revoked => return Err((Code::AuthFailed, REMOVED.into())),
                    // The coordinator turns away a removed device's certificate:
                    // there is nothing to wait for.
                    Event::ControlLost { reason } if reason.contains("not a member") => {
                        return Err((Code::AuthFailed, format!("{REMOVED} ({reason})")));
                    }
                    Event::ControlLost { reason } => control = reason,
                    _ => {}
                },
            }
        };
        if tokio::time::Instant::now() + Duration::from_millis(500) >= until {
            let link = if control.is_empty() {
                String::new()
            } else {
                format!(" Coordinator: {control}.")
            };
            return Err((
                Code::PathUnavailable,
                format!(
                    "cannot reach '{name}': {failed}. It may be off, or access to it has ended.{link}"
                ),
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// `ssh`'s ProxyCommand: its bytes, over Outsy.
pub fn proxy(home: &Home, name: &str) -> Result<()> {
    let _ = std::fs::remove_file(reason_file(home, name));
    let result = runtime()?.block_on(async {
        let member = member(home).await?;
        let stream = reach(&member, name, Duration::from_secs(REACH_SECS)).await?;
        let (mut send, mut recv) = (stream.send, stream.recv);
        let upward = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut tokio::io::stdin(), &mut send).await;
            let _ = send.finish();
        });
        let mut out = tokio::io::stdout();
        let _ = tokio::io::copy(&mut recv, &mut out).await;
        let _ = out.flush().await;
        upward.abort();
        Ok::<_, Error>(())
    });
    // A read of stdin may still be blocked in a thread: do not wait for it.
    match result {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            let text = format!("{}\n{}", e.0.as_str(), e.1);
            let _ = write_private(&reason_file(home, name), text.as_bytes());
            Err(e)
        }
    }
}

fn quoted(path: &Path) -> Result<String> {
    let text = path.to_string_lossy();
    if text.contains(['\'', '\n']) {
        return Err(invalid(format!("unusable path: {text}")));
    }
    // ssh expands %x inside these options.
    Ok(format!("'{}'", text.replace('%', "%%")))
}

/// What makes `ssh` and `scp` use this identity, this pin and this tunnel.
fn options(home: &Home, known: &Known, machine: &Machine) -> Result<Vec<String>> {
    if let Some(a) = &known.agent {
        if wall_secs() >= a.expires_at {
            return Err((
                Code::PolicyExpired,
                format!("agent '{}' has expired: add it again", a.name),
            ));
        }
    }
    let exe = std::env::current_exe().map_err(|e| invalid(e.to_string()))?;
    let proxy = format!(
        "ProxyCommand={} machine-proxy {} --home {}",
        quoted(&exe)?,
        machine.name,
        quoted(&home.0)?
    );
    let file = |p: PathBuf| p.to_string_lossy().replace('%', "%%");
    let mut out = vec!["-F".into(), "none".into()];
    for option in [
        format!("IdentityFile={}", file(home.key())),
        format!("CertificateFile={}", file(home.certificate())),
        "IdentitiesOnly=yes".into(),
        "IdentityAgent=none".into(),
        "PasswordAuthentication=no".into(),
        "KbdInteractiveAuthentication=no".into(),
        format!("HostKeyAlias=outsy-{}", machine.name),
        format!(
            "UserKnownHostsFile={}",
            file(home.device().join("known_hosts"))
        ),
        "GlobalKnownHostsFile=/dev/null".into(),
        "StrictHostKeyChecking=yes".into(),
        proxy,
        // One connection per machine, kept for the next command.
        "ControlMaster=auto".into(),
        format!("ControlPath={}/%C", file(home.control_dir()?)),
        "ControlPersist=600".into(),
        "ServerAliveInterval=15".into(),
        "ServerAliveCountMax=4".into(),
        "LogLevel=ERROR".into(),
    ] {
        out.push("-o".into());
        out.push(option);
    }
    Ok(out)
}

fn account_of<'a>(machine: &'a Machine, asked: Option<&'a str>) -> Result<&'a str> {
    match asked {
        None => machine
            .accounts
            .first()
            .map(String::as_str)
            .ok_or_else(|| invalid("no account on this machine")),
        Some(a) if machine.accounts.iter().any(|x| x == a) => Ok(a),
        Some(a) => Err((
            Code::TrafficDenied,
            format!(
                "no access as '{a}' on '{}'; there is: {}",
                machine.name,
                machine.accounts.join(", ")
            ),
        )),
    }
}

fn destination(machine: &Machine, account: Option<&str>) -> Result<String> {
    Ok(format!(
        "{}@outsy-{}",
        account_of(machine, account)?,
        machine.name
    ))
}

fn people_only(known: &Known, what: &str) -> Result<()> {
    match &known.agent {
        Some(a) => Err((
            Code::TrafficDenied,
            format!(
                "agent '{}' cannot {what}: use `outsy run {} -- ...`",
                a.name,
                known
                    .machines
                    .first()
                    .map_or("<machine>", |m| m.name.as_str())
            ),
        )),
        None => Ok(()),
    }
}

/// Run the tool on this terminal and leave with its exit code, saying why if
/// the machine could not be reached.
fn hand_over(home: &Home, name: &str, program: &str, args: &[String]) -> Result<()> {
    let _ = std::fs::remove_file(reason_file(home, name));
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|e| (Code::Unsupported, format!("cannot run {program}: {e}")))?;
    if !status.success() {
        if let Some(why) = reason(home, name) {
            return Err(why);
        }
    }
    std::process::exit(status.code().unwrap_or(1));
}

pub fn open(home: &Home, name: &str, account: Option<&str>, command: &[String]) -> Result<()> {
    let (known, machine) = home.machine(name)?;
    people_only(&known, "open a shell")?;
    let mut args = options(home, &known, &machine)?;
    args.push("--".into());
    args.push(destination(&machine, account)?);
    args.extend_from_slice(command);
    hand_over(home, name, "ssh", &args)
}

pub fn copy(home: &Home, from: &str, to: &str) -> Result<()> {
    // `name:path` is on that machine, anything else is here.
    let split = |s: &str| -> Option<(String, String)> {
        let (name, path) = s.split_once(':')?;
        valid_id(name).then(|| (name.to_string(), path.to_string()))
    };
    let (remote_from, remote_to) = (split(from), split(to));
    let name = match (&remote_from, &remote_to) {
        (Some((n, _)), None) | (None, Some((n, _))) => n.clone(),
        _ => {
            return Err(invalid(
                "one side is here and the other is `<machine>:<path>`",
            ))
        }
    };
    let (known, machine) = home.machine(&name)?;
    people_only(&known, "copy files")?;
    let dest = destination(&machine, None)?;
    let side = |original: &str, remote: &Option<(String, String)>| match remote {
        Some((_, path)) => format!("{dest}:{path}"),
        // A local name with a colon would be read as a host.
        None if original.contains(':') && !original.starts_with('/') => format!("./{original}"),
        None => original.to_string(),
    };
    let mut args = options(home, &known, &machine)?;
    args.extend(["-r".into(), "--".into()]);
    args.push(side(from, &remote_from));
    args.push(side(to, &remote_to));
    hand_over(home, &name, "scp", &args)
}

pub fn forward(home: &Home, target: &str, local: Option<u16>) -> Result<()> {
    let (name, port) = target
        .split_once(':')
        .and_then(|(n, p)| Some((n, p.parse::<u16>().ok()?)))
        .ok_or_else(|| invalid("give `<machine>:<port>`"))?;
    let local = local.unwrap_or(port);
    let (known, machine) = home.machine(name)?;
    people_only(&known, "forward ports")?;
    // Reach it once first, so a machine that is off is reported in words.
    let mut probe = options(home, &known, &machine)?;
    probe.extend(["-o".into(), "BatchMode=yes".into(), "--".into()]);
    probe.extend([destination(&machine, None)?, "true".into()]);
    let _ = std::fs::remove_file(reason_file(home, name));
    let reached = Command::new("ssh")
        .args(&probe)
        .stdin(Stdio::null())
        .status()
        .map_err(|e| (Code::Unsupported, format!("cannot run ssh: {e}")))?;
    if !reached.success() {
        return Err(reason(home, name)
            .unwrap_or_else(|| (Code::PathUnavailable, format!("cannot reach '{name}'"))));
    }
    let mut args = options(home, &known, &machine)?;
    // The first value of an option wins. Its own connection, so that ending
    // this command ends the forward.
    args.splice(2..2, ["-o".to_string(), "ControlPath=none".to_string()]);
    args.extend([
        "-N".into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-L".into(),
        format!("127.0.0.1:{local}:127.0.0.1:{port}"),
        "--".into(),
        destination(&machine, None)?,
    ]);
    eprintln!("127.0.0.1:{local} is {name}'s port {port}; Ctrl-C stops");
    // This process becomes ssh: stopping it stops the forward.
    let e = Command::new("ssh").args(&args).exec();
    Err((Code::Unsupported, format!("cannot run ssh: {e}")))
}

/// Send one request to the job service on the machine.
fn ask(
    home: &Home,
    known: &Known,
    machine: &Machine,
    account: Option<&str>,
    request: &Value,
) -> Result<Value> {
    let mut args = options(home, known, machine)?;
    args.extend(["-o".into(), "BatchMode=yes".into()]);
    args.push("--".into());
    args.push(destination(machine, account)?);
    // An agent's certificate ignores this and runs its gate.
    args.push(format!("{REMOTE_OUTSY} target jobs"));
    let _ = std::fs::remove_file(reason_file(home, &machine.name));
    let mut child = Command::new("ssh")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| (Code::Unsupported, format!("cannot run ssh: {e}")))?;
    if let Some(mut pipe) = child.stdin.take() {
        let _ = pipe.write_all(request.to_string().as_bytes());
    }
    // The connection that ssh keeps open holds these pipes too, so read the
    // one line of the answer instead of waiting for them to close.
    let mut out = child
        .stdout
        .take()
        .ok_or_else(|| invalid("no output from ssh"))?;
    let mut line = Vec::new();
    let mut byte = [0u8; 4096];
    loop {
        match out.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(n) => line.extend_from_slice(&byte[..n]),
        }
        if line.ends_with(b"\n") {
            break;
        }
    }
    let status = child.wait().map_err(|e| invalid(e.to_string()))?;
    match serde_json::from_slice(&line) {
        Ok(answer) => Ok(answer),
        Err(_) => {
            if let Some(why) = reason(home, &machine.name) {
                return Err(why);
            }
            // The connection ssh keeps may hold this pipe open: do not wait long.
            let (said, heard) = std::sync::mpsc::channel();
            if let Some(mut pipe) = child.stderr.take() {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = pipe.read(&mut buf) {
                        let _ = said.send(String::from_utf8_lossy(&buf[..n]).trim().to_string());
                    }
                });
            }
            let err = heard
                .recv_timeout(Duration::from_secs(1))
                .unwrap_or_default();
            Err((
                Code::PathUnavailable,
                format!("no answer from '{}' ({status}): {err}", machine.name),
            ))
        }
    }
}

fn answer(value: Value) -> Result<Value> {
    if value["state"] != "error" {
        return Ok(value);
    }
    let code = match value["code"].as_str() {
        Some("not_found") => Code::NotFound,
        Some("traffic_denied") => Code::TrafficDenied,
        Some("stale") => Code::Stale,
        Some("auth_failed") => Code::AuthFailed,
        _ => Code::Invalid,
    };
    Err((
        code,
        value["error"].as_str().unwrap_or("refused").to_string(),
    ))
}

/// A job name nobody else is using.
fn fresh_id() -> String {
    let bytes = outsy_trust::random_bytes::<8>();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("job-{hex}")
}

pub struct Run<'a> {
    pub machine: &'a str,
    pub account: Option<&'a str>,
    pub job: Option<&'a str>,
    pub command: &'a [String],
    pub stdin: Option<String>,
    pub timeout: u64,
    pub limit: usize,
    pub wait_approval: u64,
}

/// Start (or rejoin) a job and wait for it. A dropped connection is retried
/// with the same name, so the command never runs twice.
pub fn execute(home: &Home, run: &Run) -> Result<Value> {
    let (known, machine) = home.machine(run.machine)?;
    let id = run.job.map_or_else(fresh_id, str::to_string);
    if !valid_id(&id) {
        return Err(invalid(
            "a job name is lowercase letters, digits and '-', at most 64",
        ));
    }
    let mut request = if run.command.is_empty() {
        if run.job.is_none() {
            return Err(invalid(
                "give a command after `--`, or --job to wait for one",
            ));
        }
        json!({"op": "wait", "id": id, "limit": run.limit, "wait_secs": 20})
    } else {
        json!({
            "op": "start", "id": id, "argv": run.command, "stdin": run.stdin,
            "timeout_secs": run.timeout, "limit": run.limit, "wait_secs": 20,
        })
    };
    let approval_until = Instant::now() + Duration::from_secs(run.wait_approval);
    let mut failures = 0;
    // Once the job is known to be running, a lost line is waited out.
    let mut last_heard: Option<Instant> = None;
    loop {
        let tried = Instant::now();
        let reply = match ask(home, &known, &machine, run.account, &request) {
            Ok(v) => v,
            Err(e) => {
                failures += 1;
                let again = match last_heard {
                    Some(t) => t.elapsed() < Duration::from_secs(600),
                    // A drop fails quickly; a machine that is off does not.
                    None => failures <= 3 && tried.elapsed() < Duration::from_secs(REACH_SECS / 2),
                };
                if !again || e.0 != Code::PathUnavailable {
                    return Err((e.0, format!("{} (job {id})", e.1)));
                }
                std::thread::sleep(Duration::from_secs(failures.min(10)));
                continue;
            }
        };
        failures = 0;
        last_heard = Some(Instant::now());
        let mut reply = answer(reply)?;
        match reply["state"].as_str() {
            Some("running") => {}
            Some("pending") if Instant::now() < approval_until => {
                std::thread::sleep(Duration::from_secs(2));
            }
            _ => {
                reply["schema"] = json!(JSON_SCHEMA);
                reply["machine"] = json!(run.machine);
                return Ok(reply);
            }
        }
        request = json!({"op": "wait", "id": id, "limit": run.limit, "wait_secs": 20});
    }
}

/// Whether this identity may use a machine, from the policy it holds.
pub fn check(home: &Home, name: &str, account: Option<&str>) -> Result<Value> {
    let (known, machine) = home.machine(name)?;
    let store = outsy_node::Store::new(home.device());
    let (_, _, me) = store
        .identity()
        .map_err(|e| (Code::NotFound, e.to_string()))?;
    let policy = store
        .load_policy()
        .map_err(|e| (Code::PolicyExpired, e.to_string()))?;
    let allowed = wall_secs() <= policy.policy.expires_at
        && policy.policy.site_by_name(name).is_some_and(|site| {
            policy
                .policy
                .services
                .iter()
                .filter(|s| s.site == site.id && s.name == SERVICE)
                .any(|s| {
                    policy
                        .decide_for(&me, Action::Connect, &policy.service_target(s))
                        .allow
                })
        });
    let account = account_of(&machine, account);
    let expired = known
        .agent
        .as_ref()
        .is_some_and(|a| wall_secs() >= a.expires_at);
    Ok(json!({
        "schema": JSON_SCHEMA,
        "machine": name,
        "allowed": allowed && !expired && account.is_ok(),
        "account": account.as_ref().ok(),
        "needs_approval": known.agent.as_ref().is_some_and(|a| a.confirm),
        "expires_at": known.agent.as_ref().map(|a| a.expires_at),
        "reason": if expired {
            "the agent has expired"
        } else if !allowed {
            "the policy held here does not allow it"
        } else if account.is_err() {
            "no access as that account"
        } else {
            "allowed"
        },
    }))
}

/// `outsy run`.
pub fn run_command(args: RunArgs, json_out: bool) {
    let result = (|| -> Result<Value> {
        let home = Home::from(args.home.home.clone())?;
        if args.check {
            return check(&home, &args.machine, args.account.as_deref());
        }
        let stdin = if args.stdin {
            let mut text = String::new();
            std::io::stdin()
                .take(512 * 1024)
                .read_to_string(&mut text)
                .map_err(|e| invalid(format!("stdin: {e}")))?;
            Some(text)
        } else {
            None
        };
        execute(
            &home,
            &Run {
                machine: &args.machine,
                account: args.account.as_deref(),
                job: args.job.as_deref(),
                command: &args.command,
                stdin,
                timeout: args.timeout,
                limit: args.limit,
                wait_approval: args.wait_approval,
            },
        )
    })();
    let reply = match result {
        Ok(v) => v,
        Err((code, message)) => {
            if json_out {
                println!(
                    "{}",
                    json!({"schema": JSON_SCHEMA, "state": "error", "code": code.as_str(), "error": message})
                );
                std::process::exit(code.exit_code());
            }
            fail(code, &message);
        }
    };
    if args.check {
        println!("{reply}");
        if reply["allowed"] != true {
            std::process::exit(Code::TrafficDenied.exit_code());
        }
        return;
    }
    let state = reply["state"].as_str().unwrap_or_default();
    let code = match state {
        "done" => reply["exit"].as_i64().unwrap_or(1) as i32,
        "pending" => Code::ApprovalPending.exit_code(),
        _ => Code::TrafficDenied.exit_code(),
    };
    if json_out {
        println!("{reply}");
    } else {
        match state {
            "done" => {
                print!("{}", reply["stdout"].as_str().unwrap_or_default());
                eprint!("{}", reply["stderr"].as_str().unwrap_or_default());
                if reply["timed_out"] == true {
                    eprintln!("outsy: stopped after {}s", args.timeout);
                }
            }
            "pending" => eprintln!(
                "outsy: waiting for a person: `outsy approve {} {}`",
                args.machine,
                reply["id"].as_str().unwrap_or_default()
            ),
            other => eprintln!("outsy: the command was {other}"),
        }
    }
    let _ = std::io::stdout().flush();
    std::process::exit(code);
}

/// Machines, whether each answers and what may be done there.
pub fn machines(home: &Home, probe: bool) -> Result<Vec<Value>> {
    let known = home.known()?;
    let mut rows = Vec::new();
    for m in &known.machines {
        let access = check(home, &m.name, None).ok();
        rows.push(json!({
            "name": m.name,
            "accounts": m.accounts,
            "allowed": access.as_ref().map(|a| a["allowed"].clone()),
            "needs_approval": known.agent.as_ref().is_some_and(|a| a.confirm),
            "up": Value::Null,
        }));
    }
    if probe && !known.machines.is_empty() {
        runtime()?.block_on(async {
            let member = std::sync::Arc::new(member(home).await?);
            // All at once: machines that are off each take the whole wait.
            let mut tries = tokio::task::JoinSet::new();
            for (i, m) in known.machines.iter().enumerate() {
                let (member, name) = (member.clone(), m.name.clone());
                tries.spawn(async move {
                    let up = reach(&member, &name, Duration::from_secs(5)).await.is_ok();
                    (i, up)
                });
            }
            for (i, up) in tries.join_all().await {
                rows[i]["up"] = json!(up);
            }
            Ok::<_, Error>(())
        })?;
    }
    Ok(rows)
}

pub fn list(home: &Home, probe: bool, json_out: bool) -> Result<()> {
    let rows = machines(home, probe)?;
    if json_out {
        println!("{}", json!({"schema": JSON_SCHEMA, "machines": rows}));
        return Ok(());
    }
    if rows.is_empty() {
        println!("no machines yet: `outsy machine add <name> <user@host>`");
    }
    for r in rows {
        let state = match r["up"].as_bool() {
            Some(true) => "up",
            Some(false) => "not reachable",
            None => "not tried",
        };
        let accounts: Vec<&str> = r["accounts"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        println!(
            "{:<20} {:<14} as {}{}{}",
            r["name"].as_str().unwrap_or_default(),
            state,
            accounts.join(", "),
            if r["allowed"] == false {
                "  (access ended)"
            } else {
                ""
            },
            if r["needs_approval"] == true {
                "  (each command needs approval)"
            } else {
                ""
            },
        );
    }
    Ok(())
}

/// A command waiting on a machine: its id, and the exact text to sign.
type Waiting = (String, String);

/// What is waiting on a machine, and how it was reached.
fn pending(home: &Home, name: &str) -> Result<(Known, Machine, Vec<Waiting>)> {
    let (known, machine) = home.machine(name)?;
    people_only(&known, "approve")?;
    let reply = answer(ask(
        home,
        &known,
        &machine,
        None,
        &json!({"op": "pending"}),
    )?)?;
    let list = reply["pending"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|p| {
                    Some((
                        p["id"].as_str()?.to_string(),
                        p["approval"].as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    Ok((known, machine, list))
}

/// What a person reads before approving, from the text that gets signed.
fn described(approval: &str) -> String {
    let v: Value = serde_json::from_str(approval).unwrap_or_default();
    let command: Vec<String> = v["command"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|w| {
                    let w = w.as_str().unwrap_or_default();
                    // Quoted where the words would otherwise run together, and
                    // nothing that could redraw the screen gets through.
                    if !w.is_empty()
                        && w.chars()
                            .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
                    {
                        w.to_string()
                    } else {
                        format!("{w:?}")
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out = format!(
        "agent {} as {} on {}: {}",
        v["agent"].as_str().unwrap_or("?"),
        v["account"].as_str().unwrap_or("?"),
        v["machine"].as_str().unwrap_or("?"),
        command.join(" ")
    );
    if let Some(input) = v["stdin"].as_str() {
        out.push_str(&format!("\n  with input: {input:?}"));
    }
    out
}

pub fn approvals(home: &Home, name: &str, json_out: bool) -> Result<()> {
    let (_, _, list) = pending(home, name)?;
    if json_out {
        let rows: Vec<Value> = list
            .iter()
            .map(|(id, approval)| {
                json!({"id": id, "request": serde_json::from_str::<Value>(approval).unwrap_or_default()})
            })
            .collect();
        println!("{}", json!({"schema": JSON_SCHEMA, "pending": rows}));
        return Ok(());
    }
    if list.is_empty() {
        println!("nothing is waiting on {name}");
    }
    for (id, approval) in list {
        println!("{id}  {}", described(&approval));
    }
    Ok(())
}

pub fn approve(a: &Admin, home: &Home, name: &str, id: &str, deny: bool) -> Result<()> {
    let (known, machine, list) = pending(home, name)?;
    let Some((_, approval)) = list.into_iter().find(|(i, _)| i == id) else {
        return Err((
            Code::NotFound,
            format!("nothing called '{id}' is waiting on {name}"),
        ));
    };
    // What gets signed must be what was asked about: a machine must not be
    // able to collect an approval meant for another one.
    let text: Value = serde_json::from_str(&approval).unwrap_or_default();
    if text["machine"] != name || text["approve"] != id {
        return Err((
            Code::AuthFailed,
            format!("'{name}' sent a request naming another machine or job: not signed"),
        ));
    }
    println!("{}", described(&approval));
    let request = if deny {
        json!({"op": "deny", "id": id})
    } else {
        let authority = a.dir.join("ssh_ca");
        let signature = run_tool(
            "ssh-keygen",
            &[
                "-q",
                "-Y",
                "sign",
                "-f",
                &authority.to_string_lossy(),
                "-n",
                super::target::APPROVAL_NAMESPACE,
            ],
            Some(approval.as_bytes()),
        )?;
        json!({
            "op": "approve", "id": id, "approval": approval,
            "signature": String::from_utf8_lossy(&signature),
        })
    };
    answer(ask(home, &known, &machine, None, &request)?)?;
    println!("{}", if deny { "denied" } else { "approved" });
    Ok(())
}
