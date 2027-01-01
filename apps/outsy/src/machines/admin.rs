//! Adding machines and agents: the parts that need the owner's keys.

use super::target::InstallRequest;
use super::*;
use crate::admin::{parse_duration, Admin};
use crate::remote;
use outsy_model::*;
use outsy_node::ctlproto::{CtlReq, CtlResp};
use outsy_node::ipc::JSON_SCHEMA;
use outsy_node::Store;
use outsy_policy::{wall_secs, Compiled, TrialStatus};
use outsy_sdk::Member;
use outsy_trust::{SignedPolicy, TrustBundle};
use serde_json::json;
use std::net::{SocketAddr, ToSocketAddrs};

/// The group every machine admits: the owner's own devices.
const OWNERS: &str = "owners";
/// A machine's place in the policy. Never routed: the member passes
/// connections to its own loopback.
const ADDRESS: &str = "192.0.2.22";
/// How long a policy signed here lasts, when none is held yet.
const LEASE_SECS: u64 = 30 * 86_400;
const SERVER_NAME: &str = "control.outsy.internal";

/// `<admin>/machines.json`.
#[derive(Serialize, Deserialize, Default)]
struct Registry {
    control: String,
    #[serde(default)]
    machines: Vec<Machine>,
    #[serde(default)]
    agents: Vec<Agent>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Agent {
    name: String,
    /// `account@machine`.
    on: Vec<String>,
    confirm: bool,
    expires_at: u64,
    dir: PathBuf,
}

pub struct Add {
    pub name: String,
    pub destination: String,
    pub control: Option<String>,
    pub ssh_options: Vec<String>,
    pub sshd_port: u16,
    pub remote_bin: Option<String>,
    pub host_key: Option<String>,
    pub autostart: bool,
}

fn registry(a: &Admin) -> Registry {
    read_json(&a.dir.join("machines.json")).unwrap_or_default()
}

fn save(a: &Admin, r: &Registry) -> Result<()> {
    write_json(&a.dir.join("machines.json"), r)
}

/// The coordinator, as this owner reaches it.
struct Network<'a> {
    a: &'a Admin,
    bundle: TrustBundle,
    address: SocketAddr,
    control: String,
}

impl<'a> Network<'a> {
    fn new(a: &'a Admin, asked: Option<&str>) -> Result<Network<'a>> {
        // Fails with its own advice when there is no network yet.
        let secrets = a.secrets();
        let control = asked
            .map(str::to_string)
            .or_else(|| Some(registry(a).control).filter(|c| !c.is_empty()))
            .or_else(|| a.draft().control.first().cloned())
            .ok_or_else(|| {
                invalid("which coordinator? pass --control host:port (see `outsy-control`)")
            })?;
        let address = control
            .to_socket_addrs()
            .ok()
            .and_then(|mut i| i.next())
            .ok_or_else(|| invalid(format!("cannot resolve '{control}'")))?;
        Ok(Network {
            a,
            bundle: secrets.bundle(),
            address,
            control,
        })
    }

    /// What the coordinator holds, if anything.
    fn held(&self) -> Result<Option<SignedPolicy>> {
        let ask = self
            .a
            .secrets()
            .sign_ask(wall_secs(), &[])
            .map_err(|e| invalid(e.to_string()))?;
        match remote::try_call(
            &self.bundle,
            self.address,
            SERVER_NAME,
            &CtlReq::Trial { ask },
        ) {
            Ok(CtlResp::Trial { signed, .. }) => Ok(signed),
            Ok(CtlResp::Err { code, message }) => Err((code, message)),
            Ok(_) => Err(invalid("the coordinator is older than this: upgrade it")),
            Err((_, e)) => Err((Code::ControlUnreachable, e)),
        }
    }

    /// Bring devices that joined into the draft.
    fn adopt(&self) -> Result<()> {
        if let Some(signed) = self.held()? {
            crate::members::adopt(self.a, &signed);
        }
        Ok(())
    }

    /// The draft is published whole. During a trial, or after a dropped one,
    /// that would make changes permanent that were never shown to work.
    fn settled(&self) -> Result<()> {
        let Some(held) = self.held()? else {
            return Ok(());
        };
        let status = Compiled::resolve(&held, &self.bundle, wall_secs())
            .map_err(|e| (e.code, e.reason))?
            .trial
            .map(|t| t.status);
        match status {
            None | Some(TrialStatus::Kept) => Ok(()),
            Some(_) => Err((
                Code::Stale,
                "a trial is open or was dropped: settle it first (`outsy policy status`). To cut a \
                 device off right now: `outsy revoke <device>`, then `outsy policy publish --confirm 2m`"
                    .into(),
            )),
        }
    }

    /// Sign the draft and hand it to the coordinator.
    fn publish(&self) -> Result<SignedPolicy> {
        self.settled()?;
        self.adopt()?;
        let lease = self
            .held()?
            .and_then(|s| s.verify(&self.bundle).ok())
            .map(|p| p.expires_at.saturating_sub(p.issued_at))
            .unwrap_or(LEASE_SECS);
        let out = self.a.dir.join("machines-signed.json");
        crate::admin::policy_sign(self.a, &format!("{lease}s"), &out);
        let signed = crate::admin::read_signed(&out.to_string_lossy());
        match remote::call(
            &self.bundle,
            self.address,
            SERVER_NAME,
            &CtlReq::Publish {
                signed: signed.clone(),
            },
        ) {
            CtlResp::Err { code, message } => Err((code, message)),
            _ => Ok(signed),
        }
    }

    /// Give a local identity the newest policy at once.
    fn refresh(&self, device: &Path) -> Result<()> {
        if let Some(signed) = self.held()? {
            Store::new(device)
                .accept_policy(&signed)
                .map_err(|e| invalid(format!("policy: {e}")))?;
        }
        Ok(())
    }

    /// Add an invite to the draft and return its join token.
    fn invite(&self, name: &str, site: Option<&str>, group: Option<&str>) -> Result<String> {
        let mut p = self.a.draft();
        // An invite left by an attempt that did not finish.
        p.invites.retain(|i| i.name != name);
        self.a.save_draft(&p);
        let file = self.a.dir.join(format!(".invite-{name}"));
        crate::admin::invite_create(
            self.a,
            name,
            if site.is_some() {
                Role::Gateway
            } else {
                Role::Roaming
            },
            site,
            group.map(str::to_string).into_iter().collect(),
            "15m",
            Some(&file),
            Some(crate::admin::TokenOpts {
                control: vec![self.control.clone()],
                server_name: SERVER_NAME.into(),
                app: Vec::new(),
            }),
        );
        let token = std::fs::read_to_string(&file).map_err(|e| invalid(e.to_string()));
        let _ = std::fs::remove_file(&file);
        token
    }

    /// Enroll `home`'s device unless it already has an identity.
    fn enroll(&self, home: &Home, name: &str, group: &str) -> Result<()> {
        let device = home.device();
        if Store::new(&device).identity().is_ok() {
            return Ok(());
        }
        private_dir(&device)?;
        let token = self.invite(name, None, Some(group))?;
        self.publish()?;
        runtime()?
            .block_on(Member::join(&device, token.trim()))
            .map_err(|e| (Code::AuthFailed, format!("join: {e}")))?;
        self.adopt()
    }
}

/// The certificate authority whose certificates the machines accept.
fn authority(a: &Admin) -> Result<String> {
    let path = a.dir.join("ssh_ca");
    if !path.exists() {
        keygen(&path, "outsy-authority")?;
    }
    std::fs::read_to_string(a.dir.join("ssh_ca.pub"))
        .map(|s| s.trim().to_string())
        .map_err(|e| invalid(format!("ssh_ca.pub: {e}")))
}

fn keygen(path: &Path, comment: &str) -> Result<()> {
    run_tool(
        "ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            comment,
            "-f",
            &path.to_string_lossy(),
        ],
        None,
    )
    .map(|_| ())
}

/// Sign the SSH key of `home`: which logins it may use, and for how long.
fn certify(
    a: &Admin,
    home: &Home,
    identity: &str,
    principals: &[String],
    valid_secs: u64,
    gate: Option<&str>,
) -> Result<()> {
    if !home.key().exists() {
        private_dir(&home.device())?;
        keygen(&home.key(), identity)?;
    }
    let authority = a.dir.join("ssh_ca");
    let authority = authority.to_string_lossy();
    let names = principals.join(",");
    // A minute of slack for a machine whose clock is behind.
    let validity = format!("-1m:+{valid_secs}s");
    let public = home.key().with_extension("pub");
    let public = public.to_string_lossy();
    let mut args = vec![
        "-q", "-s", &authority, "-I", identity, "-n", &names, "-V", &validity,
    ];
    // Useful only from the machine's own loopback: through Outsy.
    args.extend(["-O", "source-address=127.0.0.1/32,::1/128"]);
    let forced = gate.map(|g| format!("force-command={REMOTE_OUTSY} {g}"));
    if let Some(forced) = &forced {
        // No terminal, no forwarding: the gate and nothing else.
        args.splice(
            args.len() - 2..args.len() - 2,
            ["-O", "clear", "-O", forced],
        );
    }
    args.push(&public);
    run_tool("ssh-keygen", &args, None).map(|_| ())
}

/// The owner's device: every account on every machine.
fn certify_owner(a: &Admin, home: &Home, r: &Registry) -> Result<()> {
    let principals: Vec<String> = r
        .machines
        .iter()
        .flat_map(|m| m.accounts.iter().map(move |u| format!("{u}@{}", m.name)))
        .collect();
    certify(a, home, "owner", &principals, 365 * 86_400, None)?;
    let mut known = home.known().unwrap_or_default();
    known.machines = r.machines.clone();
    home.save_known(&known)
}

/// One `ssh` to the machine, sharing the connection that asked for the password.
struct Ssh {
    options: Vec<String>,
    destination: String,
    dir: PathBuf,
}

impl Ssh {
    fn new(home: &Home, add: &Add) -> Result<Ssh> {
        let dir = home.control_dir()?.join("add");
        private_dir(&dir)?;
        let mut options = Vec::new();
        for o in &add.ssh_options {
            options.extend(["-o".to_string(), o.clone()]);
        }
        for o in [
            "ControlMaster=auto".to_string(),
            format!("ControlPath={}/%C", dir.to_string_lossy()),
            "ControlPersist=120".to_string(),
        ] {
            options.extend(["-o".to_string(), o]);
        }
        Ok(Ssh {
            options,
            destination: add.destination.clone(),
            dir,
        })
    }

    /// Run `command`; the password, if one is needed, is asked for by `ssh`
    /// on the terminal.
    fn run(&self, command: &str, input: Stdio, feed: Option<&[u8]>) -> Result<String> {
        use std::io::{Read, Write};
        let mut child = Command::new("ssh")
            .args(&self.options)
            .args(["--", &self.destination, command])
            .stdin(input)
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| (Code::Unsupported, format!("cannot run ssh: {e}")))?;
        if let (Some(bytes), Some(mut pipe)) = (feed, child.stdin.take()) {
            pipe.write_all(bytes)
                .map_err(|e| invalid(format!("ssh: {e}")))?;
        }
        let mut out = child.stdout.take().ok_or_else(|| invalid("ssh"))?;
        let status = child.wait().map_err(|e| invalid(e.to_string()))?;
        if !status.success() {
            return Err((
                Code::PathUnavailable,
                format!("ssh to {} failed ({status})", self.destination),
            ));
        }
        let mut text = String::new();
        out.read_to_string(&mut text)
            .map_err(|e| invalid(e.to_string()))?;
        Ok(text)
    }

    fn close(&self) {
        let _ = Command::new("ssh")
            .args(&self.options)
            .args(["-O", "exit", "--", &self.destination])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Drop for Ssh {
    fn drop(&mut self) {
        self.close();
    }
}

/// Put `outsy` where certificates expect it.
fn place_outsy(ssh: &Ssh, add: &Add) -> Result<()> {
    if let Some(bin) = &add.remote_bin {
        if bin.contains(['\'', '\n']) {
            return Err(invalid("--remote-bin must not contain quotes"));
        }
        ssh.run(
            &format!("mkdir -p \"$HOME/.local/bin\" && {{ [ '{bin}' -ef {REMOTE_OUTSY} ] || ln -sfn '{bin}' {REMOTE_OUTSY}; }}"),
            Stdio::null(),
            None,
        )?;
        return Ok(());
    }
    let there = ssh.run("uname -sm", Stdio::null(), None)?;
    let here = run_tool("uname", &["-sm"], None)?;
    if there.trim() != String::from_utf8_lossy(&here).trim() {
        return Err((
            Code::Unsupported,
            format!(
                "the machine is {} and this is {}: install outsy there and pass --remote-bin",
                there.trim(),
                String::from_utf8_lossy(&here).trim()
            ),
        ));
    }
    let exe = std::env::current_exe().map_err(|e| invalid(e.to_string()))?;
    let file = std::fs::File::open(&exe).map_err(|e| invalid(e.to_string()))?;
    println!("copying outsy to the machine");
    ssh.run(
        "mkdir -p \"$HOME/.local/bin\" && cat >\"$HOME/.local/bin/outsy.new\" && chmod 755 \"$HOME/.local/bin/outsy.new\" && mv \"$HOME/.local/bin/outsy.new\" \"$HOME/.local/bin/outsy\"",
        Stdio::from(file),
        None,
    )?;
    Ok(())
}

pub fn add(a: &Admin, home: &Home, add: &Add) -> Result<()> {
    if !valid_id(&add.name) {
        return Err(invalid(
            "a machine name is lowercase letters, digits and '-'",
        ));
    }
    if add.destination.starts_with('-') || add.destination.is_empty() {
        return Err(invalid("give the machine as `user@host`"));
    }
    let net = Network::new(a, add.control.as_deref())?;
    net.settled()?;
    let mut r = registry(a);
    let authority = authority(a)?;

    // Reach the machine before changing anything.
    let ssh = Ssh::new(home, add)?;
    ssh.run("true", Stdio::null(), None)?;
    place_outsy(&ssh, add)?;

    net.enroll(home, &own_name(), OWNERS)?;
    let existing = r.machines.iter().position(|m| m.name == add.name);
    let token = if existing.is_none() {
        declare(a, &add.name)?;
        let joined = a.draft().nodes.iter().any(|n| n.name == add.name);
        let token = if joined {
            None
        } else {
            Some(net.invite(&add.name, Some(&add.name), None)?)
        };
        net.publish()?;
        token
    } else {
        None
    };

    let request = InstallRequest {
        machine: add.name.clone(),
        authority,
        token,
        sshd_port: add.sshd_port,
        host_key: add.host_key.clone(),
        autostart: add.autostart,
    };
    let request = serde_json::to_vec(&request).map_err(|e| invalid(e.to_string()))?;
    let reply = ssh.run(
        &format!("{REMOTE_OUTSY} target install"),
        Stdio::piped(),
        Some(&request),
    )?;
    let reply: serde_json::Value = reply
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str(l).ok())
        .ok_or_else(|| invalid("the machine did not say it was installed"))?;
    let account = reply["account"].as_str().unwrap_or_default().to_string();
    let host_key = reply["host_key"].as_str().unwrap_or_default().to_string();
    if !valid_account(&account) || host_key.contains('\n') || host_key.is_empty() {
        return Err(invalid("unusable answer from the machine"));
    }

    match existing {
        Some(i) => {
            let m = &mut r.machines[i];
            if m.host_key != host_key {
                return Err((
                    Code::IdentityMismatch,
                    format!("'{}' now has a different SSH host key", add.name),
                ));
            }
            if !m.accounts.contains(&account) {
                m.accounts.push(account.clone());
            }
        }
        None => r.machines.push(Machine {
            name: add.name.clone(),
            accounts: vec![account.clone()],
            host_key,
        }),
    }
    r.control = net.control.clone();
    save(a, &r)?;
    net.adopt()?;
    certify_owner(a, home, &r)?;
    net.refresh(&home.device())?;
    println!(
        "{} added: `outsy open {0}` or `outsy run {0} -- <command>` (as {account}; starts again after a reboot: {})",
        add.name,
        reply["autostart"].as_str().unwrap_or("unknown")
    );
    Ok(())
}

/// The machine's site, its SSH service and who may use it.
fn declare(a: &Admin, name: &str) -> Result<()> {
    if a.draft().site_by_name(name).is_some() {
        let p = a.draft();
        let site = p.site_by_name(name);
        let ours = site.is_some_and(|s| {
            p.services
                .iter()
                .any(|x| x.site == s.id && x.name == SERVICE && x.addr.to_string() == ADDRESS)
        });
        return if ours {
            Ok(())
        } else {
            Err(invalid(format!(
                "there is already a site called '{name}': pick another name"
            )))
        };
    }
    crate::admin::site_create(a, name, &[]);
    crate::admin::export_add(a, name, &format!("{ADDRESS}/32"), "lo", "lan", false);
    crate::admin::service_add(a, name, "lan", SERVICE, ADDRESS, 22, Proto::Tcp, None, None);
    crate::admin::grant_add(
        a,
        Effect::Allow,
        &[format!("group:{OWNERS}")],
        Action::Connect,
        name,
        Some(SERVICE),
        None,
        Vec::new(),
        Vec::new(),
        None,
    );
    Ok(())
}

/// A name for this device that is a valid policy label.
fn own_name() -> String {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let label: String = host
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(30)
        .collect();
    let suffix: String = outsy_trust::random_bytes::<2>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("my-{label}-{suffix}")
}

pub struct NewAgent {
    pub name: String,
    pub on: Vec<String>,
    pub account: Option<String>,
    pub valid_for: String,
    pub confirm: bool,
    pub per_hour: Option<u32>,
    pub dir: Option<PathBuf>,
}

pub fn agent_add(a: &Admin, home: &Home, new: &NewAgent, json_out: bool) -> Result<()> {
    if !valid_id(&new.name) || new.name.len() > 40 {
        return Err(invalid(
            "an agent name is lowercase letters, digits and '-', at most 40",
        ));
    }
    let valid_secs = parse_duration(&new.valid_for);
    if valid_secs == 0 {
        return Err(invalid("--for must be longer than nothing"));
    }
    let mut r = registry(a);
    if r.agents.iter().any(|x| x.name == new.name) {
        return Err(invalid(format!(
            "agent '{}' exists: `outsy agent stop {0}` first",
            new.name
        )));
    }
    // Settle what it may do before anything is signed.
    let mut machines = Vec::new();
    for name in &new.on {
        let m = r.machines.iter().find(|m| &m.name == name).ok_or_else(|| {
            (
                Code::NotFound,
                format!("no machine '{name}': `outsy machine list` shows what there is"),
            )
        })?;
        let account = match &new.account {
            Some(u) if m.accounts.contains(u) => u.clone(),
            Some(u) => {
                return Err(invalid(format!(
                    "'{name}' has no account '{u}' yet: `outsy machine add {name} {u}@<host>`"
                )))
            }
            None => m.accounts.first().cloned().unwrap_or_default(),
        };
        machines.push(Machine {
            name: m.name.clone(),
            accounts: vec![account],
            host_key: m.host_key.clone(),
        });
    }
    let net = Network::new(a, None)?;
    net.settled()?;
    let dir = new
        .dir
        .clone()
        .unwrap_or_else(|| home.0.join("agents").join(&new.name));
    let dir = std::path::absolute(&dir).unwrap_or(dir);
    let theirs = Home(dir.clone());
    if Store::new(theirs.device()).identity().is_ok() {
        return Err(invalid(format!(
            "{} already holds an identity: use another --dir",
            dir.display()
        )));
    }
    let label = format!("agent-{}", new.name);
    let expires_at = wall_secs() + valid_secs;
    // The grants end by themselves when the agent does.
    for m in &machines {
        crate::admin::grant_add(
            a,
            Effect::Allow,
            &[format!("group:{label}")],
            Action::Connect,
            &m.name,
            Some(SERVICE),
            None,
            Vec::new(),
            Vec::new(),
            Some(&format!("{valid_secs}s")),
        );
    }
    net.enroll(&theirs, &label, &label)?;

    let principals: Vec<String> = machines
        .iter()
        .map(|m| format!("{}@{}", m.accounts[0], m.name))
        .collect();
    let mut gate = format!("target gate --agent {}", new.name);
    if new.confirm {
        gate.push_str(" --confirm");
    }
    if let Some(n) = new.per_hour {
        gate.push_str(&format!(" --per-hour {n}"));
    }
    certify(a, &theirs, &label, &principals, valid_secs, Some(&gate))?;
    theirs.save_known(&Known {
        machines,
        agent: Some(AgentInfo {
            name: new.name.clone(),
            confirm: new.confirm,
            expires_at,
        }),
    })?;
    net.refresh(&theirs.device())?;
    r.agents.push(Agent {
        name: new.name.clone(),
        on: principals.clone(),
        confirm: new.confirm,
        expires_at,
        dir: dir.clone(),
    });
    save(a, &r)?;
    if json_out {
        println!(
            "{}",
            json!({"schema": JSON_SCHEMA, "agent": new.name, "home": dir, "on": principals,
                   "confirm": new.confirm, "expires_at": expires_at})
        );
    } else {
        println!(
            "agent {} may use {} for {}{}",
            new.name,
            principals.join(", "),
            new.valid_for,
            if new.confirm {
                ", each command after your approval"
            } else {
                ""
            }
        );
        println!("give it:  OUTSY_HOME={}", dir.display());
        println!("it runs:  outsy run <machine> --json -- <command>   (or: outsy mcp)");
    }
    Ok(())
}

pub fn agent_list(a: &Admin, json_out: bool) -> Result<()> {
    let r = registry(a);
    if json_out {
        println!("{}", json!({"schema": JSON_SCHEMA, "agents": r.agents}));
        return Ok(());
    }
    if r.agents.is_empty() {
        println!("no agents: `outsy agent add <name> --on <machine>`");
    }
    let now = wall_secs();
    for x in r.agents {
        let left = x.expires_at.saturating_sub(now);
        println!(
            "{:<16} {:<40} {}{}",
            x.name,
            x.on.join(", "),
            if left == 0 {
                "expired".to_string()
            } else {
                format!("{}h left", left.div_ceil(3600))
            },
            if x.confirm { "  needs approval" } else { "" }
        );
    }
    Ok(())
}

/// Revoke the agent's device. Taking access away is immediate and is never
/// undone by itself.
pub fn agent_stop(a: &Admin, home: &Home, name: &str) -> Result<()> {
    let mut r = registry(a);
    let Some(i) = r.agents.iter().position(|x| x.name == name) else {
        return Err((Code::NotFound, format!("no agent '{name}'")));
    };
    let agent = r.agents[i].clone();
    let net = Network::new(a, None)?;
    net.settled()?;
    net.adopt()?;
    let label = format!("agent-{name}");
    let mut p = a.draft();
    p.invites.retain(|x| x.name != label);
    p.grants.retain(|g| {
        !g.principals
            .iter()
            .any(|w| matches!(w, Principal::Group(x) if *x == label))
    });
    let joined = p.nodes.iter().any(|n| n.name == label);
    a.save_draft(&p);
    if joined {
        crate::admin::revoke(a, &label);
    }
    net.publish()?;
    r.agents.remove(i);
    save(a, &r)?;
    let theirs = Home(agent.dir);
    let _ = std::fs::remove_dir_all(theirs.device());
    let _ = net.refresh(&home.device());
    println!("agent {name} stopped: it cannot connect any more, and its open sessions close");
    println!("commands it already started keep running on the machines");
    Ok(())
}
