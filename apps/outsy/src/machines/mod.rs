//! Your machines, for you and your agents.
//!
//! A machine runs an Outsy member as an ordinary user and passes one service,
//! `ssh`, to its own SSH server on loopback. Outsy decides who may reach it;
//! OpenSSH decides who may log in, with certificates that work only through
//! that loopback. Nothing here needs root, on either side, and passwords are
//! read by `ssh` itself: Outsy never sees one.

mod admin;
mod mcp;
mod reach;
mod target;

use crate::fail;
use clap::{Args, Subcommand};
use outsy_model::Code;
use serde::{Deserialize, Serialize};
use std::hash::{Hash, Hasher};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The service a machine offers.
pub const SERVICE: &str = "ssh";
/// Where `outsy` is found on every machine, so certificates can name it.
pub const REMOTE_OUTSY: &str = "\"$HOME/.local/bin/outsy\"";

pub type Error = (Code, String);
pub type Result<T> = std::result::Result<T, Error>;

pub fn invalid(message: impl Into<String>) -> Error {
    (Code::Invalid, message.into())
}

pub fn or_fail<T>(r: Result<T>) -> T {
    r.unwrap_or_else(|(code, message)| fail(code, &message))
}

/// A machine as a device knows it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Machine {
    pub name: String,
    /// Accounts this device may log in as; the first is the default.
    pub accounts: Vec<String>,
    /// The machine's SSH host key, pinned when it was added.
    pub host_key: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AgentInfo {
    pub name: String,
    /// Every command waits for a person.
    pub confirm: bool,
    pub expires_at: u64,
}

/// `device/machines.json`.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct Known {
    pub machines: Vec<Machine>,
    /// Set in an agent's home.
    #[serde(default)]
    pub agent: Option<AgentInfo>,
}

/// One identity and what it can reach: a person's, or an agent's.
#[derive(Clone, Debug)]
pub struct Home(pub PathBuf);

impl Home {
    pub fn from(explicit: Option<PathBuf>) -> Result<Home> {
        if let Some(p) = explicit.or_else(|| std::env::var_os("OUTSY_HOME").map(PathBuf::from)) {
            return Ok(Home(std::path::absolute(&p).unwrap_or(p)));
        }
        Ok(Home(user_home()?.join(".local/share/outsy")))
    }

    pub fn device(&self) -> PathBuf {
        self.0.join("device")
    }

    pub fn key(&self) -> PathBuf {
        self.device().join("ssh_key")
    }

    pub fn certificate(&self) -> PathBuf {
        self.device().join("ssh_key-cert.pub")
    }

    pub fn known(&self) -> Result<Known> {
        read_json(&self.device().join("machines.json"))
    }

    pub fn machine(&self, name: &str) -> Result<(Known, Machine)> {
        let known = self.known()?;
        let found = known.machines.iter().find(|m| m.name == name).cloned();
        match found {
            Some(m) => Ok((known, m)),
            None => Err((
                Code::NotFound,
                format!("no machine '{name}': `outsy machine list` shows what there is"),
            )),
        }
    }

    /// Write the machines and their pinned host keys.
    pub fn save_known(&self, known: &Known) -> Result<()> {
        write_json(&self.device().join("machines.json"), known)?;
        let hosts: String = known
            .machines
            .iter()
            .map(|m| format!("outsy-{} {}\n", m.name, m.host_key))
            .collect();
        write_private(&self.device().join("known_hosts"), hosts.as_bytes())
    }

    /// Where `ssh` keeps its one connection per machine. Socket paths are
    /// short, and each identity has its own: an agent must never ride on a
    /// person's open connection.
    pub fn control_dir(&self) -> Result<PathBuf> {
        let uid = std::fs::metadata(user_home()?)
            .map_err(|e| invalid(format!("home directory: {e}")))?
            .uid();
        let base = PathBuf::from(format!("/tmp/outsy-{uid}"));
        private_dir(&base)?;
        let meta = std::fs::symlink_metadata(&base).map_err(|e| invalid(e.to_string()))?;
        if !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
            return Err(invalid(format!(
                "{} is not a private directory of yours: remove it",
                base.display()
            )));
        }
        let mut h = std::hash::DefaultHasher::new();
        self.0.hash(&mut h);
        let dir = base.join(format!("{:016x}", h.finish()));
        private_dir(&dir)?;
        Ok(dir)
    }
}

pub fn user_home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| invalid("HOME is not set"))
}

pub fn private_dir(path: &Path) -> Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| invalid(format!("{}: {e}", path.display())))
}

pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        private_dir(parent)?;
    }
    outsy_node::state::write_atomic(path, bytes, true)
        .map_err(|e| invalid(format!("{}: {e}", path.display())))
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let text = serde_json::to_vec_pretty(value).map_err(|e| invalid(e.to_string()))?;
    write_private(path, &text)
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| (Code::NotFound, format!("{}: {e}", path.display())))?;
    serde_json::from_str(&text).map_err(|e| invalid(format!("{}: {e}", path.display())))
}

/// Run a tool and return what it printed, or what it complained about.
pub fn run_tool(program: &str, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>> {
    use std::io::Write;
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| (Code::Unsupported, format!("cannot run {program}: {e}")))?;
    if let (Some(input), Some(mut pipe)) = (input, child.stdin.take()) {
        pipe.write_all(input)
            .map_err(|e| invalid(format!("{program}: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| invalid(format!("{program}: {e}")))?;
    if !out.status.success() {
        return Err(invalid(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

/// A login name that can be neither an option nor part of a command.
pub fn valid_account(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// A name usable as a directory and in a policy.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('-')
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

pub fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| invalid(format!("cannot start: {e}")))
}

#[derive(Args, Debug)]
pub struct HomeArg {
    /// Whose machines: your own by default, or an agent's directory.
    #[arg(long, env = "OUTSY_HOME")]
    pub home: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum MachineCmd {
    /// Add a machine you can reach over SSH today. `ssh` asks for the password
    /// once; Outsy never sees it, and no later command asks.
    Add {
        name: String,
        /// `user@host`, as you would give it to ssh.
        destination: String,
        /// The coordinator, host:port; remembered after the first machine.
        #[arg(long)]
        control: Option<String>,
        /// Passed to ssh as `-o`, for this one connection (repeatable).
        #[arg(long = "ssh-option")]
        ssh_options: Vec<String>,
        /// Port of the machine's SSH server.
        #[arg(long, default_value_t = 22)]
        sshd_port: u16,
        /// An `outsy` already on the machine, instead of copying this one.
        #[arg(long)]
        remote_bin: Option<String>,
        /// The machine's public host key file.
        #[arg(long)]
        host_key: Option<String>,
        /// Do not arrange for it to start again after a reboot.
        #[arg(long)]
        no_autostart: bool,
        #[command(flatten)]
        home: HomeArg,
    },
    /// Your machines, whether each is up and what may be done there.
    List {
        /// Do not try to connect to them.
        #[arg(long)]
        offline: bool,
        #[command(flatten)]
        home: HomeArg,
    },
}

#[derive(Subcommand, Debug)]
pub enum AgentCmd {
    /// Give an agent its own identity: its machines, accounts and end date.
    Add {
        name: String,
        /// Machines it may use (comma separated or repeated).
        #[arg(long = "on", required = true, value_delimiter = ',')]
        on: Vec<String>,
        /// The account it logs in as; by default each machine's first.
        #[arg(long = "as")]
        account: Option<String>,
        /// How long it lasts.
        #[arg(long = "for", default_value = "7d")]
        valid_for: String,
        /// Every command waits for `outsy approve`.
        #[arg(long)]
        confirm: bool,
        /// Most commands it may start in an hour, per machine.
        #[arg(long)]
        per_hour: Option<u32>,
        /// Where to put its identity.
        #[arg(long)]
        dir: Option<PathBuf>,
        #[command(flatten)]
        home: HomeArg,
    },
    /// The agents you have added.
    List,
    /// End an agent: its sessions close and its key stops working.
    Stop {
        name: String,
        #[command(flatten)]
        home: HomeArg,
    },
}

/// Run on the machine itself, by `machine add` and by certificates.
#[derive(Subcommand, Debug)]
pub enum TargetCmd {
    /// Read an installation request from stdin.
    Install,
    /// Pass incoming connections to the local SSH server.
    Serve,
    /// Take one job request from stdin.
    Jobs,
    /// The same for an agent's certificate, which may do nothing else.
    Gate {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        per_hour: Option<u32>,
    },
    /// Run one job to its end, detached from any connection.
    Exec { id: String },
}

#[derive(Args, Debug)]
pub struct RunArgs {
    pub machine: String,
    /// Log in as this account instead of the default.
    #[arg(long = "as")]
    pub account: Option<String>,
    /// A name for the job. Running the same name again never runs it twice;
    /// without a command it waits for that job.
    #[arg(long)]
    pub job: Option<String>,
    /// Stop the command after this many seconds.
    #[arg(long, default_value_t = 600)]
    pub timeout: u64,
    /// Most bytes of each output to return.
    #[arg(long, default_value_t = 32 * 1024)]
    pub limit: usize,
    /// Send this process's stdin to the command (text).
    #[arg(long)]
    pub stdin: bool,
    /// Only say whether this would be allowed and need approval.
    #[arg(long)]
    pub check: bool,
    /// Keep waiting this many seconds for a person to approve.
    #[arg(long, default_value_t = 0)]
    pub wait_approval: u64,
    #[command(flatten)]
    pub home: HomeArg,
    /// The command and its arguments, after `--`.
    #[arg(last = true)]
    pub command: Vec<String>,
}

pub fn machine(a: &crate::admin::Admin, cmd: MachineCmd, json: bool) {
    match cmd {
        MachineCmd::Add {
            name,
            destination,
            control,
            ssh_options,
            sshd_port,
            remote_bin,
            host_key,
            no_autostart,
            home,
        } => {
            let add = admin::Add {
                name,
                destination,
                control,
                ssh_options,
                sshd_port,
                remote_bin,
                host_key,
                autostart: !no_autostart,
            };
            or_fail(Home::from(home.home).and_then(|h| admin::add(a, &h, &add)))
        }
        MachineCmd::List { offline, home } => {
            or_fail(Home::from(home.home).and_then(|h| reach::list(&h, !offline, json)))
        }
    }
}

pub fn agent(a: &crate::admin::Admin, cmd: AgentCmd, json: bool) {
    match cmd {
        AgentCmd::Add {
            name,
            on,
            account,
            valid_for,
            confirm,
            per_hour,
            dir,
            home,
        } => {
            let new = admin::NewAgent {
                name,
                on,
                account,
                valid_for,
                confirm,
                per_hour,
                dir,
            };
            or_fail(Home::from(home.home).and_then(|h| admin::agent_add(a, &h, &new, json)))
        }
        AgentCmd::List => or_fail(admin::agent_list(a, json)),
        AgentCmd::Stop { name, home } => {
            or_fail(Home::from(home.home).and_then(|h| admin::agent_stop(a, &h, &name)))
        }
    }
}

pub fn target(cmd: TargetCmd) {
    match cmd {
        TargetCmd::Install => or_fail(target::install()),
        TargetCmd::Serve => or_fail(target::serve()),
        TargetCmd::Jobs => target::jobs(None),
        TargetCmd::Gate {
            agent,
            confirm,
            per_hour,
        } => target::jobs(Some(target::Gate {
            agent,
            confirm,
            per_hour,
        })),
        TargetCmd::Exec { id } => or_fail(target::exec(&id)),
    }
}

pub fn proxy(name: &str, home: Option<PathBuf>) {
    or_fail(Home::from(home).and_then(|h| reach::proxy(&h, name)))
}

pub fn open(name: &str, account: Option<&str>, home: Option<PathBuf>, args: &[String]) {
    or_fail(Home::from(home).and_then(|h| reach::open(&h, name, account, args)))
}

pub fn copy(from: &str, to: &str, home: Option<PathBuf>) {
    or_fail(Home::from(home).and_then(|h| reach::copy(&h, from, to)))
}

pub fn forward(target: &str, local: Option<u16>, home: Option<PathBuf>) {
    or_fail(Home::from(home).and_then(|h| reach::forward(&h, target, local)))
}

pub fn run(args: RunArgs, json: bool) {
    reach::run_command(args, json)
}

pub fn approvals(name: &str, home: Option<PathBuf>, json: bool) {
    or_fail(Home::from(home).and_then(|h| reach::approvals(&h, name, json)))
}

pub fn approve(a: &crate::admin::Admin, name: &str, id: &str, deny: bool, home: Option<PathBuf>) {
    or_fail(Home::from(home).and_then(|h| reach::approve(a, &h, name, id, deny)))
}

pub fn serve_mcp(home: Option<PathBuf>) {
    or_fail(Home::from(home).and_then(|h| mcp::serve(&h)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_could_become_options_or_paths_are_refused() {
        assert!(valid_account("deploy") && valid_account("a.b_c-1"));
        for bad in ["", "-oProxyCommand=x", "a b", "a;b", "a/b", "a@b", "a'b"] {
            assert!(!valid_account(bad), "{bad:?}");
        }
        assert!(valid_id("build-42"));
        for bad in ["", "..", "a/b", "-x", "A"] {
            assert!(!valid_id(bad), "{bad:?}");
        }
    }
}
