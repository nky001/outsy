//! Command execution behind a trait so reconciliation can be tested with a
//! recording fake. Programs are a fixed allowlist; arguments are built from
//! validated types by the callers, never from free-form strings.

use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("{prog} failed ({code}): {stderr}")]
    Failed {
        prog: String,
        code: i32,
        stderr: String,
    },
    #[error("cannot run {0}: {1}")]
    Spawn(String, String),
    #[error("program {0} is not allowed")]
    NotAllowed(String),
}

pub trait Runner: Send + Sync {
    fn run(&self, prog: &str, args: &[&str], stdin: Option<&str>) -> Result<String, ExecError>;

    /// Whether systemd-resolved, which lives in the host's network namespace,
    /// sees the same links as this process. It addresses links by index, so from
    /// another namespace `outsy0` would name an unrelated interface of the host.
    fn shares_host_links(&self) -> bool {
        true
    }
}

const ALLOWED: &[&str] = &["ip", "nft", "resolvectl"];

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn shares_host_links(&self) -> bool {
        let ns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net"));
        match (ns("self"), ns("1")) {
            (Ok(own), Ok(host)) => own == host,
            // The hardened service may not inspect process 1. It is started by the
            // host's service manager, in the host's namespace.
            _ => true,
        }
    }

    fn run(&self, prog: &str, args: &[&str], stdin: Option<&str>) -> Result<String, ExecError> {
        if !ALLOWED.contains(&prog) {
            return Err(ExecError::NotAllowed(prog.into()));
        }
        let mut c = Command::new(prog);
        c.args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = c
            .spawn()
            .map_err(|e| ExecError::Spawn(prog.into(), e.to_string()))?;
        if let (Some(input), Some(mut si)) = (stdin, child.stdin.take()) {
            si.write_all(input.as_bytes())
                .map_err(|e| ExecError::Spawn(prog.into(), e.to_string()))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| ExecError::Spawn(prog.into(), e.to_string()))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(ExecError::Failed {
                prog: prog.into(),
                code: out.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            })
        }
    }
}
