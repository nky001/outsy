//! Machines and agents, end to end over loopback: the real command line and
//! coordinator, and a real OpenSSH server run without privileges, whose
//! sessions get a home of their own so that nothing outside the test changes.
//!
//! The server is `/usr/sbin/sshd`, or `OUTSY_TEST_SSHD`.

#![cfg(unix)]

mod common;

use common::{outsy_bin, Coordinator};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Lab {
    dir: PathBuf,
    control: String,
    sshd: Child,
    ssh_port: u16,
}

impl Drop for Lab {
    fn drop(&mut self) {
        // The machine's member was started by this test: stop it by its number.
        let pid = self.remote(".local/share/outsy/machine/serve.pid");
        if let Ok(pid) = std::fs::read_to_string(pid) {
            let _ = Command::new("kill").arg(pid.trim()).status();
        }
        let _ = self.sshd.kill();
        let _ = self.sshd.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn sshd() -> Option<PathBuf> {
    let path = std::env::var_os("OUTSY_TEST_SSHD")
        .map_or_else(|| PathBuf::from("/usr/sbin/sshd"), PathBuf::from);
    path.exists().then_some(path)
}

fn free_port(udp: bool) -> u16 {
    if udp {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    } else {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }
}

fn keygen(path: &Path) {
    let done = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(path)
        .status()
        .unwrap();
    assert!(done.success());
}

fn who() -> String {
    let out = Command::new("id").arg("-un").output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// A server anyone can run: one port on loopback, keys only, and sessions
/// whose `HOME` is `home`.
fn start_sshd(binary: &Path, dir: &Path, home: &Path, port: u16) -> Child {
    keygen(&dir.join("host"));
    keygen(&dir.join("first"));
    std::fs::copy(dir.join("first.pub"), dir.join("first_keys")).unwrap();
    let mut config = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\n\
         AuthorizedKeysFile {h}/.ssh/authorized_keys {d}/first_keys\nPidFile {d}/sshd.pid\n\
         UsePAM no\nStrictModes no\nPasswordAuthentication no\nSetEnv HOME={h}\n",
        d = dir.display(),
        h = home.display()
    );
    // A server unpacked somewhere else needs to be told where its parts are.
    let beside = binary.parent().unwrap().join("../lib/openssh");
    if beside.join("sshd-session").exists() {
        for (key, file) in [
            ("SshdSessionPath", "sshd-session"),
            ("SshdAuthPath", "sshd-auth"),
        ] {
            if beside.join(file).exists() {
                config.push_str(&format!("{key} {}\n", beside.join(file).display()));
            }
        }
    }
    let sftp = [
        beside.join("sftp-server"),
        PathBuf::from("/usr/lib/openssh/sftp-server"),
    ];
    if let Some(sftp) = sftp.iter().find(|p| p.exists()) {
        config.push_str(&format!("Subsystem sftp {}\n", sftp.display()));
    }
    std::fs::write(dir.join("sshd_config"), config).unwrap();
    Command::new(binary)
        .args(["-D", "-f"])
        .arg(dir.join("sshd_config"))
        .arg("-E")
        .arg(dir.join("sshd.log"))
        .stdin(Stdio::null())
        .spawn()
        .unwrap()
}

impl Lab {
    /// A file in the home the server gives its sessions.
    fn remote(&self, path: &str) -> PathBuf {
        self.dir.join("machine-home").join(path)
    }

    fn command(&self, home: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(outsy_bin());
        c.current_dir(&self.dir)
            .env_remove("OUTSY_PASSPHRASE")
            .env_remove("SSH_AUTH_SOCK")
            .env("OUTSY_ADMIN_DIR", self.dir.join("admin"))
            .env("OUTSY_HOME", home)
            .env("OUTSY_STATE_DIR", self.dir.join("no-daemon"))
            .args(args);
        c
    }

    /// Exit code, stdout and stderr. The output goes to files, not pipes: the
    /// connection `ssh` keeps open would hold a pipe open for ever.
    fn run_in(&self, home: &Path, args: &[&str], input: &str) -> (i32, String, String) {
        let (out, err) = (self.dir.join("out"), self.dir.join("err"));
        let mut child = self
            .command(home, args)
            .stdin(Stdio::piped())
            .stdout(std::fs::File::create(&out).unwrap())
            .stderr(std::fs::File::create(&err).unwrap())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > Duration::from_secs(90) {
                let _ = child.kill();
                panic!(
                    "outsy {args:?} hung:\n{}\n{}",
                    std::fs::read_to_string(&out).unwrap_or_default(),
                    std::fs::read_to_string(&err).unwrap_or_default()
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        // Seen with --nocapture: how long a person or an agent waits.
        eprintln!("{:>6.1?}  outsy {}", started.elapsed(), args.join(" "));
        (
            status.code().unwrap_or(-1),
            std::fs::read_to_string(out).unwrap_or_default(),
            std::fs::read_to_string(err).unwrap_or_default(),
        )
    }

    fn owner(&self) -> PathBuf {
        self.dir.join("owner-home")
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        self.run_in(&self.owner(), args, "")
    }

    fn ok(&self, args: &[&str]) -> String {
        let (code, out, err) = self.run(args);
        assert_eq!(code, 0, "outsy {args:?}:\n{out}\n{err}\n{}", self.logs());
        out
    }

    fn logs(&self) -> String {
        let read = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default();
        format!(
            "--- machine\n{}\n--- sshd\n{}",
            read(self.remote(".local/share/outsy/machine/serve.log")),
            read(self.dir.join("sshd.log"))
        )
    }

    /// The last JSON line of `--json` output, and the exit code.
    fn json(&self, home: &Path, args: &[&str]) -> (i32, Value) {
        let (code, out, err) = self.run_in(home, args, "");
        let value = out
            .lines()
            .rev()
            .find_map(|l| serde_json::from_str(l).ok())
            .unwrap_or_else(|| panic!("no JSON from {args:?} ({code}):\n{out}\n{err}"));
        (code, value)
    }
}

#[test]
fn a_machine_is_added_once_and_then_used_by_a_person_and_by_agents() {
    let Some(server) = sshd() else {
        eprintln!("skipped: no SSH server; set OUTSY_TEST_SSHD");
        return;
    };
    let dir = std::env::temp_dir().join(format!("outsy-machines-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("machine-home")).unwrap();
    std::fs::create_dir_all(dir.join("owner-home")).unwrap();
    let control = format!("127.0.0.1:{}", free_port(true));
    let ssh_port = free_port(false);
    let sshd = start_sshd(&server, &dir, &dir.join("machine-home"), ssh_port);
    let lab = Lab {
        dir,
        control,
        sshd,
        ssh_port,
    };
    let me = who();

    lab.ok(&["network", "init"]);
    lab.ok(&["network", "export-control", "--out", "control"]);
    lab.ok(&[
        "service",
        "issue",
        "--name",
        "control.outsy.internal",
        "--out",
        "cert",
    ]);
    let _coordinator = Coordinator(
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
    std::thread::sleep(Duration::from_millis(700));

    let first = format!("IdentityFile={}", lab.dir.join("first").display());
    let port = format!("Port={}", lab.ssh_port);
    let sshd_port = lab.ssh_port.to_string();
    let host_key = lab.dir.join("host.pub").display().to_string();
    let bin = outsy_bin().display().to_string();
    let destination = format!("{me}@127.0.0.1");
    let mut add = vec![
        "machine",
        "add",
        "box",
        &destination,
        "--control",
        &lab.control,
        "--sshd-port",
        &sshd_port,
        "--host-key",
        &host_key,
        "--no-autostart",
    ];
    for option in [
        first.as_str(),
        port.as_str(),
        "BatchMode=yes",
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
    ] {
        add.extend(["--ssh-option", option]);
    }
    lab.ok(&add);
    // With no --remote-bin, this outsy was copied over.
    let copied = std::fs::metadata(lab.remote(".local/bin/outsy")).unwrap();
    assert_eq!(copied.len(), std::fs::metadata(outsy_bin()).unwrap().len());
    // The line that lets certificates in is limited to this loopback.
    let keys = std::fs::read_to_string(lab.remote(".ssh/authorized_keys")).unwrap();
    assert!(
        keys.contains("cert-authority,from=\"127.0.0.1,::1\""),
        "{keys}"
    );

    // A command, with its exit code and both outputs apart.
    let (code, out, err) = lab.run(&[
        "run",
        "box",
        "--",
        "sh",
        "-c",
        "echo out; echo err >&2; exit 3",
    ]);
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (3, "out\n", "err\n"),
        "{}",
        lab.logs()
    );

    let (_, listed) = lab.json(&lab.owner(), &["--json", "machine", "list"]);
    assert_eq!(listed["machines"][0]["name"], "box", "{listed}");
    assert_eq!(listed["machines"][0]["up"], true, "{listed}");

    // A shell command and a copy, through ssh and scp.
    let said = lab.ok(&["open", "box", "--", "echo", "from-a-shell"]);
    assert_eq!(said, "from-a-shell\n");
    std::fs::write(lab.dir.join("notes.txt"), "carried over").unwrap();
    let there = format!("box:{}", lab.remote("notes.txt").display());
    lab.ok(&["cp", "notes.txt", &there]);
    assert_eq!(
        std::fs::read_to_string(lab.remote("notes.txt")).unwrap(),
        "carried over"
    );

    // A port of the machine, opened here: its SSH server answers with its name.
    let local = free_port(false);
    let (what, here) = (format!("box:{}", lab.ssh_port), local.to_string());
    let mut forward = lab
        .command(&lab.owner(), &["forward", &what, "--local", &here])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let banner = loop {
        use std::io::Read;
        let mut got = [0u8; 4];
        let read = std::net::TcpStream::connect(("127.0.0.1", local)).and_then(|mut s| {
            s.set_read_timeout(Some(Duration::from_secs(2)))?;
            s.read_exact(&mut got)
        });
        if read.is_ok() || started.elapsed() > Duration::from_secs(20) {
            break got;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = forward.kill();
    let _ = forward.wait();
    assert_eq!(&banner, b"SSH-", "{}", lab.logs());

    // The same job name never runs twice.
    let count = lab.remote("count").display().to_string();
    let append = format!("echo x >>{count}");
    for _ in 0..2 {
        lab.ok(&["run", "box", "--job", "once", "--", "sh", "-c", &append]);
    }
    assert_eq!(std::fs::read_to_string(&count).unwrap(), "x\n");
    // Long output is cut, and says so; a command that overruns is stopped.
    let (_, long) = lab.json(
        &lab.owner(),
        &[
            "--json", "run", "box", "--limit", "100", "--", "seq", "1", "1000",
        ],
    );
    assert_eq!(long["truncated"], true, "{long}");
    let (code, slow) = lab.json(
        &lab.owner(),
        &[
            "--json",
            "run",
            "box",
            "--timeout",
            "1",
            "--",
            "sleep",
            "30",
        ],
    );
    assert_eq!((code, &slow["timed_out"]), (124, &json!(true)), "{slow}");

    // An agent gets its own identity, and only what it was given.
    let bot = lab.dir.join("bot");
    let careful = lab.dir.join("careful");
    for (name, dir, confirm) in [("bot", &bot, false), ("careful", &careful, true)] {
        let dir = dir.display().to_string();
        let mut args = vec!["agent", "add", name, "--on", "box", "--dir", &dir];
        if confirm {
            args.push("--confirm");
        }
        lab.ok(&args);
    }
    let (code, check) = lab.json(&bot, &["--json", "run", "box", "--check"]);
    assert_eq!(code, 0, "{check}");
    assert_eq!(check["needs_approval"], false, "{check}");
    let (code, ran) = lab.json(&bot, &["--json", "run", "box", "--", "id", "-un"]);
    assert_eq!(code, 0, "{ran}\n{}", lab.logs());
    assert_eq!(ran["stdout"], format!("{me}\n"), "{ran}");
    let (code, _, err) = lab.run_in(&bot, &["open", "box"], "");
    assert_eq!(code, 10, "an agent must not get a shell: {err}");
    // Going around Outsy's command line with the agent's own key and
    // certificate still only reaches the gate.
    let pwned = lab.remote("pwned");
    let proxy = format!(
        "ProxyCommand={bin} machine-proxy box --home {}",
        bot.display()
    );
    let _ = Command::new("ssh")
        .args(["-F", "none", "-o", "IdentitiesOnly=yes", "-o", &proxy])
        .args(["-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes"])
        .args(["-o", "UserKnownHostsFile=/dev/null"])
        .arg("-i")
        .arg(bot.join("device/ssh_key"))
        .arg(format!("{me}@outsy-box"))
        .arg(format!("touch {}", pwned.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(
        !pwned.exists(),
        "the certificate let a command past the gate"
    );

    // Nor can it reach a port on the machine through the SSH server.
    let tunnelled = Command::new("ssh")
        .args(["-F", "none", "-o", "IdentitiesOnly=yes", "-o", &proxy])
        .args(["-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes"])
        .args(["-o", "UserKnownHostsFile=/dev/null"])
        .arg("-i")
        .arg(bot.join("device/ssh_key"))
        .args(["-W", &format!("127.0.0.1:{}", lab.ssh_port)])
        .arg(format!("{me}@outsy-box"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        !tunnelled.stdout.starts_with(b"SSH-"),
        "the certificate let a port be forwarded"
    );

    // With approval: nothing runs until the owner says so.
    let made = lab.remote("approved-file");
    let made_arg = made.display().to_string();
    let (code, waiting) = lab.json(
        &careful,
        &[
            "--json", "run", "box", "--job", "ask-1", "--", "touch", &made_arg,
        ],
    );
    assert_eq!(code, 21, "{waiting}");
    assert!(!made.exists());
    let (code, _, err) = lab.run_in(&careful, &["approvals", "box"], "");
    assert_eq!(code, 10, "an agent must not see approvals: {err}");
    let listed = lab.ok(&["approvals", "box"]);
    assert!(
        listed.contains("ask-1") && listed.contains("touch"),
        "{listed}"
    );
    lab.ok(&["approve", "box", "ask-1"]);
    let (code, done) = lab.json(&careful, &["--json", "run", "box", "--job", "ask-1"]);
    assert_eq!(code, 0, "{done}");
    assert!(made.exists());

    // The same operations as MCP tools.
    let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "run_command",
                   "arguments": {"machine": "box", "command": ["echo", "by-mcp"]}}});
    let (code, out, err) = lab.run_in(&bot, &["mcp"], &format!("{call}\n"));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("by-mcp"), "{out}");

    // Stopping an agent ends it, even for someone who kept its files.
    let kept = lab.dir.join("bot-copy");
    assert!(Command::new("cp")
        .arg("-r")
        .arg(&bot)
        .arg(&kept)
        .status()
        .unwrap()
        .success());
    lab.ok(&["agent", "stop", "bot"]);
    std::thread::sleep(Duration::from_secs(2));
    let after = lab.remote("after-stop").display().to_string();
    let asked = Instant::now();
    let (code, _, err) = lab.run_in(&kept, &["run", "box", "--", "touch", &after], "");
    assert_eq!(code, 17, "{err}");
    assert!(err.contains("removed from the network"), "{err}");
    assert!(asked.elapsed() < Duration::from_secs(15), "told too late");
    assert!(!lab.remote("after-stop").exists());
    // The owner is not affected.
    lab.ok(&["run", "box", "--", "true"]);

    // With a trial open, nothing else publishes the draft underneath it.
    let (code, out, err) = lab.run(&[
        "policy",
        "publish",
        "--confirm",
        "60s",
        "--manual",
        "--control",
        &lab.control,
    ]);
    assert_eq!(code, 20, "{out}{err}");
    let (code, _, err) = lab.run(&["agent", "stop", "careful"]);
    assert_eq!(code, 12, "{err}");
    assert!(err.contains("settle it first"), "{err}");
    lab.ok(&["policy", "keep", "--control", &lab.control]);
    lab.ok(&["agent", "stop", "careful"]);
}
