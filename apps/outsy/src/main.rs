//! outsy: the operator CLI. Offline commands edit and sign policy; runtime
//! commands talk to the local daemon over its unix socket.

mod admin;
mod client;
mod connectors;
#[cfg(unix)]
mod machines;
mod members;
mod remote;
mod scaffold;
mod trial;
mod ui;

use admin::Admin;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use outsy_model::*;
use outsy_node::ipc::{Request, Response};
use outsy_node::{validate_config, NodeConfig, Paths, Store};
use std::path::PathBuf;

pub fn fail(code: Code, msg: &str) -> ! {
    eprintln!("outsy: {msg}");
    std::process::exit(code.exit_code());
}

#[derive(Parser)]
#[command(
    name = "outsy",
    version,
    about = "Reach specific devices on networks you run"
)]
struct Cli {
    /// Directory holding tenant secrets and the draft policy (operator machine only).
    #[arg(
        long,
        global = true,
        env = "OUTSY_ADMIN_DIR",
        default_value = "outsy-admin"
    )]
    admin_dir: PathBuf,
    /// Machine-readable output (stable schema, versioned by the `schema` field).
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Add machines you can reach over SSH; afterwards no password is asked.
    #[cfg(unix)]
    #[command(subcommand)]
    Machine(machines::MachineCmd),
    /// A shell on a machine.
    #[cfg(unix)]
    Open {
        name: String,
        /// Log in as this account instead of the default.
        #[arg(long = "as")]
        account: Option<String>,
        #[command(flatten)]
        home: machines::HomeArg,
        /// A command to run in that shell instead, after `--`.
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Copy files to or from a machine: `outsy cp notes.txt pi:`.
    #[cfg(unix)]
    Cp {
        from: String,
        to: String,
        #[command(flatten)]
        home: machines::HomeArg,
    },
    /// Open a machine's port on this computer: `outsy forward pi:8080`.
    #[cfg(unix)]
    Forward {
        target: String,
        /// The port here, if not the same.
        #[arg(long)]
        local: Option<u16>,
        #[command(flatten)]
        home: machines::HomeArg,
    },
    /// Run one command on a machine, as a job that survives a dropped line.
    #[cfg(unix)]
    Run(machines::RunArgs),
    /// Give AI agents their own limited, expiring access.
    #[cfg(unix)]
    #[command(subcommand)]
    Agent(machines::AgentCmd),
    /// Commands waiting for your approval on a machine.
    #[cfg(unix)]
    Approvals {
        name: String,
        #[command(flatten)]
        home: machines::HomeArg,
    },
    /// Let one waiting command run.
    #[cfg(unix)]
    Approve {
        name: String,
        job: String,
        /// Refuse it instead.
        #[arg(long)]
        deny: bool,
        #[command(flatten)]
        home: machines::HomeArg,
    },
    /// Offer your machines to an AI agent as MCP tools, over stdin and stdout.
    #[cfg(unix)]
    Mcp {
        #[command(flatten)]
        home: machines::HomeArg,
    },
    #[cfg(unix)]
    #[command(hide = true)]
    MachineProxy {
        name: String,
        #[command(flatten)]
        home: machines::HomeArg,
    },
    #[cfg(unix)]
    #[command(subcommand, hide = true)]
    Target(machines::TargetCmd),
    /// Create or inspect the tenant.
    #[command(subcommand)]
    Network(NetworkCmd),
    /// Define sites and what they export.
    #[command(subcommand)]
    Site(SiteCmd),
    /// Define named services inside a site.
    #[command(subcommand)]
    Service(ServiceCmd),
    /// Enroll devices.
    #[command(subcommand)]
    Node(NodeCmd),
    /// Allow or deny access.
    #[command(subcommand)]
    Grant(GrantCmd),
    /// Guardrails: access that no signed policy may ever allow.
    #[command(subcommand)]
    Guard(GuardCmd),
    /// Invites let a device enroll itself through the coordinator.
    #[command(subcommand)]
    Invite(InviteCmd),
    /// Enroll this device with a coordinator. The invite secret is read from stdin, never from argv.
    Enroll {
        #[arg(long)]
        invite_stdin: bool,
        /// Coordinator address, host:port (UDP).
        #[arg(long)]
        control: std::net::SocketAddr,
        #[arg(long, default_value = "control.outsy.internal")]
        server_name: String,
        #[arg(long)]
        bundle: PathBuf,
        /// Fingerprint obtained over a trusted channel; the bundle must match.
        #[arg(long)]
        fingerprint: Option<String>,
        /// Make the device key inside a TPM (default /dev/tpmrm0), which it
        /// never leaves.
        #[arg(long, num_args = 0..=1, default_missing_value = outsy_trust::tpm::DEFAULT_DEVICE)]
        tpm: Option<String>,
    },
    /// Remove a node from the tenant (then sign and deliver the policy).
    Revoke { node: String },
    /// Join a network with a join token, read from a prompt or stdin.
    Join {
        /// Name to write into a new node.toml.
        #[arg(long)]
        name: Option<String>,
        /// Make the device key inside a TPM (default /dev/tpmrm0), which it
        /// never leaves.
        #[arg(long, num_args = 0..=1, default_missing_value = outsy_trust::tpm::DEFAULT_DEVICE)]
        tpm: Option<String>,
    },
    /// Online keys that act for the root within limits.
    #[command(subcommand)]
    Operator(OperatorCmd),
    /// Keys and secrets bound to this machine's TPM.
    #[command(subcommand)]
    Tpm(TpmCmd),
    /// Who is a member.
    #[command(subcommand)]
    Member(MemberCmd),
    /// Settings about the coordinator carried in policy.
    #[command(subcommand)]
    Control(ControlCmd),
    /// Administer a running coordinator through its local socket.
    Server {
        #[arg(long, default_value = "/run/outsy/control.sock")]
        socket: PathBuf,
        #[command(subcommand)]
        cmd: ServerCmd,
    },
    /// Validate, sign and install policy.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Device identity on this machine.
    #[command(subcommand)]
    Identity(IdentityCmd),
    /// Guided setup wizard (also what plain `outsy` does in a terminal).
    #[command(alias = "setup")]
    Init,
    /// Start an application that embeds Outsy (no tunnel, no privileges).
    #[command(subcommand)]
    Sdk(SdkCmd),
    /// Live dashboard: peers, paths, key agreement, policy lease, drops.
    Ui,
    /// Show the daemon's state: policy, sessions, key agreement, host networking.
    Status {
        /// Keep refreshing as a live dashboard (terminal only).
        #[arg(long)]
        watch: bool,
    },
    /// List services visible to this node.
    Discover {
        #[arg(long)]
        site: Option<String>,
        #[arg(long)]
        dns_sd: Option<String>,
    },
    /// Resolve `<service>.<site>` the way the scoped resolver does.
    Resolve {
        /// Service label, e.g. `printer`.
        name: String,
        #[arg(long)]
        site: String,
        /// Also ask the daemon's DNS server over the wire.
        #[arg(long)]
        dns: bool,
    },
    /// Explain exactly why a service is or is not reachable.
    Explain {
        /// `<service>.<site>` or `<service> --site <site>`.
        target: String,
        #[arg(long)]
        site: Option<String>,
        /// Ask the site gateway to try the endpoint.
        #[arg(long)]
        probe: bool,
    },
    /// Run diagnostic checks on this node.
    Doctor,
    /// Report which discovery/device connectors can run here and what each is missing.
    Connectors,
    /// Show per-peer sessions.
    Peers,
    /// Show forwarding and drop counters.
    Counters,
    /// Validate a node configuration file.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Backup/restore safety.
    #[command(subcommand)]
    State(StateCmd),
}

#[derive(Subcommand)]
enum SdkCmd {
    /// Create a ready-to-run project that connects two embedded nodes.
    New { dir: PathBuf },
}

#[derive(Subcommand)]
enum NetworkCmd {
    /// Protect tenant.json (root key, policy key) with a passphrase.
    Encrypt,
    /// Write the coordinator's state directory (trust bundle + online issuer key).
    ExportControl {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the trust bundle fingerprint to give devices over a trusted channel.
    Fingerprint,
    Init {
        #[arg(long, default_value = "outsy.internal")]
        dns_suffix: String,
        #[arg(long, default_value = "198.18.0.0/16")]
        overlay: String,
        #[arg(long, default_value = "198.19.0.0/16")]
        alias_pool: String,
        #[arg(long)]
        overlay_v6: Option<String>,
        /// Sign policies with ML-DSA-65 as well as Ed25519.
        #[arg(long)]
        hybrid: bool,
    },
    /// Add an ML-DSA-65 signing key to an existing network.
    AddPq,
    /// Require every device to authenticate with ECDSA and ML-DSA-65 together.
    RequireHybrid {
        /// Accept classical device certificates again.
        #[arg(long)]
        off: bool,
    },
}

#[derive(Subcommand)]
enum InviteCmd {
    /// Create an invite; the secret is printed once (or written 0600 with --out).
    Create {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "roaming")]
        role: String,
        #[arg(long)]
        site: Option<String>,
        #[arg(long = "group")]
        groups: Vec<String>,
        /// How long the invite can be used. A device that redeems it stays a member.
        #[arg(long, default_value = "1h")]
        valid_for: String,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Print a join token for `outsy join` instead of the bare secret.
        #[arg(long)]
        token: bool,
        /// Coordinator address to put in the token, host:port (repeatable).
        #[arg(long = "control", requires = "token")]
        control: Vec<String>,
        #[arg(long, default_value = "control.outsy.internal")]
        server_name: String,
        /// Application data to carry in the token, key=value (repeatable).
        #[arg(long = "app", requires = "token")]
        app: Vec<String>,
    },
}

#[derive(Subcommand)]
enum TpmCmd {
    /// Seal a secret file (operator.json, a coordinator's issuer.json or service
    /// key) to this TPM, in place unless --out is given. outsy-control and
    /// outsy-relay unseal it when they start; a copy is useless elsewhere.
    Seal {
        file: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = outsy_trust::tpm::DEFAULT_DEVICE)]
        device: String,
    },
}

#[derive(Subcommand)]
enum OperatorCmd {
    /// Delegate part of the root key's authority to an online key.
    Issue {
        /// members, gateways, grants, lease, control (comma separated or repeated).
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        #[arg(long, default_value = "365d")]
        valid_for: String,
        #[arg(long, default_value = "operator.json")]
        out: PathBuf,
    },
    /// Withdraw an operator (then sign and publish the policy).
    Revoke { id: String },
}

#[derive(Subcommand)]
enum MemberCmd {
    /// Members, where they came from and when they joined.
    List {
        /// The coordinator's current.json, to include what happened there.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Or ask a running coordinator.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ControlCmd {
    /// List where the coordinator can be reached; nodes follow the signed list.
    SetAddresses { addresses: Vec<String> },
}

#[derive(Subcommand)]
enum ServerCmd {
    Status,
    /// Redeemed invites.
    Claims {
        #[arg(long, default_value_t = 0)]
        since: u64,
    },
    /// Invite a roaming device (needs the coordinator's operator key).
    Invite {
        #[arg(long)]
        name: String,
        #[arg(long = "group")]
        groups: Vec<String>,
        #[arg(long, default_value = "1h")]
        valid_for: String,
    },
    /// Remove a member for good (needs the coordinator's operator key).
    Revoke {
        node: String,
    },
}

#[derive(Subcommand)]
enum SiteCmd {
    Create {
        name: String,
        /// Gateway endpoint(s) peers dial directly, host:port.
        #[arg(long = "endpoint")]
        endpoints: Vec<std::net::SocketAddr>,
    },
    /// Export a LAN prefix through the site gateway.
    Export {
        site: String,
        #[arg(long)]
        cidr: String,
        /// Gateway interface facing the LAN.
        #[arg(long)]
        interface: String,
        #[arg(long, default_value = "lan")]
        id: String,
        /// Do not source-NAT into the LAN (needs return routes on the LAN).
        #[arg(long)]
        no_nat: bool,
    },
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Remove a service from the draft.
    Remove {
        #[arg(long)]
        site: String,
        #[arg(long)]
        name: String,
    },
    /// Issue a certificate for the coordinator or the relay.
    Issue {
        /// Name clients dial, e.g. control.outsy.internal or relay.outsy.internal.
        #[arg(long)]
        name: String,
        /// Extra names or addresses to add next to --name (repeatable).
        #[arg(long = "san")]
        sans: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    Add {
        site: String,
        name: String,
        #[arg(long)]
        addr: String,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value = "tcp")]
        proto: String,
        #[arg(long, default_value = "lan")]
        export: String,
        #[arg(long)]
        dns_sd: Option<String>,
        /// Bind the service to a device identity so a different device at the address is refused.
        #[arg(long)]
        device: Option<String>,
    },
}

#[derive(Subcommand)]
enum NodeCmd {
    /// Sign a device CSR and add the device to the policy draft.
    Issue {
        /// CSR produced by `outsy identity init`.
        #[arg(long)]
        csr: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "roaming")]
        role: String,
        #[arg(long)]
        site: Option<String>,
        #[arg(long = "group")]
        groups: Vec<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum GrantCmd {
    Add {
        /// allow or deny
        #[arg(long, default_value = "allow")]
        effect: String,
        /// group:<name>, node:<name>, site-lan:<site> (repeatable)
        #[arg(long = "to", required = true)]
        who: Vec<String>,
        /// connect or discover
        #[arg(long)]
        action: String,
        #[arg(long)]
        site: String,
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        cidr: Option<String>,
        #[arg(long = "proto")]
        protos: Vec<String>,
        /// port or from-to (repeatable)
        #[arg(long = "port")]
        ports: Vec<String>,
        /// Temporary access: the grant ends by itself after this long (2h, 7d).
        #[arg(long = "for")]
        valid_for: Option<String>,
    },
    /// Show every rule in the draft in plain language.
    List,
    /// Remove a rule from the draft.
    Remove { id: String },
}

#[derive(Subcommand)]
enum GuardCmd {
    /// Refuse to sign any policy that would let this principal connect.
    Add {
        /// group:<name>, node:<name> or site-lan:<site>
        #[arg(long, required_unless_present = "always", conflicts_with = "always")]
        never: Option<String>,
        /// The opposite: a trial refuses to lose this, and tests it.
        #[arg(long)]
        always: Option<String>,
        #[arg(long)]
        site: String,
        /// Protect one service instead of the whole site.
        #[arg(long)]
        service: Option<String>,
    },
    List,
    Remove {
        id: String,
    },
}

#[derive(clap::Args)]
struct CoordinatorAt {
    #[arg(long)]
    control: std::net::SocketAddr,
    #[arg(long, default_value = "control.outsy.internal")]
    server_name: String,
    /// Defaults to trust.json in the admin directory.
    #[arg(long)]
    bundle: Option<PathBuf>,
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Hand a signed policy to a coordinator so nodes can fetch it. With
    /// --confirm, sign the draft and publish it on trial: nodes fall back
    /// unless the connections that work now still work.
    Publish {
        /// A signed policy; leave out with --confirm.
        #[arg(required_unless_present = "confirm", conflicts_with = "confirm")]
        file: Option<String>,
        /// How long the trial lasts, such as 2m.
        #[arg(long)]
        confirm: Option<String>,
        /// Lease of the policy signed with --confirm.
        #[arg(long, default_value = "24h")]
        lease: String,
        /// Give up a must-reach path on purpose, as site/service.
        #[arg(long)]
        lose: Vec<String>,
        /// Node id whose connections must survive; this machine's by default.
        #[arg(long)]
        me: Option<String>,
        /// Do not decide: leave it to `policy keep` or `policy drop`.
        #[arg(long)]
        manual: bool,
        #[arg(long)]
        control: std::net::SocketAddr,
        #[arg(long, default_value = "control.outsy.internal")]
        server_name: String,
        /// Defaults to trust.json in the admin directory.
        #[arg(long)]
        bundle: Option<PathBuf>,
    },
    /// How the policy the coordinator holds is doing on trial.
    Status {
        #[command(flatten)]
        at: CoordinatorAt,
    },
    /// Keep the policy on trial.
    Keep {
        #[command(flatten)]
        at: CoordinatorAt,
    },
    /// Drop the policy on trial; what it took away stays taken away.
    Drop {
        #[command(flatten)]
        at: CoordinatorAt,
    },
    /// Bring devices and changes from the coordinator into the draft.
    Pull {
        #[arg(long)]
        from: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Show who would gain or lose access if the draft were signed.
    Diff {
        /// Compare with this generation instead of the last signed one.
        #[arg(long)]
        since: Option<u64>,
    },
    /// Show who can reach what under the draft.
    Access {
        #[arg(long)]
        service: Option<String>,
    },
    /// List every policy signed from this directory.
    History,
    /// Put an earlier generation's rules back into the draft (revocations are kept).
    Rollback { generation: u64 },
    /// Check the draft policy and print every problem.
    Validate,
    /// Bump the generation, set the lease and sign.
    Sign {
        #[arg(long, default_value = "24h")]
        lease: String,
        #[arg(long, default_value = "policy.signed.json")]
        out: PathBuf,
    },
    /// Hand a signed policy to this node (daemon if running, else the local state).
    Install { file: String },
}

#[derive(Subcommand)]
enum IdentityCmd {
    /// Generate a device key and CSR in the state directory; prints the node id.
    Init {
        #[arg(long)]
        csr_out: Option<PathBuf>,
        /// Also make an ML-DSA-65 key, for a network that signs with one. Its
        /// request is written beside the CSR, as `<csr>.pq`.
        #[arg(long)]
        hybrid: bool,
        /// Make the device key inside a TPM (default /dev/tpmrm0), which it
        /// never leaves.
        #[arg(long, num_args = 0..=1, default_missing_value = outsy_trust::tpm::DEFAULT_DEVICE)]
        tpm: Option<String>,
    },
    /// Install the issued certificate chain and the tenant trust bundle.
    Install {
        #[arg(long)]
        chain: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
        /// Fingerprint obtained over a trusted channel; the bundle must match.
        #[arg(long)]
        fingerprint: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    Check {
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum StateCmd {
    /// Record the newest policy generation you know exists (store the output elsewhere).
    Checkpoint {
        #[arg(long)]
        generation: u64,
    },
    /// Declare this node's state was restored from a backup: forwarding stays closed until newer policy arrives.
    MarkRestored,
}

fn main() {
    if std::env::args_os().len() == 1 && ui::interactive() {
        let dir = std::env::var_os("OUTSY_ADMIN_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("outsy-admin"));
        ui::run_wizard(&Admin::new(dir), &Paths::from_env());
        return;
    }
    let matches = ui::help::augment(Cli::command()).get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    let paths = Paths::from_env();
    let a = Admin::new(cli.admin_dir.clone());
    let json = cli.json;
    let cli_admin_dir = cli.admin_dir.clone();
    match cli.cmd {
        #[cfg(unix)]
        Cmd::Machine(cmd) => machines::machine(&a, cmd, json),
        #[cfg(unix)]
        Cmd::Open {
            name,
            account,
            home,
            command,
        } => machines::open(&name, account.as_deref(), home.home, &command),
        #[cfg(unix)]
        Cmd::Cp { from, to, home } => machines::copy(&from, &to, home.home),
        #[cfg(unix)]
        Cmd::Forward {
            target,
            local,
            home,
        } => machines::forward(&target, local, home.home),
        #[cfg(unix)]
        Cmd::Run(args) => machines::run(args, json),
        #[cfg(unix)]
        Cmd::Agent(cmd) => machines::agent(&a, cmd, json),
        #[cfg(unix)]
        Cmd::Approvals { name, home } => machines::approvals(&name, home.home, json),
        #[cfg(unix)]
        Cmd::Approve {
            name,
            job,
            deny,
            home,
        } => machines::approve(&a, &name, &job, deny, home.home),
        #[cfg(unix)]
        Cmd::Mcp { home } => machines::serve_mcp(home.home),
        #[cfg(unix)]
        Cmd::MachineProxy { name, home } => machines::proxy(&name, home.home),
        #[cfg(unix)]
        Cmd::Target(cmd) => machines::target(cmd),
        Cmd::Network(NetworkCmd::Init {
            dns_suffix,
            overlay,
            alias_pool,
            overlay_v6,
            hybrid,
        }) => admin::network_init(
            &a,
            &dns_suffix,
            &overlay,
            &alias_pool,
            overlay_v6.as_deref(),
            hybrid,
        ),
        Cmd::Network(NetworkCmd::AddPq) => admin::network_add_pq(&a),
        Cmd::Network(NetworkCmd::RequireHybrid { off }) => admin::network_require_hybrid(&a, off),
        Cmd::Network(NetworkCmd::Encrypt) => admin::network_encrypt(&a),
        Cmd::Network(NetworkCmd::Fingerprint) => println!("{}", a.secrets().bundle().fingerprint()),
        Cmd::Network(NetworkCmd::ExportControl { out }) => admin::control_export(&a, &out),
        Cmd::Service(ServiceCmd::Issue { name, sans, out }) => {
            admin::service_issue(&a, &name, sans, &out)
        }
        Cmd::Invite(InviteCmd::Create {
            name,
            role,
            site,
            groups,
            valid_for,
            out,
            token,
            control,
            server_name,
            app,
        }) => {
            let role = parse_role(&role);
            let token = token.then(|| admin::TokenOpts {
                control,
                server_name,
                app: app
                    .iter()
                    .map(|kv| match kv.split_once('=') {
                        Some((k, v)) => (k.to_string(), v.to_string()),
                        None => fail(Code::Invalid, &format!("--app '{kv}': use key=value")),
                    })
                    .collect(),
            });
            admin::invite_create(
                &a,
                &name,
                role,
                site.as_deref(),
                groups,
                &valid_for,
                out.as_deref(),
                token,
            )
        }
        Cmd::Policy(PolicyCmd::Publish {
            file,
            control,
            server_name,
            bundle,
            confirm,
            lease,
            lose,
            me,
            manual,
        }) => {
            if let Some(window) = confirm {
                let co = trial::coordinator(&cli_admin_dir, control, server_name, bundle);
                let me = me.or_else(|| client::node_id(&paths));
                return trial::publish(
                    &a,
                    &co,
                    trial::Publish {
                        window: &window,
                        lease: &lease,
                        lose: &lose,
                        me,
                        manual,
                        json,
                    },
                );
            }
            let signed = admin::read_signed(&file.unwrap_or_default());
            let b =
                remote::load_bundle(&bundle.unwrap_or_else(|| cli_admin_dir.join("trust.json")));
            match remote::call(
                &b,
                control,
                &server_name,
                &outsy_node::ctlproto::CtlReq::Publish { signed },
            ) {
                outsy_node::ctlproto::CtlResp::Ok { message } => println!("coordinator: {message}"),
                outsy_node::ctlproto::CtlResp::Err { code, message } => fail(code, &message),
                _ => fail(Code::Invalid, "unexpected coordinator response"),
            }
        }
        Cmd::Enroll {
            invite_stdin,
            control,
            server_name,
            bundle,
            fingerprint,
            tpm,
        } => {
            if !invite_stdin {
                fail(Code::Invalid, "pass --invite-stdin and pipe the invite secret in (secrets are never accepted on the command line)");
            }
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            let inv = outsy_trust::InviteSecret::parse(&line)
                .unwrap_or_else(|e| fail(Code::Invalid, &format!("invite: {e}")));
            let b = remote::load_bundle(&bundle);
            if let Some(f) = fingerprint {
                if f != b.fingerprint() {
                    fail(Code::AuthFailed, &format!("bundle fingerprint {} does not match the one you were given; do not trust this bundle", b.fingerprint()));
                }
            } else {
                eprintln!("note: no --fingerprint given; the bundle is trusted as delivered (fingerprint {})", b.fingerprint());
            }
            members::enroll(&paths, &b, control, &server_name, inv, tpm.as_deref());
        }
        Cmd::Tpm(TpmCmd::Seal { file, out, device }) => {
            let text = std::fs::read_to_string(&file)
                .unwrap_or_else(|e| fail(Code::NotFound, &format!("{}: {e}", file.display())));
            if outsy_trust::tpm::is_sealed(&text) {
                fail(Code::Invalid, "already sealed");
            }
            let sealed = outsy_trust::tpm::seal(&device, text.as_bytes())
                .unwrap_or_else(|e| fail(Code::Unsupported, &e.to_string()));
            let out = out.unwrap_or(file);
            outsy_node::state::write_atomic(&out, sealed.as_bytes(), true)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            println!("sealed to {device}: {}", out.display());
        }
        Cmd::Join { name, tpm } => members::join(&paths, name.as_deref(), tpm.as_deref()),
        Cmd::Operator(OperatorCmd::Issue {
            scopes,
            valid_for,
            out,
        }) => members::operator_issue(&a, &scopes, &valid_for, &out),
        Cmd::Operator(OperatorCmd::Revoke { id }) => members::operator_revoke(&a, &id),
        Cmd::Member(MemberCmd::List { from, socket }) => {
            members::list(&a, from.as_deref(), socket.as_deref(), json)
        }
        Cmd::Control(ControlCmd::SetAddresses { addresses }) => {
            members::set_addresses(&a, &addresses)
        }
        Cmd::Server { socket, cmd } => {
            use outsy_node::adminproto::AdminReq;
            let req = match cmd {
                ServerCmd::Status => AdminReq::Status,
                ServerCmd::Claims { since } => AdminReq::Claims { since },
                ServerCmd::Invite {
                    name,
                    groups,
                    valid_for,
                } => AdminReq::Invite {
                    name,
                    role: Role::Roaming,
                    groups,
                    site: None,
                    valid_secs: admin::parse_duration(&valid_for),
                },
                ServerCmd::Revoke { node } => AdminReq::Revoke { node },
            };
            members::server(&socket, req, json)
        }
        Cmd::Policy(PolicyCmd::Status { at }) => {
            let co = trial::coordinator(&cli_admin_dir, at.control, at.server_name, at.bundle);
            trial::status(&a, &co, json)
        }
        Cmd::Policy(PolicyCmd::Keep { at }) => {
            let co = trial::coordinator(&cli_admin_dir, at.control, at.server_name, at.bundle);
            trial::verdict(&a, &co, true, json)
        }
        Cmd::Policy(PolicyCmd::Drop { at }) => {
            let co = trial::coordinator(&cli_admin_dir, at.control, at.server_name, at.bundle);
            trial::verdict(&a, &co, false, json)
        }
        Cmd::Policy(PolicyCmd::Pull { from, socket }) => {
            members::pull(&a, from.as_deref(), socket.as_deref())
        }
        Cmd::Site(SiteCmd::Create { name, endpoints }) => admin::site_create(&a, &name, &endpoints),
        Cmd::Site(SiteCmd::Export {
            site,
            cidr,
            interface,
            id,
            no_nat,
        }) => admin::export_add(&a, &site, &cidr, &interface, &id, !no_nat),
        Cmd::Service(ServiceCmd::Add {
            site,
            name,
            addr,
            port,
            proto,
            export,
            dns_sd,
            device,
        }) => {
            let proto = parse_proto(&proto);
            admin::service_add(
                &a, &site, &export, &name, &addr, port, proto, dns_sd, device,
            )
        }
        Cmd::Node(NodeCmd::Issue {
            csr,
            name,
            role,
            site,
            groups,
            out,
        }) => {
            let pq = admin::read_pq_request(&csr);
            let csr = std::fs::read_to_string(&csr)
                .unwrap_or_else(|e| fail(Code::NotFound, &format!("{}: {e}", csr.display())));
            let role = parse_role(&role);
            admin::node_issue(
                &a,
                &csr,
                pq.as_ref(),
                &name,
                role,
                site.as_deref(),
                groups,
                out.as_deref(),
            )
        }
        Cmd::Grant(GrantCmd::Add {
            effect,
            who,
            action,
            site,
            service,
            cidr,
            protos,
            ports,
            valid_for,
        }) => {
            let effect = match effect.as_str() {
                "allow" => Effect::Allow,
                "deny" => Effect::Deny,
                o => fail(Code::Invalid, &format!("effect '{o}': use allow or deny")),
            };
            let action = match action.as_str() {
                "connect" => Action::Connect,
                "discover" => Action::Discover,
                o => fail(
                    Code::Invalid,
                    &format!("action '{o}': use connect or discover"),
                ),
            };
            let protos = protos.iter().map(|p| parse_proto(p)).collect();
            let ports = ports.iter().map(|p| parse_port(p)).collect();
            admin::grant_add(
                &a,
                effect,
                &who,
                action,
                &site,
                service.as_deref(),
                cidr.as_deref(),
                protos,
                ports,
                valid_for.as_deref(),
            )
        }
        Cmd::Grant(GrantCmd::List) => admin::grant_list(&a, json),
        Cmd::Grant(GrantCmd::Remove { id }) => admin::grant_remove(&a, &id),
        Cmd::Guard(GuardCmd::Add {
            never,
            always,
            site,
            service,
        }) => {
            let must = always.is_some();
            let who = always.or(never).unwrap_or_default();
            admin::guard_add(&a, &who, &site, service.as_deref(), must)
        }
        Cmd::Guard(GuardCmd::List) => admin::guard_list(&a, json),
        Cmd::Guard(GuardCmd::Remove { id }) => admin::guard_remove(&a, &id),
        Cmd::Service(ServiceCmd::Remove { site, name }) => admin::service_remove(&a, &site, &name),
        Cmd::Policy(PolicyCmd::Diff { since }) => admin::policy_diff(&a, since, json),
        Cmd::Policy(PolicyCmd::Access { service }) => {
            admin::policy_access(&a, service.as_deref(), json)
        }
        Cmd::Policy(PolicyCmd::History) => admin::policy_history(&a, json),
        Cmd::Policy(PolicyCmd::Rollback { generation }) => admin::policy_rollback(&a, generation),
        Cmd::Revoke { node } => admin::revoke(&a, &node),
        Cmd::Policy(PolicyCmd::Validate) => {
            let p = a.draft();
            let mut q = p.clone();
            if q.generation == 0 {
                q.generation = 1;
                q.issued_at = 1;
                q.expires_at = 2;
            }
            let issues = admin::policy_check(&q);
            if issues.is_empty() {
                println!(
                    "policy ok ({} sites, {} nodes, {} services, {} grants)",
                    p.sites.len(),
                    p.nodes.len(),
                    p.services.len(),
                    p.grants.len()
                );
            } else {
                for i in &issues {
                    println!("{i}");
                }
                std::process::exit(Code::Invalid.exit_code());
            }
        }
        Cmd::Policy(PolicyCmd::Sign { lease, out }) => admin::policy_sign(&a, &lease, &out),
        Cmd::Policy(PolicyCmd::Install { file }) => {
            let signed = admin::read_signed(&file);
            match client::try_call(
                &paths,
                &Request::InstallPolicy {
                    signed: signed.clone(),
                },
            ) {
                Some(r) => client::print(r, json),
                None => {
                    let store = Store::new(&paths.state);
                    match store.accept_policy(&signed) {
                        Ok(c) => println!(
                            "daemon not running: policy generation {} stored for the next start",
                            c.policy.generation
                        ),
                        Err(e) => fail(Code::Stale, &e.to_string()),
                    }
                }
            }
        }
        Cmd::Identity(IdentityCmd::Init {
            csr_out,
            hybrid,
            tpm,
        }) => {
            let store = Store::new(&paths.state);
            if store.identity().is_ok() {
                fail(
                    Code::Invalid,
                    "this node already has an identity; refusing to replace it",
                );
            }
            let key = match tpm.as_deref() {
                Some(device) => outsy_trust::DeviceKey::generate_tpm(device),
                None => outsy_trust::DeviceKey::generate(),
            }
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            let (key_pem, csr, pq) = outsy_trust::hybrid::request(&key.to_pem(), hybrid)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            let id = key.node_id();
            let kp = paths.state.join("identity/pending.key.pem");
            outsy_node::state::write_atomic(&kp, key_pem.as_bytes(), true)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            let out = csr_out.unwrap_or_else(|| paths.state.join("identity/node.csr"));
            outsy_node::state::write_atomic(&out, csr.as_bytes(), false)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            println!("node id {id}\ncsr {}", out.display());
            if let Some(pq) = pq {
                let pq_out = admin::pq_request_path(&out);
                let text = serde_json::to_string_pretty(&pq).unwrap_or_default();
                outsy_node::state::write_atomic(&pq_out, text.as_bytes(), false)
                    .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
                println!(
                    "ml-dsa request {} (hand it over with the CSR)",
                    pq_out.display()
                );
            }
        }
        Cmd::Identity(IdentityCmd::Install {
            chain,
            bundle,
            fingerprint,
        }) => {
            let store = Store::new(&paths.state);
            let b: outsy_trust::TrustBundle =
                serde_json::from_str(&std::fs::read_to_string(&bundle).unwrap_or_else(|e| {
                    fail(Code::NotFound, &format!("{}: {e}", bundle.display()))
                }))
                .unwrap_or_else(|e| fail(Code::Invalid, &format!("bundle: {e}")));
            if let Some(f) = fingerprint {
                if f != b.fingerprint() {
                    fail(Code::AuthFailed, &format!("bundle fingerprint {} does not match the one you were given; do not trust this bundle", b.fingerprint()));
                }
            } else {
                eprintln!("note: no --fingerprint given; the bundle is trusted as delivered (fingerprint {})", b.fingerprint());
            }
            let chain_pem = std::fs::read_to_string(&chain)
                .unwrap_or_else(|e| fail(Code::NotFound, &format!("{}: {e}", chain.display())));
            let key_pem = std::fs::read_to_string(paths.state.join("identity/pending.key.pem"))
                .or_else(|_| std::fs::read_to_string(paths.state.join("identity/key.pem")))
                .unwrap_or_else(|_| {
                    fail(
                        Code::NotFound,
                        "no pending key: run `outsy identity init` first",
                    )
                });
            let key = outsy_trust::DeviceKey::from_pem(&key_pem)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            let leaf = outsy_trust::pem_to_der(&chain_pem)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            let cid = outsy_trust::node_id_from_cert(&leaf)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            if cid != key.node_id() {
                fail(
                    Code::IdentityMismatch,
                    "the certificate was issued for a different key than this node's",
                );
            }
            store
                .save_trust(&b)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            store
                .save_identity(&key_pem, &chain_pem, &cid)
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            let _ = std::fs::remove_file(paths.state.join("identity/pending.key.pem"));
            println!("enrolled as {cid} in tenant {}", b.tenant);
        }
        Cmd::Sdk(SdkCmd::New { dir }) => match scaffold::create(&dir) {
            Ok(m) => {
                println!("{m}");
            }
            Err(e) => fail(Code::Invalid, &e),
        },
        Cmd::Init => ui::run_wizard(&a, &paths),
        Cmd::Ui => ui::run_dashboard(&paths, json),
        Cmd::Status { watch: true } => ui::run_dashboard(&paths, json),
        Cmd::Status { watch: false } => client::run(&paths, &Request::Status, json),
        Cmd::Discover { site, dns_sd } => {
            client::run(&paths, &Request::Discover { site, dns_sd }, json)
        }
        Cmd::Resolve { name, site, dns } => client::run(
            &paths,
            &Request::Resolve {
                site,
                name,
                via_dns: dns,
            },
            json,
        ),
        Cmd::Explain {
            target,
            site,
            probe,
        } => {
            let (service, site) = match site {
                Some(s) => (target, s),
                None => match target.split_once('.') {
                    Some((svc, s)) => (svc.to_string(), s.to_string()),
                    None => fail(Code::Invalid, "name the site: `outsy explain printer.workshop` or `outsy explain printer --site workshop`"),
                },
            };
            client::run(
                &paths,
                &Request::Explain {
                    site,
                    service,
                    probe,
                },
                json,
            )
        }
        Cmd::Doctor => client::run(&paths, &Request::Doctor, json),
        Cmd::Connectors => connectors::run(json),
        Cmd::Peers => client::run(&paths, &Request::Peers, json),
        Cmd::Counters => client::run(&paths, &Request::Counters, json),
        Cmd::Config(ConfigCmd::Check { file }) => {
            let f = file.unwrap_or(paths.config.clone());
            let text = std::fs::read_to_string(&f)
                .unwrap_or_else(|e| fail(Code::NotFound, &format!("{}: {e}", f.display())));
            match NodeConfig::from_toml(&text) {
                Err(e) => fail(Code::Invalid, &format!("{}: {e}", f.display())),
                Ok(c) => {
                    let issues = validate_config(&c);
                    if issues.is_empty() {
                        println!("{}: ok", f.display());
                    } else {
                        for i in issues {
                            println!("{i}");
                        }
                        std::process::exit(Code::Invalid.exit_code());
                    }
                }
            }
        }
        Cmd::State(StateCmd::Checkpoint { generation }) => {
            let store = Store::new(&paths.state);
            let b = store
                .trust()
                .unwrap_or_else(|e| fail(Code::NotFound, &e.to_string()));
            store
                .save_checkpoint(&outsy_node::state::Checkpoint {
                    tenant: b.tenant,
                    generation,
                })
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            println!("checkpoint: generation {generation}");
        }
        Cmd::State(StateCmd::MarkRestored) => {
            Store::new(&paths.state)
                .mark_restored()
                .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
            println!("marked restored: forwarding stays closed until a strictly newer signed policy is installed");
        }
    }
    let _ = Response::Ok {
        message: String::new(),
    };
}

fn parse_role(s: &str) -> Role {
    match s {
        "gateway" => Role::Gateway,
        "roaming" => Role::Roaming,
        o => fail(
            Code::Invalid,
            &format!("role '{o}': use gateway or roaming"),
        ),
    }
}

fn parse_proto(s: &str) -> Proto {
    match s {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        "icmp" => Proto::Icmp,
        o => fail(
            Code::Invalid,
            &format!("protocol '{o}': use tcp, udp or icmp"),
        ),
    }
}

fn parse_port(s: &str) -> PortRange {
    let bad = || fail(Code::Invalid, &format!("port '{s}': use N or N-M"));
    match s.split_once('-') {
        Some((a, b)) => PortRange {
            from: a.parse().unwrap_or_else(|_| bad()),
            to: b.parse().unwrap_or_else(|_| bad()),
        },
        None => {
            let p = s.parse().unwrap_or_else(|_| bad());
            PortRange { from: p, to: p }
        }
    }
}
