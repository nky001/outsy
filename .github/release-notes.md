## 0.5.0

- **Machines without passwords.** `outsy machine add pi user@host` takes a machine you can already reach over SSH. `ssh` asks for the password that once, and Outsy never sees it. Afterwards `outsy open`, `run`, `cp` and `forward` reach it from other networks with no password. It needs no root there: Outsy runs as your user and passes connections to the machine's own SSH server, which accepts a certificate only over loopback.
- **AI agents with their own identity.** `outsy agent add builder --on pi --for 7d` gives an agent its own key, only the machines you name, and an end date. It gets jobs, not a shell or port forwarding. `outsy agent stop` cuts it off. With `--confirm`, each command waits until you `outsy approve` it, and you sign exactly what will run.
- **Jobs that survive a dropped line.** `outsy run --json` returns the exit code and bounded output. The same `--job` name never runs twice, and `--check` asks before acting. `outsy mcp` offers the same operations as MCP tools.
- **Policies on trial.** `outsy policy publish --confirm 2m` tries the connections that work now, puts the change in force, tries them again, and keeps or drops it. With no verdict in time every node goes back on its own clock, even with the coordinator gone. Going back never returns access the change took away.
- **Paths you must keep.** `outsy guard add --always` refuses to sign a change that cuts them off.
- `outsy policy status` names the members that have not confirmed the held policy.
- **Faster pushes on large networks.** The coordinator now checks its policy once per change instead of once for every connected node. With 1,000 connections on a 2-core machine over loopback, a publish reached them all in 1.3 s instead of 4.6 s.
- New exit codes: 19 trial dropped, 20 trial undecided, 21 waiting for approval.

Upgrade the coordinator and every node before using `--confirm` or `guard add --always`: older versions cannot read a policy that uses them.

Machines and agents are new, work on Linux only, and have been tested over loopback, not yet across real networks. The policy `machine add` signs lasts 30 days unless one you already hold sets another length: renew it with an operator key or publish again. An agent that may run commands as an account can do whatever that account can, so give it its own.

## 0.4.0

- **Hybrid ECDSA and ML-DSA-65 device certificates.** On a hybrid network every certificate also carries an ML-DSA-65 key, vouched for by its issuer's ML-DSA key up to the root, and each TLS handshake is signed with both keys. Forging a device then needs a classical and a post-quantum break. A certificate with the second key must sign with both, so it cannot be stripped off. Members enrolled before move over at their next certificate check. `outsy network require-hybrid` makes every node refuse classical certificates and drop sessions that used one.
- **Keys bound to a TPM.** `--tpm` on `outsy join`, `outsy enroll` and `outsy identity init`, or `Member::join_tpm`, makes an ECDSA P-256 device key inside the TPM, and the key never leaves it. Renewal and every handshake are signed there, and a hybrid device's ML-DSA seed is sealed to the same TPM. `outsy tpm seal` binds a coordinator's operator, issuer and service keys to its TPM, and `outsy-control` and `outsy-relay` unseal them at start. A copy of either disk on another machine is refused with "made by another TPM". Outsy talks to `/dev/tpmrm0` itself, without tpm2-tss.
- **Automatic path choice in `outsyd`.** The daemon announces where it listens, answers the coordinator's requests to open its NAT, and dials configured and discovered addresses at once before falling back to the relay. A relayed session keeps looking for a direct path, every 20 seconds by default (`OUTSY_PATH_CHECK_SECS`), and moves to it. The new session is up before the old one drains, and open connections survive the move.
- **Signed checksums.** `SHA256SUMS.minisig2` signs the release's checksums with the maintainer's Minisign 2 (SLH-DSA) key, kept off GitHub. The key is in `packaging/minisign.pub`.
- **apt repository.** Each release is also a signed apt repository: add it once and `apt upgrade` keeps Outsy current. The commands are in the README.
- `outsy identity init --hybrid` writes the ML-DSA request beside the CSR; `outsy node issue` picks it up.
- `outsy status` shows which authentication each peer used. The classical profile is ECDSA P-384, not P-256 as it said before.

Upgrade the coordinator and every node before `require-hybrid`: older versions cannot read a policy that sets it.

## 0.3.0

- **Members outlive their invite.** A redeemed invite keeps its device a member for 7 days, and permanently once a policy lists it. Invites are now usable for 1 hour by default instead of 24.
- **Operator keys.** `outsy operator issue` delegates chosen powers to the coordinator so the root key can stay offline. `outsy operator revoke` withdraws them.
- **Pushed policy.** Nodes hold a stream to the coordinator, so joins and revocations arrive in seconds.
- **Join tokens.** `outsy invite create --token` and `outsy join`.
- **Coordinator addresses in the signed policy**, so it can move. Two coordinators can share one state directory.
- **Automatic path choice for applications**: direct, through both NATs, relayed, or TCP (`outsy-relay --tcp`).
- **`outsy_sdk::Member`**: `Node::open`, `serve` and `stream` by service name, joining, pushed policy, revocation, certificate renewal, events and metrics.
- **Hybrid Ed25519 and ML-DSA-65 signatures** for policies and operator certificates (`outsy network init --hybrid`, `outsy network add-pq`).
- **Admin socket** (`outsy server`), Prometheus metrics on coordinator and nodes, per-address limits and wrong-clock messages.
- **Sealed device keys** through systemd credentials.
- **Signed releases**: Sigstore attestations (`gh attestation verify`), and reproducible deb and rpm packaging.
- `outsy member list` and `outsy policy pull`.

Upgrade the coordinator and every node together. Older versions refuse policies that use the new fields.

## 0.2.0

Outsy can now be built into your own applications, with a transport for real-time use: remote screens, calls and control.

**New crates**

| Crate | What it does |
| --- | --- |
| `outsy-sdk` | Authorized streams and low-latency datagram flows without the system tunnel, file and clipboard transfer, a TCP fallback for networks that block UDP, automatic reconnect |
| `outsy-media` | Audio and video, keyboard, mouse and gamepad input that survives loss, screen tiles, a guard for clicks on content that changed, one screen to many viewers |
| `outsy-qos` | Scheduling by class with deadlines and queue control |

`outsy sdk new <name>` writes a starter project.

These APIs are new and may change. They have been tested on simulated links, not yet on real wide-area networks, and `outsy-media` carries encoded frames: it has no video codec of its own.

**Install the command line** with `npx outsy`, `pip install outsy` or `cargo install outsy`, or download a package below.

| File | Use it for |
| --- | --- |
| `outsy_*_amd64.deb`, `outsy_*_arm64.deb` | Debian 10 and Ubuntu 20.04 or newer, with services |
| `outsy-*.x86_64.rpm`, `outsy-*.aarch64.rpm` | Fedora and RHEL 8 or newer, with services |
| `outsy-*-x86_64.tar.gz`, `outsy-*-aarch64.tar.gz` | Any Linux with glibc 2.28 or newer |
| `outsy-*-x86_64-windows.zip` | The command line on Windows |
| `SHA256SUMS` | Checksums of every file |

Container images for Intel and ARM: `ghcr.io/nky001/outsy`, `outsy-node`, `outsy-helper`, `outsy-control` and `outsy-relay`.

Follow the [quick start](https://outsy.niti.life/quickstart/) to connect your first site. Outsy has not had an independent security audit.
