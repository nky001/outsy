<a href="https://outsy.niti.life">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/hero-dark.svg">
    <img src=".github/assets/hero-light.svg" alt="Outsy: reach one device on another network, not the whole network. Two buildings share the address 192.168.1.50, and each name opens the right door.">
  </picture>
</a>

Outsy connects people and sites to specific devices, such as one printer, camera or server, without joining the networks together. It works when both networks use the same addresses, and you run every part of it yourself.

**[Try the live demo](https://outsy.niti.life)** &nbsp;|&nbsp; **[Quick start](https://outsy.niti.life/quickstart/)** &nbsp;|&nbsp; **[Download](https://github.com/nky001/outsy/releases/latest)**

[![CI](https://github.com/nky001/outsy/actions/workflows/ci.yml/badge.svg)](https://github.com/nky001/outsy/actions/workflows/ci.yml)

## See it work

<img src=".github/assets/terminal.svg" alt="A two-hour grant is added, the change is previewed, and a guardrail stops an unsafe policy from being signed.">

| | |
| --- | --- |
| **Access that ends by itself** | `--for 2h` stops on every node at the deadline, even with the server offline. Open connections are cut. |
| **Machines without passwords** | Add a machine once; after that `outsy open pi` just works, under the same rules and revocation. |
| **Agents with their own limits** | An AI agent gets its own key, named machines and an end date, and can be made to wait for your approval. |
| **A preview before you sign** | `outsy policy diff` says who would gain or lose access, in plain words. |
| **Guardrails** | State what must never be possible. A policy that allows it cannot be signed. |
| **Same addresses, no renumbering** | `printer.home` and `printer.workshop` can both be `192.168.1.50`. |
| **Answers instead of guesswork** | `outsy explain printer.home` finds the check that failed and how to fix it. |
| **Post-quantum key agreement** | X25519MLKEM768 on every connection, with no fallback to classical only. |

## Install

```sh
npx outsy                 # npm, Linux and Windows
pip install outsy         # PyPI, Linux and Windows
cargo install outsy       # from source, Rust 1.89 or newer
```

Machines that stay connected need the services too, so use a system package. On Debian and Ubuntu, add the apt repository, and `apt upgrade` keeps it current:

```sh
curl -fsSL https://outsy.niti.life/outsy-archive.gpg | sudo tee /usr/share/keyrings/outsy.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/outsy.gpg] https://github.com/nky001/outsy/releases/latest/download/ ./" | sudo tee /etc/apt/sources.list.d/outsy.list
sudo apt update && sudo apt install outsy
```

The repository is signed with key `CDB1 368A CA7C 8AEC 7D24 4128 4C9B 9148 86F2 17DF` ([packaging/outsy-archive.asc](packaging/outsy-archive.asc)). On Fedora and RHEL, install the package from the [latest release](https://github.com/nky001/outsy/releases/latest): `sudo dnf install ./outsy-0.5.0-1.x86_64.rpm`.

<details>
<summary><b>Containers</b></summary>

Images for Intel and ARM are published to GitHub Packages:

| Image | Purpose |
| --- | --- |
| `ghcr.io/nky001/outsy` | Command line |
| `ghcr.io/nky001/outsy-node` | Node, without privileges |
| `ghcr.io/nky001/outsy-helper` | Applies routes and firewall rules for the node |
| `ghcr.io/nky001/outsy-control` | Coordinator |
| `ghcr.io/nky001/outsy-relay` | Relay |

Start from the Compose files in [packaging/container/example](packaging/container/example).
</details>

Then run `outsy` in a terminal. It asks what you want to do and guides you through it. The [quick start](https://outsy.niti.life/quickstart/) covers the same steps as commands.

## How it fits together

```mermaid
flowchart LR
  you["Your machine<br/>writes and signs the rules"] -. signed rules .-> control["Coordinator"]
  control -. signed rules .-> laptop["Laptop"]
  control -. signed rules .-> gateway["Home gateway"]
  laptop == encrypted end to end ==> gateway
  laptop --> relay["Relay, when a direct<br/>path is not possible"] --> gateway
  gateway --> printer["Printer"]
```

The signing key never leaves your machine. The coordinator only hands out rules you signed, the relay carries traffic it cannot read, and both ends check every packet.

<details>
<summary><b>What happens when something goes wrong?</b></summary>

| Situation | What Outsy does |
| --- | --- |
| A laptop is stolen | `outsy revoke laptop`, then sign and publish. A later rollback never lets it back in. |
| The coordinator goes down | Nodes keep working until their policy lease ends, 24 hours by default, then stop forwarding. |
| The relay is compromised | It holds no keys to the traffic passing through it. |
| An agent runs wild | `outsy agent stop <name>` ends its connections. Its access also expires by itself. |
| A change cuts something off | Publish it with `--confirm`: unless the connections that worked still work, nodes go back by themselves. |
| A rule change was a mistake | `outsy policy history`, then `outsy policy rollback <generation>`. |
| Someone moves the system clock | Temporary access still ends on time. |
</details>

<details>
<summary><b>Everyday commands</b></summary>

| Task | Command |
| --- | --- |
| Watch a node live | `outsy status --watch` |
| Give a contractor two hours | `outsy grant add --to group:contractors --action connect --site home --service printer --for 2h` |
| Review who can reach what | `outsy policy access` |
| Use a machine without passwords | `outsy machine add pi user@host --control <server>:7444`, then `outsy open pi` |
| Let an agent work on it | `outsy agent add builder --on pi --for 7d` |
| Apply changes, going back if they cut something off | `outsy policy publish --confirm 2m --control <server>:7444` |
| Apply changes without a trial | `outsy policy sign --out policy.signed.json`, then `outsy policy publish policy.signed.json --control <server>:7444` |
| Check an installation | `outsy doctor` |

Every command accepts `--json`, and exit codes are stable.
</details>

<details>
<summary><b>Your machines, for you and your agents</b></summary>

You need a network (`outsy network init`) and a coordinator (`outsy-control`). Then, once for each machine you can already reach over SSH:

```sh
outsy machine add pi pi@192.168.1.20 --control coordinator.example:7444
```

`ssh` asks for the password that one time, and Outsy never sees it. The machine needs no root: Outsy runs there as your user and passes connections to its SSH server. Afterwards:

```sh
outsy open pi                          # a shell
outsy run pi -- systemctl status app   # one command
outsy cp notes.txt pi:/tmp/            # a copy
outsy forward pi:8080                  # its web page, on your own localhost
outsy machine list                     # what is up, and what you may do there
```

An AI agent is a member with its own key:

```sh
outsy agent add builder --on pi --for 7d
OUTSY_HOME=~/.local/share/outsy/agents/builder outsy run pi --json -- make test
outsy agent stop builder
```

Its certificate names the machines and accounts it was given, ends on its date, and allows no shell and no port forwarding, only jobs.

- **Jobs survive a dropped line.** The same `--job <name>` never runs twice; ask for it again to get the result.
- **Output is bounded.** Long output keeps its start and end (`--limit`) and says it was cut.
- **Ask first.** `--check` says whether a command would be allowed and would need approval, without running it.
- **Approval.** With `agent add --confirm`, nothing runs until you `outsy approve pi <job>`. You see the command as the machine holds it, and sign exactly that.
- **Stable exit codes.** The command's own; 21 waiting for approval; 10 refused; 14 unreachable.
- **MCP.** `outsy mcp` offers the same as tools: list machines, check access, run a command, get a job.

The policy `machine add` signs lasts 30 days, or as long as the one you already hold. When it ends, your machines stop answering through Outsy (their own SSH is untouched). Let the coordinator renew it with an operator key that has the `lease` scope (see below), or sign and publish again before then.

`machine add` and the `agent` commands sign and publish your draft policy, including other changes waiting in it. They refuse while a policy trial is open or after one was dropped.

What this does not do: an agent that may run commands as an account can do whatever that account can, including leaving things behind, so give it an account of its own. Stopping an agent ends its connections, not programs it already started. An agent running under your own login can read your keys, so run it under another login or on another machine. Linux only for now.
</details>

<details>
<summary><b>Changing the network without locking yourself out</b></summary>

```sh
outsy guard add --always group:admins --site home --service ssh
outsy policy publish --confirm 2m --control server.example:7444
```

Before anything is published, the devices named try their connections, and only those that work now are counted. The policy is then in force on trial. The devices try again: if every counted connection still works, the command signs `keep`. If one fails, or a device does not answer, it signs `drop`. With no verdict in time, every node goes back on its own clock, even with the coordinator gone.

Going back never returns access the change took away. A node on the fallback allows only what both the old and the new policy allow: a removed rule, group or device stays removed. Only where things are (addresses, sites, services, the coordinator's address) returns to how it was. Because a mistake in a rule cannot be undone this way, it is caught before signing: a change that takes a `--always` path away, or one this machine's own connections rely on, is refused unless you name it with `--lose site/service`.

The command never prompts, so a script or an AI agent can run it. Exit code 0 is kept, 19 is dropped, 20 means it still needs `outsy policy keep` or `drop`, and `--json` prints the outcome. `outsy policy status` shows a trial in progress.
</details>

<details>
<summary><b>Adding devices while the signing key stays offline</b></summary>

Delegate a few powers to the coordinator once, and keep `tenant.json` off the server:

```sh
outsy operator issue --scope members,lease --valid-for 365d --out operator.json
outsy-control ... --operator operator.json --admin-socket /run/outsy/control.sock
```

On the server, `outsy server invite --name tablet` and `outsy server revoke tablet` now work, the lease renews itself, and every node hears within seconds. Without `members` or `grants` in its scopes the operator key cannot touch them, and it can never change address ranges, sites, services or other operators. `outsy operator revoke <id>` withdraws it.

Before you sign with the root key again, run `outsy policy pull --from <coordinator state>/current.json` so devices that joined meanwhile stay in your draft. The coordinator refuses a policy that would silently drop them.

One-step joining: `outsy invite create --name kiosk --token --control server.example:7444` prints a token, and `outsy join` on the new device reads it from a prompt or stdin.

Moving the coordinator: `outsy control set-addresses new.example:7444 old.example:7444`, then sign and publish. Nodes follow the signed list.
</details>

<details>
<summary><b>Applications: finding each other through NAT</b></summary>

An application built on `outsy-sdk` opens its state directory and connects by name:

```rust
let member = Node::open(state_dir).await?;          // or Member::open with a MemberConfig
member.serve("echo", |request| async move { /* request.peer, request.incoming */ });
let stream = member.stream("desk", "echo").await?;  // connects as needed
```

`connect` tries the peer's own addresses, then both NATs at once with the coordinator introducing them, then `outsy-relay`, then TCP through the relay when UDP is dropped. `route` says which one worked, `session.connection().rtt()` how far away it is, and `member.metrics()` returns Prometheus text. Name the relay in `MemberConfig::relay`, and start it with `--tcp 0.0.0.0:443` for the TCP path. `labs/nat.sh` runs each case between two NATs.
</details>

<details>
<summary><b>Running two coordinators</b></summary>

Start two `outsy-control` processes with the same `--state` directory and certificate, and list both addresses (`outsy control set-addresses`, or `--control` twice on a join token). An invite is redeemed once between them, each follows what the other writes, and members move to the one that is left. The directory has to be a shared filesystem with working file locks; nothing replicates it for you.
</details>

<details>
<summary><b>Hybrid signatures and sealed keys</b></summary>

`outsy network init --hybrid` adds an ML-DSA-65 key beside Ed25519: policies and operator certificates then need both signatures, and a node that has seen the second key never goes back to one. An existing network moves over with `outsy network add-pq`, then sign and publish; leave the coordinator's `trust.json` as it is, and it takes the new key from that policy.

Device certificates on a hybrid network carry an ML-DSA-65 key as well, and every handshake is signed with both keys. After `add-pq`, run `outsy network export-control` again and copy only `issuer.json` to the coordinator, then reissue its certificate with `outsy service issue`. Members get the second key at their next certificate check. Once `outsy status` shows every peer as hybrid, `outsy network require-hybrid` (then sign and publish) makes nodes refuse classical certificates. The handshake uses a signature scheme from the range TLS keeps for private use, so only Outsy talks to Outsy this way.

`outsy join --tpm` (also `outsy enroll --tpm`, `outsy identity init --tpm`, `Member::join_tpm`) makes the device key inside the TPM, by default `/dev/tpmrm0`, and the key never leaves it. The key file holds only what the TPM wrapped with its own storage key. The ML-DSA seed is sealed to the same TPM, so a copy of the disk is useless on another machine. On a coordinator, `outsy tpm seal operator.json` (and the same for `issuer.json` and the service key) seals the file in place, and `outsy-control` unseals it when it starts. `OUTSY_TPM` names another device, such as a socket like `unix:/run/swtpm/sock`. Outsy talks to the TPM itself, with no TPM library to install.

Without a TPM, the device key can be sealed with `systemd-creds` and passed to the service as the `outsy-device-key` credential; [outsyd.service](packaging/systemd/outsyd.service) shows the two lines. The same works for `operator.json` with `LoadCredentialEncrypted=`.

Release files carry a Sigstore attestation: `gh attestation verify outsy_0.5.0_amd64.deb --repo nky001/outsy`. `SHA256SUMS` is also signed with the maintainer's Minisign 2 key (SLH-DSA, a post-quantum signature), which is kept off GitHub. Check it with minisign 2.0 or later, or with `pipx run minisign2`, then check the files against it:

```sh
minisign -V -m SHA256SUMS -x SHA256SUMS.minisig2 -P U0ztcKr1AoZzj62eCGzfXGwmPmirEeKDzICwcftAyR3Zh2SEqsOfzVeB
sha256sum -c --ignore-missing SHA256SUMS
```

The key is also in [packaging/minisign.pub](packaging/minisign.pub).
</details>

<details>
<summary><b>How fast is it?</b></summary>

Four TCP streams for six seconds between isolated networks on one laptop. This compares the two tunnels; it does not predict your hardware.

| Path | Outsy | Kernel WireGuard |
| --- | --- | --- |
| Local network | 117 to 143 Mbit/s | 303 Mbit/s |
| 50 ms away | 158 to 207 Mbit/s | 214 Mbit/s |
| 50 ms away, losing packets | 28 Mbit/s | 23 Mbit/s |
</details>

## Know before you rely on it

- A redeemed invite makes a device a member for 7 days. It stays one after that only once a policy lists it: the coordinator does so itself with an operator key, or you run `outsy policy pull` and sign.
- Upgrade every node before using operator keys, coordinator address lists or `outsy policy pull`. Older versions refuse policies that carry them.
- A trial tests only TCP services, from member devices, and needs the coordinator. It does not test what LAN devices behind a gateway can reach. Every member must run a version with trials: one publish is refused otherwise. While a trial is open, or after one is dropped, an operator key can revoke but not add.
- A join token holds the invite secret and the root it trusts. Send it the way you would send a password.
- In `outsyd`, automatic path choice: the daemon tries configured addresses and those the coordinator knows (it asks the peer to open its NAT) all at once, then the relay. A session on the relay moves to a direct path once one answers, and open connections stay up across the move. `outsy-sdk` sessions stay on the path they started on. A NAT that changes ports for every destination always needs the relay.
- `outsy-relay --tcp` accepts any TCP connection and passes it to the member it names. Members still authenticate each other end to end.
- Two coordinators share one directory. Metrics endpoints have no authentication, so keep them on loopback. The request limits were tested against a flood from one address, not a distributed one.
- A TPM device key stays inside the TPM, but an operator or issuer key sealed with `outsy tpm seal` is decrypted into memory while the coordinator runs; TPMs cannot sign with Ed25519 or ML-DSA. The owner hierarchy must have no password, and TPM keys have been tested against swtpm, not yet against hardware chips. A key sealed with `systemd-creds` is likewise decrypted into memory.
- Nodes run on Linux. On Windows you get the command line, or a node inside WSL2. There are no macOS or phone apps.
- Hybrid signatures cover policies, operator certificates, device certificates and the handshake. Service certificates issued before `add-pq` stay classical until you reissue them. Beside a software key the ML-DSA seed is a plain file (0600); beside a TPM key it is sealed to the TPM.
- The Rust API may change before 1.0. minisign before 2.0, including the one Ubuntu 24.04 packages, cannot check the release signature; use the Sigstore attestation there.
- There has been no independent security audit. Report problems as described in [SECURITY.md](SECURITY.md).

## Develop

```sh
cargo test --workspace
cargo build --workspace && sudo labs/acceptance.sh --skip-cargo   # real daemons in isolated networks, about 12 minutes
packaging/release.sh                                              # every release file, into dist/
```

| Path | Contents |
| --- | --- |
| [apps](apps) | Command line, node daemon, privileged helper, coordinator, relay |
| [crates](crates) | Policy, trust, transport, packet engine, host networking, discovery |
| [labs](labs) | End-to-end tests and benchmarks |
| [packaging](packaging) | Packages, containers, release scripts |
| [site](site) | [outsy.niti.life](https://outsy.niti.life) |

---

Made by [Nitish](https://niti.life), [hello@niti.life](mailto:hello@niti.life). Licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
