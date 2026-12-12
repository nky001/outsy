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

Machines that stay connected need the services too, so use a system package from the [latest release](https://github.com/nky001/outsy/releases/latest):

```sh
sudo apt install ./outsy_0.1.0_amd64.deb          # Debian, Ubuntu
sudo dnf install ./outsy-0.1.0-1.x86_64.rpm       # Fedora, RHEL
```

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
| Apply changes | `outsy policy sign --out policy.signed.json`, then `outsy policy publish policy.signed.json --control <server>:7444` |
| Check an installation | `outsy doctor` |

Every command accepts `--json`, and exit codes are stable.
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

- Nodes run on Linux. On Windows you get the command line, or a node inside WSL2. There are no macOS or phone apps.
- Device certificates and signatures still use classical algorithms. Only key agreement is post-quantum.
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
