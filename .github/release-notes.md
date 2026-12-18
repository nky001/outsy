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
