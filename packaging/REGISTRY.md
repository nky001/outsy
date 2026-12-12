[![Outsy: reach one device on another network, not the whole network](https://outsy.niti.life/assets/og.png)](https://outsy.niti.life)

Outsy connects people and sites to specific devices, such as one printer, camera or server, without joining the networks together. It works when both networks use the same addresses, and you run every part of it yourself.

Run `outsy` in a terminal for guided setup, or follow the [quick start](https://outsy.niti.life/quickstart/).

- Temporary access ends by itself, even when the server is offline.
- `outsy policy diff` shows who would gain or lose access before you sign.
- Guardrails stop an unsafe policy from being signed.
- `outsy explain` finds the check that failed and how to fix it.
- Every connection uses post-quantum hybrid key agreement (X25519MLKEM768).

Nodes run on Linux. The command line also runs on Windows. Machines that stay connected should use the [system packages](https://outsy.niti.life/#install), which include the services.

Made by [Nitish](https://niti.life). Licensed under MIT or Apache-2.0.
