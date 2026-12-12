//! Worked examples appended to `--help` of each command.

use clap::Command;

const TOP: &str = "\
Quick start:
  outsy                          guided setup (in a terminal)
  outsy network init             create a tenant (root CA + policy key) on the operator machine
  outsy site create workshop --endpoint 203.0.113.5:7443
  outsy status --watch           live dashboard on a node

Exit codes: 0 ok, 2 invalid, 3 not found, 10 access denied, 11 service absent,
12 policy expired/stale, 13 route, 14 path/control, 15 endpoint, 16 dns, 17 identity, 18 unsupported.";

const TABLE: &[(&[&str], &str)] = &[
    (&["network", "init"], "Example:\n  outsy network init --dns-suffix outsy.internal"),
    (&["site", "create"], "Example:\n  outsy site create workshop --endpoint 203.0.113.5:7443"),
    (&["site", "export"], "Example:\n  outsy site export workshop --cidr 192.168.51.0/24 --interface eth1\n\nOverlapping subnets are fine: every export gets its own alias block."),
    (&["service", "add"], "Example:\n  outsy service add workshop printer --addr 192.168.51.50 --port 9100 --dns-sd _pdl-datastream._tcp"),
    (&["node", "issue"], "Example:\n  outsy identity init            (on the device)\n  outsy node issue --csr node.csr --name laptop --group operators --out chain.pem"),
    (&["guard", "add"], "Examples:\n  outsy guard add --never group:contractors --site home\n  outsy guard add --never site-lan:guest --site workshop --service camera"),
    (&["policy", "rollback"], "Example:\n  outsy policy history\n  outsy policy rollback 12\n  outsy policy sign"),
    (&["grant", "add"], "Examples:\n  outsy grant add --to group:contractors --action connect --site workshop --service printer --for 2h\n  outsy grant add --to group:operators --action discover --site workshop\n  outsy grant add --to group:operators --action connect --site workshop --service printer --proto tcp --port 9100\n  outsy grant add --to site-lan:home --action connect --site workshop --service printer"),
    (&["policy", "sign"], "Example:\n  outsy policy sign --lease 24h --out policy.signed.json"),
    (&["policy", "install"], "Example:\n  outsy policy install policy.signed.json"),
    (&["identity", "init"], "Example:\n  outsy identity init            prints the node id and writes a CSR"),
    (&["identity", "install"], "Example:\n  outsy identity install --chain chain.pem --bundle trust.json --fingerprint 4eb6431d-6df31360-524049c4-2c53e7e1"),
    (&["status"], "Examples:\n  outsy status\n  outsy status --watch           live dashboard (q quits, e explains a service)\n  outsy status --json"),
    (&["discover"], "Example:\n  outsy discover --site workshop"),
    (&["resolve"], "Example:\n  outsy resolve printer --site workshop --dns"),
    (&["explain"], "Examples:\n  outsy explain printer.home\n  outsy explain printer --site workshop --probe\n\nThe first failing check is the cause; `fix:` says what to do about it."),
    (&["doctor"], "Example:\n  outsy doctor                   exits 18 if any check fails"),
    (&["revoke"], "Example:\n  outsy revoke laptop && outsy policy sign && outsy policy install policy.signed.json"),
];

pub fn augment(cmd: Command) -> Command {
    let mut cmd = cmd.after_help(TOP);
    for (path, text) in TABLE {
        cmd = patch(cmd, path, text);
    }
    cmd
}

fn patch(cmd: Command, path: &[&str], text: &'static str) -> Command {
    match path {
        [] => cmd.after_help(text),
        [first, rest @ ..] => {
            if cmd.find_subcommand(first).is_none() {
                return cmd;
            }
            let first = first.to_string();
            cmd.mut_subcommand(first, |c| patch(c, rest, text))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_paths_are_ignored_and_present_ones_patched() {
        let c = Command::new("outsy")
            .subcommand(Command::new("status"))
            .subcommand(Command::new("policy").subcommand(Command::new("sign")));
        let c = augment(c);
        let help = c
            .find_subcommand("status")
            .and_then(|s| s.get_after_help())
            .map(|h| h.to_string())
            .unwrap_or_default();
        assert!(help.contains("--watch"));
        let sign = c
            .find_subcommand("policy")
            .and_then(|p| p.find_subcommand("sign"))
            .and_then(|s| s.get_after_help())
            .map(|h| h.to_string())
            .unwrap_or_default();
        assert!(sign.contains("--lease 24h"));
    }
}
