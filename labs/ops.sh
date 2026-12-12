#!/bin/bash
# Operability on a clean scratch root: install, config validation, startup,
# upgrade, rollback, diagnostics, uninstall and restricted egress.
# Never touches the host's /etc: everything lives under $ROOT. Run as root on Linux.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
ROOT=${ROOT:-/tmp/outsy-ops/root}
LAB=${LAB:-/tmp/outsy-ops/lab}
TARGET=${TARGET:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/target/debug}
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
. "$HERE/provision.sh"
BIN=$ROOT/usr/local/bin
NS[o]=${NSP}-ops
export ROOT SKIP_SYSTEMD=1
mkdir -p "$LAB"; : >"$RESULTS"
inst() { bash "$REPO/packaging/install.sh" "$@"; }
cleanup() { stop_node o 2>/dev/null; ip netns del ${NSP}-ops 2>/dev/null; ip netns del ${NSP}-ops-fx 2>/dev/null; }
trap cleanup EXIT
rm -rf "$ROOT" "$LAB"; mkdir -p "$ROOT" "$LAB"; chmod 755 /tmp/outsy-ops "$ROOT" "$LAB"
for b in outsy outsyd outsy-helper; do [ -x "$TARGET/$b" ] || { echo "build first: $TARGET/$b missing"; exit 2; }; done
REL=$LAB/release; mkdir -p "$REL"; for b in outsy outsyd outsy-helper; do cp "$TARGET/$b" "$REL/$b"; done
(cd "$REL" && sha256sum outsy outsyd outsy-helper >SHA256SUMS)

echo "== install"
RELEASE_LABEL=0.1.0 expect ops-01-install-succeeds "installed 0.1.0" inst install "$REL"
expect ops-02-binaries-linked "/opt/outsy/current" bash -c "readlink $BIN/outsyd"
expect ops-03-units-written "outsy-helper" bash -c "ls $ROOT/etc/systemd/system"
expect ops-04-unit-sandboxed "NoNewPrivileges=yes" cat "$ROOT/etc/systemd/system/outsyd.service"
expect ops-05-template-config-left-for-operator "node.toml.new" ls "$ROOT/etc/outsy"
expect ops-06-template-validates-after-edit "ok" bash -c "sed 's/CHANGE-ME/ops-node/' $ROOT/etc/outsy/node.toml.new >$ROOT/etc/outsy/node.toml && $BIN/outsy config check --file $ROOT/etc/outsy/node.toml"
cp "$REL/outsy" "$REL/outsy.bak"; echo x >>"$REL/outsy"
expect ops-07-tampered-release-refused "checksum mismatch" inst install "$REL"
mv "$REL/outsy.bak" "$REL/outsy"

echo "== config validation messages"
printf "name='g'\nrole='gateway'\n" >"$LAB/bad1.toml"
expect ops-08-gateway-needs-listen "gateways must listen" "$BIN/outsy" config check --file "$LAB/bad1.toml"
expect_rc ops-09-invalid-exit-code 2 "$BIN/outsy" config check --file "$LAB/bad1.toml"
printf "name='g'\nrole='roaming'\nlisten_port=1\n" >"$LAB/bad2.toml"
expect ops-10-typo-rejected "listen_port" "$BIN/outsy" config check --file "$LAB/bad2.toml"
printf "name='g'\nrole='roaming'\n[net]\nmtu=9000\n" >"$LAB/bad3.toml"
OUTSY_CONFIG="$LAB/bad3.toml" expect ops-11-mtu-guidance "1280..1450" "$BIN/outsyd" check-config
OUTSY_CONFIG="$LAB/bad3.toml" expect ops-12-daemon-check-config-fails "invalid configuration" "$BIN/outsyd" check-config

echo "== startup under a scratch host"
ip netns add ${NSP}-ops; nsx ${NSP}-ops ip link set lo up
nsx ${NSP}-ops ip route add 203.0.113.0/24 dev lo 2>/dev/null
nsx ${NSP}-ops ip route add blackhole 203.0.114.0/24
nsx ${NSP}-ops nft add table inet foreign
nsx ${NSP}-ops nft add chain inet foreign c '{ type filter hook forward priority 0; policy accept; }'
before=$(nsx ${NSP}-ops ip route show | grep -v 'proto 201' | sort | md5sum)
before_nft=$(nsx ${NSP}-ops nft list table inet foreign | md5sum)
provision_policy && enroll o roaming ops-laptop && sign_and_deliver_o() { admin policy sign --lease 1h --out "$LAB/p.json" >/dev/null && outsy o policy install "$LAB/p.json" >/dev/null; } && sign_and_deliver_o
expect ops-13-state-written-by-cli "ops-laptop" bash -c "ls $LAB/o/state/identity >/dev/null && echo ops-laptop"
start_node o && record ops-14-daemon-and-helper-start pass "up" || record ops-14-daemon-and-helper-start fail "$(tail -3 "$LAB/o/daemon.log")"
expect ops-15-owned-objects-exist "outsy0" nsx ${NSP}-ops ip link show outsy0
expect ops-16-owned-table-exists "outsy" nsx ${NSP}-ops nft list tables
expect ops-17-status-reports "generation 1" outsy o status

echo "== diagnostics"
expect ops-18-doctor-helper-ok "[ok  ] helper" outsy o doctor
expect ops-19-doctor-nobody-to-dial-is-healthy "[ok  ] peers" outsy o doctor
expect_rc ops-20-doctor-healthy-exit-code 0 outsy o doctor
expect ops-21-json-versioned '"schema": 1' outsy o status --json

echo "== upgrade keeps state, rollback restores the old release"
stop_node o
polbefore=$(md5sum "$LAB/o/state/policy/current.json" "$LAB/o/state/identity/key.pem" | md5sum)
RELEASE_LABEL=0.1.1 expect ops-22-upgrade "installed 0.1.1 (previous: $ROOT/opt/outsy/releases/0.1.0)" inst install "$REL"
expect ops-23-current-is-new "0.1.1" readlink "$ROOT/opt/outsy/current"
polafter=$(md5sum "$LAB/o/state/policy/current.json" "$LAB/o/state/identity/key.pem" | md5sum)
[ "$polbefore" = "$polafter" ] && record ops-24-state-preserved-by-upgrade pass same || record ops-24-state-preserved-by-upgrade fail changed
start_node o && expect ops-25-new-release-serves "generation 1" outsy o status
expect ops-26-rollback "rolled back" inst rollback
expect ops-27-rollback-points-at-old "0.1.0" readlink "$ROOT/opt/outsy/current"
stop_node o
start_node o && expect ops-28-old-release-serves-same-state "generation 1" outsy o status

echo "== restricted egress"
expect ops-29-no-default-route "" bash -c "! nsx ${NSP}-ops ip route show default | grep -q ."
expect ops-30-node-ran-with-loopback-only "generation 1" outsy o status
rt=$(ldd "$BIN/outsyd" | awk '{print $1}' | sort | tr '\n' ' ')
case "$rt" in *libssl*|*libcrypto*|*libcurl*) record ops-31-runtime-deps-minimal fail "$rt";; *) record ops-31-runtime-deps-minimal pass "$rt";; esac
conns=$(nsx ${NSP}-ops python3 - <<'PY'
import re
n = 0
for f in ("/proc/net/tcp", "/proc/net/udp"):
    for l in open(f).read().splitlines()[1:]:
        p = l.split()
        if p[2] != "00000000:0000" and not p[2].startswith("0100007F"):
            n += 1
print(n)
PY
)
[ "$conns" = 0 ] && record ops-32-no-remote-sockets pass "0 remote sockets" || record ops-32-no-remote-sockets fail "$conns remote sockets"

echo "== uninstall leaves only what Outsy did not own"
stop_node o
expect ops-33-uninstall "kept" nsx ${NSP}-ops env ROOT="$ROOT" SKIP_SYSTEMD=1 TEARDOWN_JOURNAL="$LAB/o/helper/journal.json" bash "$REPO/packaging/install.sh" uninstall
expect_not ops-34-tun-removed "outsy0" nsx ${NSP}-ops ip -o link
expect_not ops-35-table-removed "inet outsy" nsx ${NSP}-ops nft list tables
expect_not ops-36-routes-removed "proto 201" nsx ${NSP}-ops ip route show
after=$(nsx ${NSP}-ops ip route show | sort | md5sum)
after_nft=$(nsx ${NSP}-ops nft list table inet foreign | md5sum)
[ "$before" = "$(nsx ${NSP}-ops ip route show | grep -v 'proto 201' | sort | md5sum)" ] && record ops-37-foreign-routes-preserved pass same || record ops-37-foreign-routes-preserved fail "routes changed"
[ "$before_nft" = "$after_nft" ] && record ops-38-foreign-firewall-preserved pass same || record ops-38-foreign-firewall-preserved fail changed
expect ops-39-binaries-gone "gone" bash -c "[ ! -e $BIN/outsyd ] && echo gone"
expect ops-40-state-kept-by-default "policy" ls "$ROOT/var/lib/outsy" "$LAB/o/state"
summary
