#!/bin/bash
# Coordinator + relay lab: invite enrollment (incl. concurrent double-claim),
# relayed paths with strict key agreement, relay and coordinator outages,
# lease expiry and revocation through the coordinator.
# Real outsy-control, outsy-relay, outsyd and outsy-helper in network namespaces.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
. "$HERE/provision.sh"
mkdir -p "$LAB"; : >"$RESULTS"
rm -rf "$LAB"/d[1-4] "$LAB"/x[1-9] "$LAB"/x[1-9]r "$LAB"/ctl "$LAB"/rly "$LAB"/*.invite

CIP=10.77.0.5
# Relayed sessions look for a direct path this often.
export OUTSY_PATH_CHECK_SECS=2
CTL=$LAB/ctl
RLY=$LAB/rly

infra_down() {
  for f in "$LAB/control.pid" "$LAB/relay.pid"; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
  ip netns del os-c 2>/dev/null
  return 0
}
trap 'infra_down; topo_down' EXIT

infra_up() {
  ip netns add os-c; nsx os-c ip link set lo up
  ip link add u-c netns os-u type veth peer name eth0 netns os-c
  nsx os-u ip link set u-c master br0; nsx os-u ip link set u-c up
  nsx os-c ip addr add $CIP/24 dev eth0; nsx os-c ip link set eth0 up
}

wait_udp() { for _ in $(seq 100); do nsx os-c ss -Hlun "sport = :$1" | grep -q . && return 0; sleep 0.05; done; return 1; }
ctl_start() {
  export OUTSY_CERT_CHECK_SECS=2
  ( exec ip netns exec os-c "$BIN/outsy-control" --listen $CIP:7444 --state "$CTL" --cert "$CTL/chain.pem" --key "$CTL/key.pem" >"$LAB/control.log" 2>&1 ) &
  echo $! >"$LAB/control.pid"; wait_udp 7444
}
ctl_stop() { [ -f "$LAB/control.pid" ] && kill "$(cat "$LAB/control.pid")" 2>/dev/null; sleep 0.3; }
relay_start() {
  export OUTSY_CERT_CHECK_SECS=2
  ( exec ip netns exec os-c "$BIN/outsy-relay" --listen $CIP:7445 --trust "$RLY/trust.json" --cert "$RLY/chain.pem" --key "$RLY/key.pem" --policy "$CTL/current.json" >"$LAB/relay.log" 2>&1 ) &
  echo $! >"$LAB/relay.pid"; wait_udp 7445
}
relay_stop() { [ -f "$LAB/relay.pid" ] && kill "$(cat "$LAB/relay.pid")" 2>/dev/null; sleep 0.3; }

# Operator commands that must reach the coordinator run from the laptop's namespace.
publish() { nsx os-l env OUTSY_ADMIN_DIR="$LAB/admin" "$BIN/outsy" policy publish "$1" --control $CIP:7444; }
resign() { # resign <lease> : sign the draft and publish
  admin policy sign --lease "$1" --out "$LAB/policy.signed.json" >/dev/null && publish "$LAB/policy.signed.json" >/dev/null
}

block_direct() { nsx os-l nft -f - <<'EOF'
table inet blk {
  chain out {
    type filter hook output priority 0; policy accept;
    ip daddr { 10.77.0.2, 10.77.0.3 } drop
  }
}
EOF
}
unblock_direct() { nsx os-l nft delete table inet blk 2>/dev/null; return 0; }

cfg_node() { # cfg_node <node> <role> [relay-force]
  local k=$1 role=$2 force=${3:-false}
  EXTRA_CFG="[control]
addr = \"$CIP:7444\"
refresh_secs = 1
[relay]
addr = \"$CIP:7445\"
force = $force"
  write_config "$k" "$role"
  EXTRA_CFG=
}

restart_laptop() { stop_node l; cfg_node l roaming "${1:-false}"; start_node l; }

path_is() { wait_path "$1" "$2" "${3:-30}" && echo "$2"; }
peer_path() { outsy l peers 2>/dev/null | awk -v n="$1" '$1==n {print $3}'; }
wait_path() { # wait_path <peer> <want> [secs]
  local t=${3:-30}
  for _ in $(seq $((t * 2))); do [ "$(peer_path "$1")" = "$2" ] && return 0; sleep 0.5; done
  return 1
}
explain_path() { outsy l explain printer.workshop | grep -E "FAIL|path"; }
status_after() { # status_after <secs>: poll status until a coordinator note shows (connect timeout is 5s)
  local out
  for _ in $(seq $(( $1 * 4 ))); do out=$(outsy l status); case $out in *"coordinator unreachable"*) echo "$out"; return 0;; esac; sleep 0.25; done
  echo "$out"; return 1
}
alias_of() { outsy "$1" resolve "$2" --site "$3" 2>/dev/null | sed -n 's/.*-> \([0-9.]*\).*/\1/p'; }
wait_fetch() { # wait_fetch <node> <host> <want> [secs]
  local want=$3 t=${4:-15} out
  for _ in $(seq $((t * 2))); do
    out=$(fetch "$1" "$2" 2>&1); case $out in *"$want"*) echo "$out"; return 0;; esac; sleep 0.5
  done
  echo "$out"; return 1
}
no_fetch() { # no_fetch <node> <host> [secs]: must keep failing
  local out
  for _ in $(seq $(( ${3:-6} * 2 ))); do out=$(fetch "$1" "$2" 2>&1); case $out in FIXTURE*) echo "$out"; return 1;; esac; sleep 0.5; done
  echo "ERR (refused for the whole window)"; return 0
}

# Revocation takes effect when the gateway learns the new policy: the flow must
# end within the window and then stay ended.
revoked_within() { # revoked_within <node> <host> <secs>
  local out end=$((SECONDS + $3))
  while [ $SECONDS -lt $end ]; do
    out=$(fetch "$1" "$2" 2>&1); case $out in FIXTURE*) sleep 0.5;; *) no_fetch "$1" "$2" 5; return $?;; esac
  done
  echo "still reachable after $3s: $out"; return 1
}
gone_within() { # gone_within <node> <peer-name> <secs>
  local end=$((SECONDS + $3))
  while [ $SECONDS -lt $end ]; do outsy "$1" peers | grep -q "^$2 " || { echo "no session with $2"; return 0; }; sleep 0.5; done
  echo "session with $2 still up"; return 1
}

echo "== provisioning"
topo_up || exit 2
infra_up
provision_policy || { echo "policy failed"; exit 2; }
# Gateways enroll offline (CSR); the laptop enrolls through the coordinator with an invite.
cfg_node w gateway; cfg_node h gateway
enroll w gateway gw-workshop workshop || exit 2
enroll h gateway gw-home home || exit 2
cfg_node w gateway; cfg_node h gateway
provision_grants || exit 2
admin invite create --name laptop --role roaming --group operators --out "$LAB/laptop.invite" 2>/dev/null || exit 2
admin policy sign --lease 1h --out "$LAB/policy.signed.json" >/dev/null || exit 2
mkdir -p "$CTL" "$RLY"
admin network export-control --out "$CTL" >/dev/null || exit 2
admin service issue --name control.outsy.internal --out "$CTL" >/dev/null || exit 2
admin service issue --name relay.outsy.internal --out "$RLY" >/dev/null || exit 2
ctl_start; relay_start
FP=$(admin_fingerprint)
start_fixture os-lw workshop; start_fixture os-lh home
deliver "$LAB/policy.signed.json" w h
expect cc-01-publish-to-coordinator "stored" publish "$LAB/policy.signed.json"

echo "== invite enrollment"
mkdir -p "$LAB/l/state" "$LAB/l/run"
expect cc-02-enroll-with-invite "enrolled as n-" outsy l enroll --invite-stdin --control $CIP:7444 --bundle "$LAB/admin/trust.json" --fingerprint "$FP" <"$LAB/laptop.invite"
expect_rc cc-03-reuse-after-enroll-refused 17 bash -c "OUTSY_STATE_DIR=$LAB/x1 OUTSY_RUN_DIR=$LAB/x1r ip netns exec os-l $BIN/outsy enroll --invite-stdin --control $CIP:7444 --bundle $LAB/admin/trust.json <$LAB/laptop.invite"
expect_rc cc-04-wrong-fingerprint-refused 17 bash -c "OUTSY_STATE_DIR=$LAB/x2 ip netns exec os-l $BIN/outsy enroll --invite-stdin --control $CIP:7444 --bundle $LAB/admin/trust.json --fingerprint 0000-0000 <$LAB/laptop.invite"
expect cc-05-secret-not-accepted-in-argv "pipe the invite secret" bash -c "$BIN/outsy enroll --control $CIP:7444 --bundle $LAB/admin/trust.json 2>&1"

# Two devices race for one invite: exactly one may win.
admin invite create --name dup1 --role roaming --out "$LAB/dup.invite" 2>/dev/null
admin invite create --name expiring --role roaming --valid-for 1s --out "$LAB/exp.invite" 2>/dev/null
resign 1h
for d in d1 d2 d3 d4; do mkdir -p "$LAB/$d"; done
PIDS=""
for d in d1 d2 d3 d4; do
  ( OUTSY_STATE_DIR="$LAB/$d/state" ip netns exec os-l "$BIN/outsy" enroll --invite-stdin --control $CIP:7444 --bundle "$LAB/admin/trust.json" <"$LAB/dup.invite" >"$LAB/$d/out" 2>&1; echo $? >"$LAB/$d/rc" ) &
  PIDS="$PIDS $!"
done
for p in $PIDS; do wait "$p"; done
WON=$(grep -l "enrolled as" "$LAB"/d[1-4]/out 2>/dev/null | wc -l)
expect cc-06-double-claim-exactly-one-winner "winners=1" echo "winners=$WON"
expect cc-07-losers-told-why "already redeemed" bash -c "cat $LAB/d[1-4]/out"
sleep 2
expect cc-08-expired-invite-refused "expired" bash -c "OUTSY_STATE_DIR=$LAB/x3 ip netns exec os-l $BIN/outsy enroll --invite-stdin --control $CIP:7444 --bundle $LAB/admin/trust.json <$LAB/exp.invite 2>&1"

echo "== enrolled laptop reaches the workshop printer (gateways learn it from the coordinator)"
cfg_node l roaming
for k in w h l; do start_node $k || exit 2; done
wait_peer l gw-workshop 25
AW=$(alias_of l printer workshop)
expect cc-09-flow-via-coordinator-enrolled-node "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 20
expect cc-10-direct-path "direct" peer_path gw-workshop

echo "== relay fallback when the direct path is blocked"
stop_node l; block_direct; cfg_node l roaming false; start_node l
expect rly-01-falls-back-to-relay "relay" path_is gw-workshop relay 40
AW=$(alias_of l printer workshop)
expect rly-02-flow-through-relay "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 20
expect rly-03-strict-hybrid-on-relayed-path "X25519MLKEM768" outsy l status
expect_not rly-04-no-classical-handshake-anywhere "(0 hybrid" outsy l status
expect rly-05-relay-saw-allocations "allocation" bash -c "cat $LAB/relay.log"

echo "== relay outage"
relay_stop
expect rly-06-flow-fails-while-relay-down "refused" no_fetch l "$AW" 8
expect rly-07-explain-names-path "path" explain_path
relay_start
expect rly-08-recovers-when-relay-returns "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 60

echo "== a relayed session moves to the direct path once it opens"
# A TCP connection opened over the relay, still in use after the move: it
# sends its upload only once the path has changed.
rm -f "$LAB/moved"
nsx os-l python3 - "$AW" "$LAB/moved" >"$LAB/held.out" 2>&1 <<'PY' &
import os, socket, sys, time
s = socket.create_connection((sys.argv[1], 9100), timeout=5)
s.settimeout(15)
print(s.recv(200).decode().strip(), flush=True)
for _ in range(150):
    if os.path.exists(sys.argv[2]):
        break
    time.sleep(0.1)
s.sendall(b"x" * 200000)
print(s.recv(200).decode().strip(), flush=True)
PY
HELD=$!
sleep 1
unblock_direct
expect rly-mv-01-moves-to-direct-without-a-restart "direct" path_is gw-workshop direct 15
touch "$LAB/moved"
wait $HELD
expect rly-mv-02-connection-open-across-the-move "GOT 200000" cat "$LAB/held.out"
expect rly-mv-03-move-is-logged "moved from the relay to a direct path" cat "$LAB/l/daemon.log"
expect rly-mv-04-new-flows-after-the-move "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 10

echo "== forced relay with a healthy direct path"
unblock_direct
restart_laptop true
expect rly-09-forced-relay-ignores-direct "relay" path_is gw-workshop relay 40
AW=$(alias_of l printer workshop)
expect rly-10-forced-flow "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 20
restart_laptop false
wait_path gw-workshop direct 40
expect rly-11-back-to-direct "direct" peer_path gw-workshop

echo "== coordinator outage and lease expiry"
resign 30s
sleep 3
ctl_stop
expect cc-11-keeps-working-without-coordinator "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 5
expect cc-12-status-reports-outage "coordinator unreachable" status_after 15
sleep 30
expect cc-13-fails-closed-at-expiry "refused" no_fetch l "$AW" 4
expect cc-14-explain-says-expired "policy_expired" outsy l explain printer.workshop
ctl_start
resign 1h
expect cc-15-recovers-after-coordinator-returns "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 60

echo "== certificate renewal while running"
# A threshold above the 90-day lifetime makes the daemon renew at its next check.
old_chain=$(sha256sum "$LAB/l/state/identity/chain.pem")
stop_node l
export OUTSY_RENEW_BEFORE_DAYS=91 OUTSY_IDENTITY_CHECK_SECS=2
start_node l
export -n OUTSY_RENEW_BEFORE_DAYS OUTSY_IDENTITY_CHECK_SECS
renewed() {
  for _ in $(seq 40); do grep -q "now using the new device certificate" "$LAB/l/daemon.log" && { echo renewed; return 0; }; sleep 0.5; done
  grep -i certificate "$LAB/l/daemon.log" | tail -3; return 1
}
expect cc-19-daemon-renews-its-certificate "renewed" renewed
expect cc-20-renewed-chain-is-stored "changed" bash -c "[ \"$old_chain\" != \"\$(sha256sum $LAB/l/state/identity/chain.pem)\" ] && echo changed"
expect cc-21-flow-works-with-renewed-certificate "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 30
expect cc-22-doctor-reports-certificate-lifetime "device certificate expires in" outsy l doctor

echo "== root key encrypted at rest"
rm -rf "$LAB/admin-enc"; cp -r "$LAB/admin" "$LAB/admin-enc"
enc() { OUTSY_ADMIN_DIR="$LAB/admin-enc" "$BIN/outsy" "$@" 2>&1; }
expect cc-23-encrypt-tenant "now encrypted" env OUTSY_PASSPHRASE=correct-horse-battery OUTSY_ADMIN_DIR="$LAB/admin-enc" "$BIN/outsy" network encrypt
expect cc-24-no-plaintext-key-left "sealed" bash -c "grep -q 'PRIVATE KEY' $LAB/admin-enc/tenant.json || echo sealed"
expect cc-25-refused-without-passphrase "OUTSY_PASSPHRASE" enc network fingerprint
expect cc-26-refused-with-wrong-passphrase "wrong passphrase" env OUTSY_PASSPHRASE=not-the-one OUTSY_ADMIN_DIR="$LAB/admin-enc" "$BIN/outsy" network fingerprint
expect cc-27-works-with-passphrase "-" env OUTSY_PASSPHRASE=correct-horse-battery OUTSY_ADMIN_DIR="$LAB/admin-enc" "$BIN/outsy" network fingerprint

echo "== relay ignores addresses no member announced"
nsx os-u ip addr add 10.77.0.66/24 dev br0 2>/dev/null
relay_sockets() { nsx os-c ss -Huan | wc -l; }
PORT=$(sed 's/\x1b\[[0-9;]*m//g' "$LAB/relay.log" | grep -a "allocation" | grep -o 'port=[0-9]*' | tail -1 | cut -d= -f2)
before=$(relay_sockets)
SENT=$(nsx os-u python3 - "$CIP" "$PORT" <<'PY'
import socket, sys
held = []
for _ in range(40):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.77.0.66", 0))
    s.sendto(b"\xc0" + b"x" * 60, (sys.argv[1], int(sys.argv[2])))
    held.append(s)
print(len(held))
PY
)
sleep 1
# The packets must really have left for a live port, or the case proves nothing.
expect rly-12-stranger-gets-no-relay-socket "sent 40, sockets $before" echo "sent ${SENT:-0}, sockets $(relay_sockets)"

echo "== services pick up a replaced certificate"
reloaded() { for _ in $(seq 30); do grep -aq "$2" "$1" && { echo reloaded; return 0; }; sleep 0.5; done; tail -3 "$1"; return 1; }
admin service issue --name control.outsy.internal --out "$CTL" >/dev/null 2>&1
expect cc-28-coordinator-reloads-certificate "reloaded" reloaded "$LAB/control.log" "coordinator certificate reloaded"
admin service issue --name relay.outsy.internal --out "$RLY" >/dev/null 2>&1
expect rly-13-relay-reloads-certificate "reloaded" reloaded "$LAB/relay.log" "relay certificate reloaded"
expect cc-29-coordinator-serves-with-new-certificate "stored" publish "$LAB/policy.signed.json"

echo "== certificate renewal without the coordinator"
H_CSR="$LAB/h/state/identity/node.csr"
h_old=$(sha256sum "$LAB/h/state/identity/chain.pem")
expect cc-30-operator-reissues-for-the-same-key "renewed" admin node issue --csr "$H_CSR" --name gw-home --role gateway --site home --out "$LAB/h-new.pem"
expect cc-31-installs-over-existing-identity "enrolled as" outsy h identity install --chain "$LAB/h-new.pem" --bundle "$LAB/admin/trust.json"
expect cc-32-gateway-chain-replaced "changed" bash -c "[ \"$h_old\" != \"\$(sha256sum $LAB/h/state/identity/chain.pem)\" ] && echo changed"

echo "== revocation through the coordinator"
LID=$(outsy l status | sed -n 's/^node .*(\(n-[0-9a-f]*\),.*/\1/p')
admin revoke "$LID" >/dev/null
resign 1h
expect cc-16-revoked-node-loses-access "refused" revoked_within l "$AW" 20
expect cc-17-coordinator-refuses-revoked-node "coordinator unreachable" status_after 15
expect cc-18-gateway-drops-revoked-session "no session with laptop" gone_within w laptop 20

summary
