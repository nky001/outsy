#!/bin/bash
# Membership lab: invites that outlive their expiry, an operator key on the
# coordinator with the root offline, pushed policy and revocation, the admin
# socket, join tokens and a coordinator that moves address.
# Real outsy-control, outsyd and outsy-helper in network namespaces.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
. "$HERE/provision.sh"
mkdir -p "$LAB"; : >"$RESULTS"
rm -rf "$LAB"/j[1-3] "$LAB"/desk "$LAB"/phone "$LAB"/ctl "$LAB"/*.invite "$LAB"/*.token "$LAB"/operator.json "$LAB"/cred "$LAB"/tv "$LAB"/phone2.log

CIP=10.77.0.5
CIP2=10.77.0.6
CTL=$LAB/ctl
SOCK=$CTL/control.sock

infra_down() {
  [ -f "$LAB/control.pid" ] && kill "$(cat "$LAB/control.pid")" 2>/dev/null
  ip netns del os-c 2>/dev/null
  return 0
}
trap 'infra_down; topo_down' EXIT

infra_up() {
  ip netns add os-c; nsx os-c ip link set lo up
  ip link add u-c netns os-u type veth peer name eth0 netns os-c
  nsx os-u ip link set u-c master br0; nsx os-u ip link set u-c up
  nsx os-c ip addr add $CIP/24 dev eth0; nsx os-c ip addr add $CIP2/24 dev eth0
  nsx os-c ip link set eth0 up
}

wait_udp() { for _ in $(seq 100); do nsx os-c ss -Hlun "sport = :$1" | grep -q . && return 0; sleep 0.05; done; return 1; }
ctl_start() { # ctl_start [extra args]
  ( exec ip netns exec os-c env OUTSY_MAINTAIN_SECS=2 "$BIN/outsy-control" --listen 0.0.0.0:7444 \
      --state "$CTL" --cert "$CTL/chain.pem" --key "$CTL/key.pem" --admin-socket "$SOCK" \
      --metrics 127.0.0.1:9464 "$@" >>"$LAB/control.log" 2>&1 ) &
  echo $! >"$LAB/control.pid"; wait_udp 7444
}
ctl_stop() { [ -f "$LAB/control.pid" ] && kill "$(cat "$LAB/control.pid")" 2>/dev/null; sleep 0.3; }

publish() { nsx os-l env OUTSY_ADMIN_DIR="$LAB/admin" "$BIN/outsy" policy publish "$1" --control $CIP:7444; }
resign() { admin policy sign --lease "$1" --out "$LAB/policy.signed.json" >/dev/null && publish "$LAB/policy.signed.json" >/dev/null; }
server() { admin server --socket "$SOCK" "$@"; }
server_generation() { server status | sed -n 's/^policy *generation \([0-9]*\).*/\1/p'; }
node_generation() { outsy "$1" status 2>/dev/null | grep -o 'generation [0-9]*' | head -1 | awk '{print $2}'; }

# A long timer on purpose: whatever arrives quickly was pushed.
cfg_node() {
  EXTRA_NET='metrics = "127.0.0.1:9465"'
  EXTRA_CFG="[control]
addr = \"$CIP:7444\"
refresh_secs = 600"
  write_config "$1" "$2"
  EXTRA_CFG=
  EXTRA_NET=
}

join_with() { # join_with <dir> <token-file>
  mkdir -p "$LAB/$1"
  nsx os-l env OUTSY_STATE_DIR="$LAB/$1/state" OUTSY_CONFIG="$LAB/$1/node.toml" "$BIN/outsy" join --name "$1" <"$2" 2>&1
}

watching_within() { # watching_within <count> <secs>
  for _ in $(seq $(( $2 * 4 ))); do
    server status | grep -q "($1 watching)" && { echo "$1 watching"; return 0; }; sleep 0.25
  done
  server status; return 1
}
wait_fetch() {
  local want=$3 t=${4:-15} out
  for _ in $(seq $((t * 2))); do
    out=$(fetch "$1" "$2" 2>&1); case $out in *"$want"*) echo "$out"; return 0;; esac; sleep 0.5
  done
  echo "$out"; return 1
}
gone_within() { # gone_within <node> <peer-name> <secs>
  local end=$(( $(date +%s%N) + $3 * 1000000000 ))
  while [ "$(date +%s%N)" -lt "$end" ]; do outsy "$1" peers | grep -q "^$2 " || { echo "no session with $2"; return 0; }; sleep 0.2; done
  echo "session with $2 still up"; return 1
}
generation_within() { # generation_within <node> <secs>: the node holds what the server holds
  local end=$(( $(date +%s%N) + $2 * 1000000000 )) want
  while [ "$(date +%s%N)" -lt "$end" ]; do
    want=$(server_generation)
    [ -n "$want" ] && [ "$(node_generation "$1")" = "$want" ] && { echo "in step"; return 0; }
    sleep 0.2
  done
  echo "node at $(node_generation "$1"), server at $(server_generation)"; return 1
}
alias_of() { outsy "$1" resolve "$2" --site "$3" 2>/dev/null | sed -n 's/.*-> \([0-9.]*\).*/\1/p'; }

echo "== provisioning"
topo_up || exit 2
infra_up
provision_policy || { echo "policy failed"; exit 2; }
cfg_node w gateway; cfg_node h gateway
enroll w gateway gw-workshop workshop || exit 2
enroll h gateway gw-home home || exit 2
cfg_node w gateway; cfg_node h gateway
provision_grants || exit 2
admin invite create --name laptop --group operators --valid-for 5s --out "$LAB/laptop.invite" 2>/dev/null || exit 2
admin policy sign --lease 1h --out "$LAB/policy.signed.json" >/dev/null || exit 2
mkdir -p "$CTL"
admin network export-control --out "$CTL" >/dev/null || exit 2
admin service issue --name control.outsy.internal --out "$CTL" >/dev/null || exit 2
ctl_start
FP=$(admin_fingerprint)
start_fixture os-lw workshop
deliver "$LAB/policy.signed.json" w h
publish "$LAB/policy.signed.json" >/dev/null || exit 2

echo "== an invite that expires leaves its device a member"
mkdir -p "$LAB/l/state" "$LAB/l/run"
expect mem-01-redeemed-in-time "enrolled as n-" outsy l enroll --invite-stdin --control $CIP:7444 --bundle "$LAB/admin/trust.json" --fingerprint "$FP" <"$LAB/laptop.invite"
sleep 7
ctl_stop; ctl_start
cfg_node l roaming
for k in w h l; do start_node $k || exit 2; done
wait_peer l gw-workshop 25
AW=$(alias_of l printer workshop)
expect mem-02-member-after-invite-expiry-and-restarts "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 20
expect mem-03-listed-as-unsigned "unsigned" admin member list --from "$CTL/current.json"
expect mem-04-second-redemption-refused "already redeemed" bash -c "OUTSY_STATE_DIR=$LAB/j3/state ip netns exec os-l $BIN/outsy enroll --invite-stdin --control $CIP:7444 --bundle $LAB/admin/trust.json <$LAB/laptop.invite 2>&1"

echo "== the member moves into the signed list"
expect mem-06-pull-adopts-the-member "draft updated" admin policy pull --from "$CTL/current.json"
resign 1h
expect mem-07-listed-as-member "laptop" admin member list

echo "== operator key on the server, root offline"
expect op-01-operator-issued "written to" admin operator issue --scope members,lease --valid-for 30d --out "$LAB/operator.json"
ctl_stop; ctl_start --operator "$LAB/operator.json"
expect_not op-02-admin-status "operator none" server status
expect psh-00-nodes-reconnect-after-restart "3 watching" watching_within 3 15
expect op-03-other-user-cannot-connect "Permission denied" setpriv --reuid=65534 --regid=65534 --clear-groups "$BIN/outsy" server --socket "$SOCK" status
expect op-04-metrics "outsy_members" nsx os-c python3 -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:9464/metrics",timeout=3).read().decode())'
admin policy pull --from "$CTL/current.json" >/dev/null
server invite --name tablet --group operators >"$LAB/tablet.invite" 2>/dev/null
mkdir -p "$LAB/j1"
expect op-05-server-invite-redeemed "enrolled as n-" bash -c "OUTSY_STATE_DIR=$LAB/j1/state ip netns exec os-l $BIN/outsy enroll --invite-stdin --control $CIP:7444 --bundle $LAB/admin/trust.json <$LAB/tablet.invite 2>&1"
expect op-06-new-member-reaches-gateways-within-2s "in step" generation_within w 2
expect op-07-new-member-is-listed "tablet" admin member list --from "$CTL/current.json"
expect_not op-08-nothing-left-unsigned "unsigned" admin member list --from "$CTL/current.json"
expect op-09-claim-visible-on-socket "n-" server claims
admin policy sign --lease 1h --out "$LAB/stale.json" >/dev/null
expect mem-05-stale-root-policy-refused "would drop members" publish "$LAB/stale.json"

echo "== join token"
admin policy pull --from "$CTL/current.json" >/dev/null
admin invite create --name kiosk --token --control $CIP:7444 --app desk=7 --out "$LAB/kiosk.token" 2>/dev/null
resign 1h
python3 - "$LAB/kiosk.token" "$LAB/bad.token" <<'PY'
import sys
t = open(sys.argv[1]).read().strip()
at = len(t) // 2
open(sys.argv[2], "w").write(t[:at] + ("B" if t[at] == "A" else "A") + t[at + 1:] + "\n")
PY
expect tok-01-changed-token-refused-locally "damaged" join_with j2 "$LAB/bad.token"
expect tok-02-one-step-join "enrolled as n-" join_with j2 "$LAB/kiosk.token"
expect tok-03-config-written "control.outsy.internal" cat "$LAB/j2/node.toml"

expect op-13-node-metrics "outsy_peers_online" nsx os-w python3 -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:9465/metrics",timeout=3).read().decode())'

echo "== an application on the library alone"
EX=$(dirname "$TARGET")/debug/examples/member
install -m 755 "$EX" "$BIN/member" 2>/dev/null
admin policy pull --from "$CTL/current.json" >/dev/null
admin invite create --name desk --token --control $CIP:7444 --out "$LAB/desk.token" 2>/dev/null
admin invite create --name phone --token --control $CIP:7444 --out "$LAB/phone.token" 2>/dev/null
resign 1h
expect sdk-01-join "joined as n-" nsx os-w "$BIN/member" join "$LAB/desk" <"$LAB/desk.token"
expect sdk-02-join "joined as n-" nsx os-l "$BIN/member" join "$LAB/phone" <"$LAB/phone.token"
# The key now comes from the service manager's credential store, not the state directory.
mkdir -p "$LAB/cred"; mv "$LAB/desk/identity/key.pem" "$LAB/cred/outsy-device-key"
( exec ip netns exec os-w env CREDENTIALS_DIRECTORY="$LAB/cred" RENEW_BEFORE_DAYS=365 CHECK_SECS=2 "$BIN/member" listen "$LAB/desk" 10.77.0.2:7450 >"$LAB/desk.log" 2>&1 ) &
DESK=$!
said() { for _ in $(seq $(( $3 * 5 ))); do grep -q -- "$2" "$1" && { grep -- "$2" "$1" | head -1; return 0; }; sleep 0.2; done; cat "$1"; return 1; }
said "$LAB/desk.log" listening 10 >/dev/null
# Until the policy naming the phone arrives, the desk rightly turns it away.
said "$LAB/desk.log" 'added=\["phone"\]' 10 >/dev/null
( exec ip netns exec os-l "$BIN/member" connect "$LAB/phone" desk >"$LAB/phone.log" 2>&1 ) &
PHONE=$!
expect sdk-03-connect-by-name "connected to desk via Direct" said "$LAB/phone.log" "connected to desk" 10
expect sdk-04-renews-by-itself "identity renewed" said "$LAB/desk.log" "identity renewed" 30
sleep 2
expect_not key-01-credential-key-stays-off-disk "key.pem" ls "$LAB/desk/identity"
expect_not sdk-05-renewal-keeps-the-session "session closed" cat "$LAB/phone.log"
( exec ip netns exec os-l "$BIN/member" connect "$LAB/phone" desk >"$LAB/phone2.log" 2>&1 ) &
PHONE2=$!
said "$LAB/phone2.log" "peer certificate" 20 >/dev/null
certificate() { sed -n 's/^peer certificate //p' "$1"; }
expect cert-01-new-connections-see-the-renewed-certificate "changed" bash -c \
  "a=$(certificate "$LAB/phone.log"); b=$(certificate "$LAB/phone2.log"); [ -n \"\$a\" ] && [ -n \"\$b\" ] && [ \$a != \$b ] && echo changed \$a \$b"
server revoke phone >/dev/null
expect sdk-06-revocation-closes-the-session-within-2s "session closed" said "$LAB/desk.log" "session closed" 2
expect sdk-07-event-names-the-removed "phone" said "$LAB/desk.log" "removed=" 2
kill $DESK $PHONE $PHONE2 2>/dev/null
( exec ip netns exec os-w env CREDENTIALS_DIRECTORY="$LAB/cred" "$BIN/member" serve "$LAB/desk" >"$LAB/serve.log" 2>&1 ) &
SERVE=$!
said "$LAB/serve.log" serving 10 >/dev/null
admin policy pull --from "$CTL/current.json" >/dev/null
admin invite create --name tv --token --control $CIP:7444 --out "$LAB/tv.token" 2>/dev/null
resign 1h
# A claim must reach an admin client within 100 ms of being accepted.
( exec python3 -u - "$SOCK" >"$LAB/watch.log" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall(b'{"req":"watch_claims"}\n')
for line in s.makefile():
    print(time.time(), line.strip(), flush=True)
PY
) &
WATCH=$!
sleep 1
nsx os-l "$BIN/member" join "$LAB/tv" <"$LAB/tv.token" >"$LAB/tv.log" 2>&1
sleep 1
kill $WATCH 2>/dev/null
claim_delay() {
  python3 - "$LAB/watch.log" "$LAB/control.log" "$(sed -n 's/^joined as //p' "$LAB/tv.log")" <<'PY'
import datetime, re, sys
watch, log, node = sys.argv[1:]
seen = next(float(l.split()[0]) for l in open(watch) if node in l)
for l in open(log):
    l = re.sub(r"\x1b\[[0-9;]*m", "", l)
    if "invite redeemed" in l and node in l:
        at = datetime.datetime.fromisoformat(l.split()[0].replace("Z", "+00:00")).timestamp()
ms = (seen - at) * 1000
print(("within 100 ms" if ms < 100 else "too slow") + f": {ms:.1f} ms")
PY
}
expect adm-01-claim-reaches-the-admin-client "within 100 ms" claim_delay
sleep 2
expect api-01-serve-and-call-by-service "tv said hello" timeout 40 ip netns exec os-l "$BIN/member" call "$LAB/tv" desk hello
kill $SERVE 2>/dev/null

echo "== revocation is pushed and cuts the session"
expect psh-01-session-before "gw-workshop" outsy l peers
server revoke laptop >/dev/null
expect psh-02-gateway-drops-revoked-within-2s "no session with laptop" gone_within w laptop 2
expect psh-03-access-gone "ERR" fetch l "$AW"

echo "== the operator renews the lease on its own"
admin policy pull --from "$CTL/current.json" >/dev/null
resign 60s
G1=$(server_generation)
sleep 45
expect op-10-lease-renewed-without-root "renewed" bash -c "[ $(server_generation) -gt $G1 ] && echo renewed"
expect op-11-nodes-follow-the-renewal "in step" generation_within w 3

echo "== the coordinator moves to a new address"
admin policy pull --from "$CTL/current.json" >/dev/null
admin control set-addresses $CIP2:7444 $CIP:7444 >/dev/null
resign 1h
expect adr-01-nodes-learn-the-list "in step" generation_within w 3
nsx os-c nft -f - <<EOF
table inet moved {
  chain in {
    type filter hook input priority 0; policy accept;
    ip daddr $CIP udp dport 7444 drop
  }
}
EOF
sleep 20
server invite --name after-move >/dev/null 2>&1
expect adr-02-nodes-follow-the-new-address "in step" generation_within w 40

echo "== a revoked operator"
OID=$(python3 -c 'import json,sys;print(json.loads(bytes.fromhex(json.load(open(sys.argv[1]))["cert"]["payload"]))["id"])' "$LAB/operator.json")
nsx os-c nft delete table inet moved
admin policy pull --from "$CTL/current.json" >/dev/null
admin operator revoke "$OID" >/dev/null
resign 1h
expect op-12-revoked-operator-cannot-sign "was revoked" server invite --name too-late

summary
