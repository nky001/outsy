#!/bin/bash
# Policies on trial, with real daemons: a good change is kept, a lock-out is
# refused before signing, a wrong service address goes back by itself, and each
# way of cutting a trial short ends with every node inside what it allows: no
# coordinator, no command line, a node away, a host that cannot apply it, a
# coordinator stopped and a node restarted.
# Real outsy-control, outsyd and outsy-helper in network namespaces.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
. "$HERE/provision.sh"
mkdir -p "$LAB"; : >"$RESULTS"
rm -rf "$LAB/ctl"

CIP=10.77.0.5
ROOT=$(cd "$HERE/.." && pwd)
FAULT_TARGET=${FAULT_TARGET:-${CARGO_TARGET_DIR:-$ROOT/target}/fault}
CTL=$LAB/ctl

infra_down() {
  [ -f "$LAB/control.pid" ] && kill "$(cat "$LAB/control.pid")" 2>/dev/null
  ip netns del ${NSP}-c 2>/dev/null
  return 0
}
trap 'infra_down; topo_down' EXIT

infra_up() {
  ip netns add ${NSP}-c; nsx ${NSP}-c ip link set lo up
  ip link add u-c netns ${NSP}-u type veth peer name eth0 netns ${NSP}-c
  nsx ${NSP}-u ip link set u-c master br0; nsx ${NSP}-u ip link set u-c up
  nsx ${NSP}-c ip addr add $CIP/24 dev eth0
  nsx ${NSP}-c ip link set eth0 up
}
ctl_start() {
  ( exec ip netns exec ${NSP}-c "$BIN/outsy-control" --listen 0.0.0.0:7444 \
      --state "$CTL" --cert "$CTL/chain.pem" --key "$CTL/key.pem" >>"$LAB/control.log" 2>&1 ) &
  echo $! >"$LAB/control.pid"
  for _ in $(seq 100); do nsx ${NSP}-c ss -Hlun "sport = :7444" | grep -q . && return 0; sleep 0.05; done
  return 1
}
ctl_stop() { [ -f "$LAB/control.pid" ] && kill "$(cat "$LAB/control.pid")" 2>/dev/null; sleep 0.3; }

# The operator works on the laptop, so its own connections must survive.
on_laptop() { nodeenv l "$BIN/outsy" "$@"; }
trial() { on_laptop policy publish --confirm "$1" --control $CIP:7444 "${@:2}"; }

# set_printer <addr>: the workshop printer's address in the draft.
set_printer() {
  python3 - "$LAB/admin/draft.json" "$1" <<'PY'
import json, sys
path, addr = sys.argv[1:3]
p = json.load(open(path))
site = next(s["id"] for s in p["sites"] if s["name"] == "workshop")
next(s for s in p["services"] if s["site"] == site)["addr"] = addr
json.dump(p, open(path, "w"), indent=2)
PY
}

status_json() { on_laptop --json policy status --control $CIP:7444; }
unconfirmed() { status_json | python3 -c 'import json,sys; print(",".join(json.load(sys.stdin)["unconfirmed"]))'; }
confirmed_by() { # confirmed_by <wanted list>: wait for status to name exactly these
  local out
  for _ in $(seq 60); do
    out=$(unconfirmed 2>&1)
    [ "$out" = "$1" ] && { echo "ok"; return 0; }
    sleep 0.5
  done
  echo "unconfirmed: $out"; return 1
}

# The gateway's helper again, built to fail one step of the next plan it applies.
helper_with_fault() { # helper_with_fault <node> <step>
  local k=$1
  (cd "$ROOT" && CARGO_TARGET_DIR="$FAULT_TARGET" cargo build -q -p outsy-helper --features fault-injection) || return 1
  mkdir -p "$LAB/bin-fault"; install -m 755 "$FAULT_TARGET/debug/outsy-helper" "$LAB/bin-fault/outsy-helper"
  kill "$(cat "$LAB/$k/helper.pid")" 2>/dev/null; sleep 0.5; rm -f "$LAB/$k/run/helper.sock"
  ( exec ip netns exec "${NS[$k]}" env OUTSY_FAULT="$2" OUTSY_STATE_DIR="$LAB/$k/state" OUTSY_RUN_DIR="$LAB/$k/run" OUTSY_CONFIG="$LAB/$k/node.toml" \
      "$LAB/bin-fault/outsy-helper" serve --socket "$LAB/$k/run/helper.sock" --journal "$LAB/$k/helper/journal.json" --allow-uid $DUID \
      >"$LAB/$k/helper.log" 2>&1 ) &
  echo $! >"$LAB/$k/helper.pid"
  for _ in $(seq 50); do [ -S "$LAB/$k/run/helper.sock" ] && return 0; sleep 0.1; done
  return 1
}

reaches_printer() { # reaches_printer <secs>
  local out
  for _ in $(seq $(($1 * 2))); do
    out=$(fetch l $PRINTER 2>&1)
    case $out in *FIXTURE=workshop*) echo "$out"; return 0;; esac
    sleep 0.5
  done
  echo "$out"; return 1
}

topo_up || exit 2
infra_up || exit 2
EXTRA_CFG="[control]
addr = \"$CIP:7444\"
refresh_secs = 600"
provision_policy && provision_nodes && provision_grants || exit 2
EXTRA_CFG=
admin network export-control --out "$CTL" >/dev/null || exit 2
admin service issue --name control.outsy.internal --out "$CTL" >/dev/null || exit 2
ctl_start || exit 2
sign_and_deliver 1h || exit 2
on_laptop policy publish "$LAB/policy.signed.json" --control $CIP:7444 >/dev/null || exit 2
start_fixture ${NSP}-lw workshop
for k in w h l; do start_node $k || exit 2; done
wait_peer l gw-workshop 20
PRINTER=$(outsy l resolve printer --site workshop 2>/dev/null | sed -n 's/.*-> \([0-9.]*\).*/\1/p')
[ -n "$PRINTER" ] || { echo "the laptop has no address for the printer"; exit 2; }
expect cf-starts-reachable "FIXTURE=workshop" reaches_printer 20
admin guard add --always group:operators --site workshop --service printer >/dev/null || exit 2
sleep 3 # every node has to be watching before a trial is accepted

echo "== a change that breaks nothing is kept"
admin grant add --to group:operators --action discover --site home >/dev/null
expect_rc cf-good-change-kept 0 trial 60s
expect cf-reachable-after-keep "FIXTURE=workshop" reaches_printer 10

echo "== a rule that would lock someone out is not published"
cp "$LAB/admin/draft.json" "$LAB/good.json"
python3 - "$LAB/admin/draft.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
p["grants"] = [g for g in p["grants"] if g["action"] != "connect"]
json.dump(p, open(sys.argv[1], "w"), indent=2)
PY
expect_rc cf-lockout-refused 2 trial 60s
cp "$LAB/good.json" "$LAB/admin/draft.json"

echo "== a wrong service address is found by trying, and dropped"
set_printer 192.168.51.99
expect_rc cf-wrong-address-dropped 19 trial 60s
expect cf-reachable-after-drop "FIXTURE=workshop" reaches_printer 15

echo "== no coordinator to publish to: nothing changes"
expect_not cf-no-coordinator-refused "on trial" on_laptop policy publish --confirm 45s --control $CIP:7999
expect cf-no-coordinator-unchanged "FIXTURE=workshop" reaches_printer 10

echo "== the command line is gone, a node is away, and the trial is kept by hand"
cp "$LAB/good.json" "$LAB/admin/draft.json"
stop_node h
expect_rc cf-manual-publish 20 trial 60s --manual
expect_rc cf-kept-by-hand 0 on_laptop policy keep --control $CIP:7444
expect cf-status-names-the-missing "ok" confirmed_by gw-home
start_node h || exit 2
expect cf-late-node-confirms "ok" confirmed_by ""

echo "== a node that gets the trial after its deadline goes straight back"
set_printer 192.168.51.97
stop_node h
expect_rc cf-away-undecided 20 trial 30s --manual
sleep 35
start_node h || exit 2
expect cf-late-after-deadline-confirms "ok" confirmed_by ""
expect cf-reachable-after-late "FIXTURE=workshop" reaches_printer 15

echo "== a gateway that cannot apply the change drops it"
cp "$LAB/good.json" "$LAB/admin/draft.json"
admin grant add --to group:operators --action discover --site home >/dev/null
helper_with_fault w firewall || exit 2
expect_rc cf-gateway-cannot-apply-dropped 19 trial 60s
expect cf-reachable-after-refusal "FIXTURE=workshop" reaches_printer 20
stop_node w; start_node w || exit 2
wait_peer l gw-workshop 30

echo "== nobody decides and the coordinator is gone"
set_printer 192.168.51.98
expect_rc cf-manual-undecided 20 trial 45s --manual
sleep 5
expect_not cf-wrong-address-in-force "FIXTURE=" fetch l $PRINTER
ctl_stop
sleep 45
expect cf-falls-back-alone "FIXTURE=workshop" reaches_printer 15
stop_node l; start_node l || exit 2
wait_peer l gw-workshop 30
expect cf-stays-back-after-restart "FIXTURE=workshop" reaches_printer 20

summary
