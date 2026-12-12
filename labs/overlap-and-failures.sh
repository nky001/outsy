#!/bin/bash
# Overlapping sites, two-way access, revocation, expiry and restore safety.
# Every case runs against real helper + daemon processes in network namespaces.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
. "$HERE/provision.sh"
mkdir -p "$LAB"; : >"$RESULTS"
trap 'topo_down' EXIT

alias_of() { outsy "$1" resolve "$2" --site "$3" 2>/dev/null | sed -n 's/.*-> \([0-9.]*\).*/\1/p'; }

fresh() { # fresh [lease]
  topo_up || exit 2
  provision_all "${1:-1h}" || { echo "provisioning failed"; exit 2; }
  start_fixture ${NSP}-lw workshop
  start_fixture ${NSP}-lh home
  for k in w h l; do start_node $k || exit 2; done
  wait_peer l gw-workshop 20 || echo "laptop never reached the workshop gateway" >&2
}

wait_fetch() { # wait_fetch <node> <host> <want> [secs]: retry until output has want
  local want=$3 t=${4:-15} out
  for _ in $(seq $((t * 2))); do
    out=$(fetch "$1" "$2" 2>&1); case $out in *"$want"*) echo "$out"; return 0;; esac; sleep 0.5
  done
  echo "$out"; return 1
}

echo "== overlap: same subnet, same hostname, same device address"
fresh
admin grant add --to group:operators --action discover --site home >/dev/null
admin grant add --to group:operators --action connect --site home --service printer --proto tcp --port 9100 >/dev/null
sign_and_deliver 1h
wait_peer l gw-home 20
AW=$(alias_of l printer workshop); AH=$(alias_of l printer home)
expect ovl-01-two-distinct-aliases "differ" bash -c "[ -n '$AW' ] && [ -n '$AH' ] && [ '$AW' != '$AH' ] && echo differ"
expect ovl-02-workshop-name-reaches-workshop-device "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop
expect ovl-03-home-name-reaches-home-device "FIXTURE=home" wait_fetch l "$AH" FIXTURE=home
expect ovl-04-discover-lists-both-sites "printer.home.outsy.internal" outsy l discover
expect ovl-05-explain-both-reachable "printer.home: reachable" outsy l explain printer.home --probe
expect ovl-06-explain-probe-by-gateway "endpoint" outsy l explain printer.workshop --probe

echo "== two-way: home LAN device reaches the workshop printer"
HW=$(alias_of l printer workshop)
out=$(nsx ${NSP}-lh python3 - "$HW" <<'PY' 2>&1
import socket, sys, time
for _ in range(20):
    try:
        s = socket.create_connection((sys.argv[1], 9100), timeout=3); s.settimeout(3)
        print(s.recv(200).decode().strip()); break
    except Exception as e:
        err = e; time.sleep(0.5)
else:
    print("ERR", err)
PY
)
case $out in *FIXTURE=workshop*) record two-01-home-lan-to-workshop pass "$out";; *) record two-01-home-lan-to-workshop fail "$out";; esac
# The home LAN has no grant to anything else: the laptop is not reachable and the workshop LAN is not exposed.
out=$(nsx ${NSP}-lh python3 -c "
import socket
try:
    socket.create_connection(('198.18.0.4', 9100), timeout=2); print('connected')
except Exception as e: print('blocked', type(e).__name__)" 2>&1)
case $out in blocked*) record two-02-home-lan-cannot-reach-laptop pass "$out";; *) record two-02-home-lan-cannot-reach-laptop fail "$out";; esac
expect two-03-gateway-counts-drops "drop" outsy h counters

echo "== revocation"
admin revoke laptop >/dev/null
admin policy sign --lease 1h --out "$LAB/policy.rev.json" >/dev/null
deliver "$LAB/policy.rev.json" w h
sleep 1
expect rev-01-flow-fails-after-revocation "ERR" fetch l "$AW"
expect_not rev-02-laptop-not-listed-as-peer "laptop" outsy w peers

echo "== policy expiry fails closed, fresh policy recovers"
fresh 1h
admin grant add --to group:operators --action discover --site workshop >/dev/null 2>&1
admin policy sign --lease 20s --out "$LAB/policy.short.json" >/dev/null
deliver "$LAB/policy.short.json" w h l
AW=$(alias_of l printer workshop)
expect exp-01-works-while-leased "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop
sleep 24
expect exp-02-flow-refused-after-expiry "ERR" fetch l "$AW"
expect exp-03-explain-names-expiry "policy_expired" outsy l explain printer.workshop
expect exp-04-dns-withdrawn "policy lease expired" outsy l resolve printer --site workshop
expect exp-05-status-fail-closed "fail-closed" outsy l status
admin policy sign --lease 1h --out "$LAB/policy.fresh.json" >/dev/null
deliver "$LAB/policy.fresh.json" w h l
AW=$(alias_of l printer workshop)
expect exp-06-recovers-with-fresh-policy "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 20

echo "== restore from an old backup must not resurrect old authority"
fresh 1h
BK="$LAB/backup-w"; rm -rf "$BK"
cp -a "$LAB/w/state" "$BK"
admin revoke laptop >/dev/null
admin policy sign --lease 1h --out "$LAB/policy.g2.json" >/dev/null
deliver "$LAB/policy.g2.json" w h
sleep 1
stop_node w
rm -rf "$LAB/w/state"; cp -a "$BK" "$LAB/w/state"; chown -R $DUID:$DUID "$LAB/w/state"
outsy w state mark-restored >/dev/null
start_node w >/dev/null 2>&1
rc=$?
if [ $rc -ne 0 ]; then record rst-01-restored-node-refuses-to-forward pass "daemon stayed closed: $(tail -1 "$LAB/w/daemon.log")"; else record rst-01-restored-node-refuses-to-forward fail "daemon started with restored state"; fi
expect rst-02-error-tells-operator "restored" bash -c "cat $LAB/w/daemon.log"
deliver "$LAB/policy.g2.json" w 2>/dev/null
start_node w >/dev/null 2>&1; rc=$?
if [ $rc -eq 0 ]; then record rst-03-newer-policy-reopens pass "up with generation 2"; else record rst-03-newer-policy-reopens fail "$(tail -2 "$LAB/w/daemon.log")"; fi

echo "== concurrent enrollment on one draft"
rm -rf "$LAB/admin2"
export OUTSY_ADMIN_DIR="$LAB/admin2"
"$BIN/outsy" network init >/dev/null
mkdir -p "$LAB/csr"
for i in 1 2 3 4 5 6 7 8; do
  OUTSY_STATE_DIR="$LAB/csr/s$i" "$BIN/outsy" identity init --csr-out "$LAB/csr/$i.csr" >/dev/null
done
PIDS=""
for i in 1 2 3 4 5 6 7 8; do
  "$BIN/outsy" node issue --csr "$LAB/csr/$i.csr" --name "dev$i" --out "$LAB/csr/$i.chain" 2>/dev/null &
  PIDS="$PIDS $!"
done
for p in $PIDS; do wait "$p"; done
N=$(python3 -c "import json;p=json.load(open('$LAB/admin2/draft.json'));print(len(p['nodes']), len({n['overlay_v4'] for n in p['nodes']}))")
expect enr-01-all-eight-enrolled-with-unique-addresses "8 8" echo "$N"
export OUTSY_ADMIN_DIR="$LAB/admin"

summary
