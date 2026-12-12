#!/bin/bash
# Product test: an operator must find and reach the right service when two sites
# share the same subnet, hostname and device address, and must understand the
# exact cause when access fails. Measures CLI invocations ("steps") and wall
# time from the first command to a named cause.
# Output: $LAB/operator.jsonl (one line per scenario) plus pass/fail records.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
. "$HERE/provision.sh"
mkdir -p "$LAB"; : >"$RESULTS"
OPJ="$LAB/operator.jsonl"; : >"$OPJ"
trap 'topo_down' EXIT

now() { date +%s.%N; }
ms() { python3 -c "print(int(($2-$1)*1000))" ; }

topo_up || exit 2
provision_all 1h || exit 2
start_fixture ${NSP}-lw workshop; start_fixture ${NSP}-lh home
for k in w h l; do start_node $k || exit 2; done
wait_peer l gw-workshop 20
admin grant add --to group:operators --action discover --site home >/dev/null   # home visible, but no connect grant
sign_and_deliver 1h
sleep 1

# measure <name> <expected-code> <steps...>: the steps are the commands an
# operator would type, in order; the run stops at the first that names a cause.
scenario() {
  local name=$1 want=$2; shift 2
  local t0 t1 steps=0 cause="" out
  t0=$(now)
  for cmd in "$@"; do
    steps=$((steps+1))
    out=$(eval "outsy l $cmd" 2>&1)
    case $out in *"cause:"*|*"NOT reachable ("*) cause=$(echo "$out" | grep -o '(\([a-z_]*\))' | head -1 | tr -d '()'); break;; esac
  done
  t1=$(now)
  local took; took=$(ms "$t0" "$t1")
  printf '{"scenario":"%s","steps":%s,"ms":%s,"cause":"%s","expected":"%s"}\n' "$name" "$steps" "$took" "$cause" "$want" >>"$OPJ"
  if [ "$cause" = "$want" ]; then record "opwf-$name" pass "cause '$cause' named after $steps step(s), ${took}ms"; else record "opwf-$name" fail "wanted $want got '$cause' after $steps step(s): $out"; fi
}

echo "== happy path: find and reach the right printer"
t0=$(now)
out1=$(outsy l discover); out2=$(outsy l resolve printer --site workshop)
AW=$(echo "$out2" | sed -n 's/.*-> \([0-9.]*\).*/\1/p')
r=$(fetch l "$AW"); t1=$(now)
case $r in *FIXTURE=workshop*) record opwf-find-and-reach pass "3 commands (discover, resolve, connect) $(ms "$t0" "$t1")ms; reached $r";; *) record opwf-find-and-reach fail "$r";; esac
printf '{"scenario":"find-and-reach","steps":3,"ms":%s}\n' "$(ms "$t0" "$t1")" >>"$OPJ"
expect opwf-names-are-site-qualified "printer.home.outsy.internal" outsy l discover
expect opwf-both-names-different-aliases "198.19." outsy l resolve printer --site home

echo "== failure diagnosis: one explain names the exact cause"
scenario discovered-but-not-allowed traffic_denied "explain printer.home"
scenario unknown-site not_found "explain printer.nowhere"
scenario unknown-service service_absent "explain scanner.workshop"
# device down: stop the workshop fixture, ask the gateway to probe
kill "$(cat "$LAB/fixture-workshop.pid")" 2>/dev/null; sleep 0.5
scenario device-down endpoint_unreachable "explain printer.workshop --probe"
start_fixture ${NSP}-lw workshop
# gateway down
stop_node w; sleep 1
scenario gateway-down path_unavailable "explain printer.workshop"
start_node w >/dev/null 2>&1
# policy expiry
admin policy sign --lease 15s --out "$LAB/short.json" >/dev/null
deliver "$LAB/short.json" w h l; sleep 18
scenario policy-expired policy_expired "explain printer.workshop"

echo "== fix text accompanies every named cause"
expect opwf-fix-guidance "fix:" outsy l explain printer.home
expect opwf-json-for-scripts '"result"' outsy l --json explain printer.home

python3 - "$OPJ" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
print("\noperator workflow measurements")
print(f"{'scenario':<34}{'steps':>6}{'ms':>8}  cause")
for r in rows:
    print(f"{r['scenario']:<34}{r['steps']:>6}{r['ms']:>8}  {r.get('cause','-')}")
PY
summary
