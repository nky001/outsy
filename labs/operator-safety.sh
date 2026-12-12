#!/bin/bash
# Operator safety against real processes: temporary access that ends by itself
# (also for a connection already open), access preview, guardrails that block
# signing, and rollback that keeps revocations.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
. "$HERE/provision.sh"
mkdir -p "$LAB"; : >"$RESULTS"
trap 'topo_down' EXIT

alias_of() { outsy "$1" resolve "$2" --site "$3" 2>/dev/null | sed -n 's/.*-> \([0-9.]*\).*/\1/p'; }
wait_fetch() { # <host> <want> <secs>
  local out
  for _ in $(seq $(($3 * 2))); do out=$(fetch l "$1" 2>&1); case $out in *"$2"*) echo "$out"; return 0;; esac; sleep 0.5; done
  echo "$out"; return 1
}
SIGNED="$LAB/admin/safety.signed.json"
sign() { admin policy sign --lease "${1:-1h}" --out "$SIGNED" 2>&1; }

echo "== setup"
topo_up || exit 2
provision_all 1h || { echo "provisioning failed"; exit 2; }
start_fixture ${NSP}-lw workshop; start_fixture ${NSP}-lh home
for k in w h l; do start_node $k || exit 2; done
wait_peer l gw-workshop 20; wait_peer l gw-home 20
AW=$(alias_of l printer workshop)
expect safe-01-permanent-access-works "FIXTURE=workshop" wait_fetch "$AW" FIXTURE=workshop 15

echo "== preview"
admin grant add --to group:operators --action discover --site home --service printer --for 25s >/dev/null
TEMP=$(admin grant add --to group:operators --action connect --site home --service printer --for 25s)
START=$SECONDS
expect safe-02-temporary-grant-created "ends by itself" echo "$TEMP"
expect safe-03-diff-names-who-gains "+ laptop can connect to printer.home" admin policy diff
expect safe-04-list-shows-remaining-time "ends in" admin grant list

echo "== temporary access"
expect safe-05-sign-prints-impact "gained" sign
deliver "$SIGNED" w h l
AH=$(alias_of l printer home)
expect safe-06-temporary-access-works "FIXTURE=home" wait_fetch "$AH" FIXTURE=home 10
# Hold one connection open across the end of the grant.
nsx ${NSP}-l python3 - "$AH" >"$LAB/held.out" 2>&1 <<'PY' &
import socket, sys, time
s = socket.create_connection((sys.argv[1], 9100), timeout=5)
s.settimeout(5)
s.recv(200)
time.sleep(32)
try:
    s.sendall(b"x" * 200000)
    print("STILL-OPEN" if b"GOT" in s.recv(200) else "cut")
except OSError as e:
    print("cut", type(e).__name__)
PY
HELD=$!
while [ $((SECONDS - START)) -lt 28 ]; do sleep 1; done
expect safe-07-ends-without-any-new-policy "ERR" fetch l "$AH"
expect safe-08-explain-says-why "temporary access ended" outsy l explain printer.home
expect safe-09-other-access-unaffected "FIXTURE=workshop" wait_fetch "$AW" FIXTURE=workshop 5
wait $HELD
expect safe-10-open-connection-is-cut "cut" cat "$LAB/held.out"

echo "== guardrails"
admin guard add --never group:contractors --site home >/dev/null
BAD=$(admin grant add --to group:contractors --action connect --site home --cidr 192.168.51.0/24 | grep -o 'g[0-9]*' | tail -1)
expect_rc safe-11-diff-fails-on-violation 2 admin policy diff
expect safe-12-sign-refused "breaks a guard" sign
BAD=$(admin grant list | awk '/contractors/{print $1}')
admin grant remove "$BAD" >/dev/null
expect safe-13-sign-works-after-fix "signed, valid until" sign

echo "== rollback keeps revocations"
GOOD=$(admin policy history | tail -1 | awk '{print $2}')
for g in $(admin grant list | awk '{print $1}'); do admin grant remove "$g" >/dev/null; done
admin revoke gw-home >/dev/null
sign >/dev/null; deliver "$SIGNED" w l
expect safe-14-access-removed "ERR" fetch l "$AW"
expect safe-15-rollback-restores-rules "can connect to printer.workshop" admin policy rollback "$GOOD"
sign >/dev/null; deliver "$SIGNED" w l
wait_peer l gw-workshop 20
expect safe-16-access-restored "FIXTURE=workshop" wait_fetch "$AW" FIXTURE=workshop 20
sleep 3
expect_not safe-17-revoked-gateway-stays-out "gw-home" outsy l peers
sed -i 's/"signature": "../"signature": "00/' "$LAB/admin/history/$(printf %08d "$GOOD").json"
expect safe-18-altered-history-is-refused "altered" admin policy rollback "$GOOD"
summary
