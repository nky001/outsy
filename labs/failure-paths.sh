#!/bin/bash
# Failure paths against real processes in network namespaces:
#   OPS-01  helper fault injection, rollback revalidation, stale plans, foreign state
#   LAN-01  route conflicts, scoped-DNS conflict, parallel overlap, address-only semantics
#   PATH-01 1280-byte outer path (IPv6 unavailable, IPv4 works), link flap, readdressing
#   TRUST-01 restore without the "restored" marker but with an operator checkpoint
#   HW-01   connector prerequisites reported explicitly
# Requires root on Linux. Builds the fault-injection helper on first use.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
. "$HERE/provision.sh"
mkdir -p "$LAB"; : >"$RESULTS"
trap 'topo_down; [ -f "$LAB/ops/helper.pid" ] && kill "$(cat "$LAB/ops/helper.pid")" 2>/dev/null' EXIT

ROOT=$(cd "$HERE/.." && pwd)
FAULT_TARGET=${FAULT_TARGET:-${CARGO_TARGET_DIR:-$ROOT/target}/fault}
HC=(python3 "$HERE/lib/helperctl.py")
OPS="$LAB/ops"

alias_of() { outsy "$1" resolve "$2" --site "$3" 2>/dev/null | sed -n 's/.*-> \([0-9.]*\).*/\1/p'; }
jget() { python3 -c 'import json,sys; d=json.loads(sys.stdin.read());
for k in sys.argv[1].split("."):
    d = d.get(k) if isinstance(d, dict) else None
print("" if d is None else (json.dumps(d) if isinstance(d,(dict,list)) else d))' "$1"; }

fresh() {
  topo_up || exit 2
  provision_all "${1:-1h}" || { echo "provisioning failed"; exit 2; }
  start_fixture ${NSP}-lw workshop
  start_fixture ${NSP}-lh home
  for k in w h l; do start_node $k || exit 2; done
  wait_peer l gw-workshop 20 || echo "laptop never reached the workshop gateway" >&2
}

wait_fetch() { # <node> <host> <want> [secs]
  local want=$3 t=${4:-15} out
  for _ in $(seq $((t * 2))); do
    out=$(fetch "$1" "$2" 2>&1); case $out in *"$want"*) echo "$out"; return 0;; esac; sleep 0.5
  done
  echo "$out"; return 1
}

# ------------------------------------------------------------------ OPS-01
echo "== OPS-01 helper fault injection (one step per run)"
# Always build: a leftover binary would test old code.
if true; then
  (cd "$ROOT" && CARGO_TARGET_DIR="$FAULT_TARGET" cargo build -q -p outsy-helper --features fault-injection) || { blocked ops-00-build-fault-helper "cannot build fault-injection helper"; summary; exit 1; }
fi
topo_up || exit 2
mkdir -p "$LAB/bin-fault" "$OPS"; install -m 755 "$FAULT_TARGET/debug/outsy-helper" "$LAB/bin-fault/outsy-helper"
SOCK="$OPS/helper.sock"; JRN="$OPS/journal.json"

hstop() { [ -f "$OPS/helper.pid" ] && kill "$(cat "$OPS/helper.pid")" 2>/dev/null; sleep 0.3; rm -f "$SOCK"; }
hstart() { # hstart [FAULT]
  hstop
  ( exec ip netns exec ${NSP}-w env OUTSY_FAULT="${1:-}" "$LAB/bin-fault/outsy-helper" serve --socket "$SOCK" --journal "$JRN" >"$OPS/helper.log" 2>&1 ) &
  echo $! >"$OPS/helper.pid"
  for _ in $(seq 50); do [ -S "$SOCK" ] && return 0; sleep 0.1; done; return 1
}
hreset() { hstop; nsx ${NSP}-w "$LAB/bin-fault/outsy-helper" teardown --journal "$JRN" >/dev/null 2>&1; rm -f "$JRN"; }
H() { "${HC[@]}" "$SOCK" "$@"; }
owned() { nsx ${NSP}-w ip route show proto 201 | sort; }
foreign() { nsx ${NSP}-w sh -c 'ip route show dev eth0; nft list table inet foreign 2>&1'; }

nsx ${NSP}-w ip route add 203.0.113.0/24 dev eth0
nsx ${NSP}-w nft add table inet foreign
nsx ${NSP}-w nft add chain inet foreign keep '{ type filter hook forward priority 0; policy accept; }'
nsx ${NSP}-w nft add rule inet foreign keep counter
FOREIGN0=$(foreign)

for step in tun_create tun_owned tunnel firewall routes forwarding dns; do
  hreset; hstart "$step" || { record "ops-fault-$step" fail "helper did not start"; continue; }
  r1=$(H apply p1 1 3600 198.19.7.0/24)
  o1=$(owned)
  st=$(H req '{"op":"status"}')
  closed=$(printf '%s' "$st" | jget closed); committed=$(printf '%s' "$st" | jget committed)
  r2=$(H apply p1 1 3600 198.19.7.0/24)   # fault was one-shot: a retry converges
  o2=$(owned)
  ok=1; why=""
  case $r1 in *'"result":"err"'*) ;; *) ok=0; why="$why fault did not fail the apply: $r1;";; esac
  [ -z "$o1" ] || { ok=0; why="$why partial apply left owned routes: $o1;"; }
  [ -z "$committed" ] || { ok=0; why="$why failed plan was committed;"; }
  case $r2 in *'"result":"err"'*) ok=0; why="$why retry failed: $r2;";; esac
  case $o2 in *198.19.7.0/24*) ;; *) ok=0; why="$why retry did not converge: $o2;";; esac
  [ "$(foreign)" = "$FOREIGN0" ] || { ok=0; why="$why foreign state changed;"; }
  [ $ok = 1 ] && record "ops-fault-$step" pass "failed closed ($(printf '%s' "$r1" | cut -c1-90)); retry converged; foreign state intact" || record "ops-fault-$step" fail "$why"
done

echo "== OPS-01 recovery to the last valid plan"
hreset; hstart ""
H apply p1 1 3600 198.19.7.0/24 >/dev/null
hstop; hstart routes        # fault applies to the next plan only
r=$(H apply p2 2 3600 198.19.8.0/24)
o=$(owned)
case $o in *198.19.7.0/24*) case $o in *198.19.8.0/24*) record ops-rollback-01-last-valid-plan fail "new plan leaked: $o";; *) record ops-rollback-01-last-valid-plan pass "plan p1 restored after p2 failed";; esac;; *) record ops-rollback-01-last-valid-plan fail "p1 not restored: $o ($r)";; esac

echo "== OPS-01 rollback is revalidated (revocation floor, expiry)"
hreset; hstart ""
H apply p1 1 3600 198.19.7.0/24 >/dev/null
H req '{"op":"floor","generation":2}' >/dev/null
hstop; hstart routes
H apply p2 2 3600 198.19.8.0/24 >/dev/null 2>&1 && true
# p2 is newer than the floor but faults; p1 is below the floor and must not come back
o=$(owned)
st=$(H req '{"op":"status"}')
if [ -z "$o" ]; then record ops-rollback-02-revoked-prior-not-restored pass "closed; repair=$(printf '%s' "$st" | jget repair | cut -c1-120)"; else record ops-rollback-02-revoked-prior-not-restored fail "owned routes after revocation: $o"; fi
hreset; hstart ""
H apply p1 1 3 198.19.7.0/24 >/dev/null     # valid for 3 s only
sleep 4
hstop; hstart routes
H apply p2 2 3600 198.19.8.0/24 >/dev/null 2>&1
o=$(owned)
if [ -z "$o" ]; then record ops-rollback-03-expired-prior-not-restored pass "closed"; else record ops-rollback-03-expired-prior-not-restored fail "$o"; fi

echo "== OPS-01 unconfirmed export: watchdog rollback, revocation precedence"
hreset; hstart ""
H apply p1 1 3600 198.19.7.0/24 >/dev/null
H apply p2 2 3600 198.19.8.0/24 --confirm 3 >/dev/null
sleep 5
o=$(owned)
case $o in *198.19.7.0/24*) case $o in *198.19.8.0/24*) record ops-confirm-01-unconfirmed-rolled-back fail "p2 stayed: $o";; *) record ops-confirm-01-unconfirmed-rolled-back pass "reverted to p1 after the confirm window";; esac;; *) record ops-confirm-01-unconfirmed-rolled-back fail "$o";; esac
hreset; hstart ""
H apply p1 1 3600 198.19.7.0/24 >/dev/null
H apply p2 2 3600 198.19.8.0/24 --confirm 3 >/dev/null
H req '{"op":"floor","generation":2}' >/dev/null    # revocation arrives while staged
sleep 5
o=$(owned)
if [ -z "$o" ]; then record ops-confirm-02-revocation-beats-rollback pass "prior plan not restored"; else record ops-confirm-02-revocation-beats-rollback fail "$o"; fi
hreset; hstart ""
H apply p1 1 3600 198.19.7.0/24 >/dev/null
H apply p2 2 3600 198.19.8.0/24 --confirm 60 >/dev/null
hstop; hstart ""                                    # helper restarts (as after a reboot) with p2 still unconfirmed
sleep 1
st=$(H req '{"op":"status"}')
if [ -n "$(printf '%s' "$st" | jget staged)" ]; then record ops-confirm-03-restart-keeps-pending-state pass "staged plan survives a helper restart"; else record ops-confirm-03-restart-keeps-pending-state fail "$st"; fi
H req '{"op":"confirm","id":"p2"}' >/dev/null
o=$(owned); case $o in *198.19.8.0/24*) record ops-confirm-04-confirm-commits pass "p2 committed";; *) record ops-confirm-04-confirm-commits fail "$o";; esac

echo "== OPS-01 stale plan and route conflicts"
hreset; hstart ""
prev=$(H preview p1 1 3600 198.19.7.0/24)
dig=$(printf '%s' "$prev" | jget host_digest)
nsx ${NSP}-w ip route add 198.51.100.0/24 dev eth0        # host changes after the preview
r=$(H apply p1 1 3600 198.19.7.0/24 --digest "$dig")
case $r in *stale*) record ops-stale-01-changed-host-rejects-plan pass "$(printf '%s' "$r" | cut -c1-120)";; *) record ops-stale-01-changed-host-rejects-plan fail "$r";; esac
nsx ${NSP}-w ip route del 198.51.100.0/24 dev eth0
nsx ${NSP}-w ip route add 198.19.7.0/24 dev eth0          # conflicting route owned by someone else
r=$(H apply p1 1 3600 198.19.7.0/24)
case $r in *overlaps*) record ops-conflict-01-foreign-route-reported pass "$(printf '%s' "$r" | jget message | cut -c1-140)";; *) record ops-conflict-01-foreign-route-reported fail "$r";; esac
[ -z "$(owned)" ] && foreign_ok=1 || foreign_ok=0
nsx ${NSP}-w ip route show dev eth0 | grep -q "198.19.7.0/24" && kept=1 || kept=0
[ $foreign_ok = 1 ] && [ $kept = 1 ] && record ops-conflict-02-foreign-route-untouched pass "Outsy installed nothing and left the foreign route" || record ops-conflict-02-foreign-route-untouched fail "owned=$(owned) kept=$kept"
nsx ${NSP}-w ip route del 198.19.7.0/24 dev eth0

echo "== OPS-01 uninstall leaves unrelated host state as found"
hreset; hstart ""
H apply p1 1 3600 198.19.7.0/24 >/dev/null
nsx ${NSP}-w "$LAB/bin-fault/outsy-helper" teardown --journal "$JRN" >/dev/null 2>&1
if [ "$(foreign)" = "$FOREIGN0" ] && [ -z "$(owned)" ] && ! nsx ${NSP}-w nft list table inet outsy >/dev/null 2>&1 && ! nsx ${NSP}-w ip link show outsy0 >/dev/null 2>&1; then
  record ops-uninstall-01-foreign-state-identical pass "routes, nft and links match the starting snapshot"
else record ops-uninstall-01-foreign-state-identical fail "foreign: $(foreign | diff - <(echo "$FOREIGN0") | head -3) owned: $(owned)"; fi
hstop

# ------------------------------------------------------------------ LAN-01
echo "== LAN-01 conflicting local route and resolver"
fresh
stop_node l
# A stopped node keeps its own tunnel routes; remove them so the route below is truly foreign.
nsx ${NSP}-l "$LAB/bin/outsy-helper" teardown --journal "$LAB/l/helper/journal.json" >/dev/null 2>&1
nsx ${NSP}-l ip route add 198.19.0.0/24 dev eth0            # a local VPN already uses the workshop alias block
start_node l >/dev/null 2>&1; rc=$?
msg=$(tail -3 "$LAB/l/daemon.log" | tr -d '\033' | tr '\n' ' ')
case $msg in *overlaps*) [ $rc -ne 0 ] && record lan-01-conflicting-route-refuses-start pass "$(echo "$msg" | grep -o 'overlaps existing route[^;]*' | head -1 | cut -c1-120)" || record lan-01-conflicting-route-refuses-start fail "daemon started despite conflict";; *) record lan-01-conflicting-route-refuses-start fail "$msg";; esac
nsx ${NSP}-l ip route show dev eth0 | grep -q 198.19.0.0/24 && record lan-02-conflicting-route-left-alone pass "foreign route preserved" || record lan-02-conflicting-route-left-alone fail "foreign route removed"
nsx ${NSP}-l ip route del 198.19.0.0/24 dev eth0
stop_node l
start_node l >/dev/null 2>&1 && wait_peer l gw-workshop 20 && record lan-03-recovers-after-conflict-removed pass "up" || record lan-03-recovers-after-conflict-removed fail "$(tail -2 "$LAB/l/daemon.log")"
stop_node l
( exec ip netns exec ${NSP}-l python3 -c "
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',5354)); time.sleep(120)" ) &
SQ=$!; sleep 0.5
start_node l >/dev/null 2>&1
wait_peer l gw-workshop 20
expect lan-04-dns-conflict-is-diagnosed "scoped_dns" outsy l doctor
expect_rc lan-04b-doctor-failure-exit-code 18 outsy l doctor
out=$(outsy l doctor 2>&1); case $out in *"FAIL"*scoped_dns*) record lan-05-dns-conflict-marked-failed pass "$(echo "$out" | grep scoped_dns)";; *) record lan-05-dns-conflict-marked-failed fail "$out";; esac
kill $SQ 2>/dev/null

echo "== LAN-01 two devices, same name and address, in parallel"
stop_node l
start_node l >/dev/null 2>&1; wait_peer l gw-workshop 20; wait_peer l gw-home 20 || true
admin grant add --to group:operators --action discover --site home >/dev/null
admin grant add --to group:operators --action connect --site home --service printer --proto tcp --port 9100 >/dev/null
sign_and_deliver 1h
wait_peer l gw-home 20
AW=$(alias_of l printer workshop); AH=$(alias_of l printer home)
bad=0
for i in $(seq 20); do
  a=$(fetch l "$AW") ; b=$(fetch l "$AH")
  case $a in *FIXTURE=workshop*) ;; *) bad=$((bad+1));; esac
  case $b in *FIXTURE=home*) ;; *) bad=$((bad+1));; esac
done
[ $bad = 0 ] && record lan-06-40-flows-each-reach-their-own-device pass "20x $AW -> workshop, 20x $AH -> home" || record lan-06-40-flows-each-reach-their-own-device fail "$bad misdirected or failed"
expect lan-07-address-only-semantics-explicit "address-scoped" outsy l discover
blocked lan-08-device-bound-identity-mismatch "device identity binding needs a device connector; none is built, so an address-only service is the only supported semantics"

# ------------------------------------------------------------------ PATH-01
echo "== PATH-01 1280-byte outer path"
topo_up || exit 2
provision_all 1h
for k in w h l; do nsx ${NS[$k]} ip link set eth0 mtu 1280; nsx ${NSP}-u ip link set u-$k mtu 1280; done
nsx ${NSP}-u ip link set br0 mtu 1280
start_fixture ${NSP}-lw workshop; start_fixture ${NSP}-lh home
for k in w h l; do start_node $k || exit 2; done
wait_peer l gw-workshop 20
AW=$(alias_of l printer workshop)
out=$(outsy l peers)
case $out in *"ipv6 unavailable"*) record path-01-ipv6-reported-unavailable-with-cause pass "$(echo "$out" | grep -o 'ipv6 unavailable.*' | head -1)";; *) record path-01-ipv6-reported-unavailable-with-cause fail "$out";; esac
expect path-02-ipv4-still-works-on-1280-path "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop 15
big=$(nsx ${NSP}-l python3 - "$AW" <<'PY' 2>&1
import socket, sys
s = socket.create_connection((sys.argv[1], 9100), timeout=3)
s.sendall(b"x" * 200000)   # TCP bulk across the small path (MSS clamps via ICMP too-big)
s.settimeout(30)
reply = b""
while b"GOT 200000" not in reply:
    chunk = s.recv(200)
    if not chunk:
        sys.exit("closed before the bulk transfer was acknowledged")
    reply += chunk
print("sent")
PY
)
case $big in sent*) record path-03-tcp-bulk-on-1280-path pass "200 kB received by the far end";; *) record path-03-tcp-bulk-on-1280-path fail "$big";; esac
out=$(nsx ${NSP}-l ping -c1 -W2 -M do -s 1300 "$AW" 2>&1)
case $out in *"Frag needed"*|*"message too long"*|*"too long"*|*"mtu"*) record path-04-oversize-gets-routing-feedback pass "$(echo "$out" | head -2 | tr '\n' ' ')";; *) record path-04-oversize-gets-routing-feedback fail "$out";; esac

echo "== PATH-01 uplink flap and readdressing"
topo_up || exit 2
provision_all 1h
start_fixture ${NSP}-lw workshop; start_fixture ${NSP}-lh home
for k in w h l; do start_node $k || exit 2; done
wait_peer l gw-workshop 20
AW=$(alias_of l printer workshop)
expect path-05-baseline "FIXTURE=workshop" wait_fetch l "$AW" FIXTURE=workshop
nsx ${NSP}-l ip link set eth0 down; sleep 3; nsx ${NSP}-l ip link set eth0 up
t0=$(date +%s.%N); out=$(wait_fetch l "$AW" FIXTURE=workshop 30); t1=$(date +%s.%N)
case $out in *FIXTURE=workshop*) record path-06-short-flap-recovers pass "recovered in $(python3 -c "print(round($t1-$t0,1))")s";; *) record path-06-short-flap-recovers fail "$out";; esac
nsx ${NSP}-l ip link set eth0 down
out=$(fetch l "$AW" 2>&1); case $out in ERR*) record path-07-outage-fails-visibly-not-hanging pass "$out";; *) record path-07-outage-fails-visibly-not-hanging fail "$out";; esac
sleep 20; nsx ${NSP}-l ip link set eth0 up
t0=$(date +%s.%N); out=$(wait_fetch l "$AW" FIXTURE=workshop 40); t1=$(date +%s.%N)
case $out in *FIXTURE=workshop*) record path-08-recovers-after-session-timeout pass "new authenticated session in $(python3 -c "print(round($t1-$t0,1))")s";; *) record path-08-recovers-after-session-timeout fail "$out";; esac
nsx ${NSP}-l ip addr flush dev eth0; nsx ${NSP}-l ip addr add 10.77.0.14/24 dev eth0
t0=$(date +%s.%N); out=$(wait_fetch l "$AW" FIXTURE=workshop 40); t1=$(date +%s.%N)
case $out in *FIXTURE=workshop*) record path-09-readdressed-client-recovers pass "recovered in $(python3 -c "print(round($t1-$t0,1))")s (new session; QUIC migration is disabled by design)";; *) record path-09-readdressed-client-recovers fail "$out";; esac
expect path-10-still-strict-after-changes "X25519MLKEM768" outsy l status
out=$(outsy l status); case $out in *", 0 other handshakes"*) record path-11-no-downgrade-across-reconnects pass "0 non-hybrid handshakes";; *) record path-11-no-downgrade-across-reconnects fail "$out";; esac

# ------------------------------------------------------------------ TRUST-01
echo "== TRUST-01 restore evidenced only by the operator checkpoint"
fresh
admin revoke laptop >/dev/null
admin policy sign --lease 1h --out "$LAB/policy.g2.json" >/dev/null
deliver "$LAB/policy.g2.json" w h
BK="$LAB/backup-g1"; rm -rf "$BK"
stop_node h
# backup taken at generation 2 is what a restore must not go below once the operator noted generation 3
cp -a "$LAB/h/state" "$BK"
admin policy sign --lease 1h --out "$LAB/policy.g3.json" >/dev/null
start_node h >/dev/null 2>&1
deliver "$LAB/policy.g3.json" w h
outsy h state checkpoint --generation 3 >/dev/null
stop_node h
rm -rf "$LAB/h/state"; cp -a "$BK" "$LAB/h/state"; chown -R $DUID:$DUID "$LAB/h/state"
outsy h state checkpoint --generation 3 >/dev/null 2>&1; chown -R $DUID:$DUID "$LAB/h/state"
start_node h >/dev/null 2>&1; rc=$?
msg=$(tail -3 "$LAB/h/daemon.log" | tr -d '\033' | tr '\n' ' ')
case $msg in *"operator checkpoint"*) [ $rc -ne 0 ] && record trust-01-old-backup-refused-by-checkpoint pass "$(echo "$msg" | grep -o 'older than the operator checkpoint[^;]*' | cut -c1-140)" || record trust-01-old-backup-refused-by-checkpoint fail "started anyway";; *) record trust-01-old-backup-refused-by-checkpoint fail "$msg";; esac
outsy h policy install "$LAB/policy.g3.json" >/dev/null 2>&1; chown -R $DUID:$DUID "$LAB/h/state"
start_node h >/dev/null 2>&1 && record trust-02-current-policy-reopens pass "up" || record trust-02-current-policy-reopens fail "$(tail -2 "$LAB/h/daemon.log")"

# ------------------------------------------------------------------ HW-01
echo "== HW-01 connector prerequisites"
out=$("$BIN/outsy" connectors 2>&1); rc=$?
for c in ble matter thread; do
  line=$(echo "$out" | grep -i "^$c" | head -1)
  case $line in *blocked*|*"not implemented"*) record "hw-$c-explicit-outcome" blocked "needs real hardware or a controller: $line";; *) record "hw-$c-explicit-outcome" fail "no explicit status: $line";; esac
done
expect hw-mdns-status-explicit "mdns" "$BIN/outsy" connectors
summary
