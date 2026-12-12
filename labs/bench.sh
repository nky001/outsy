#!/bin/bash
# Tunnel benchmark: Outsy daemon path (TUN -> QUIC datagram -> TUN -> gateway -> LAN device)
# against untunneled IP and kernel WireGuard over the same emulated underlay.
#
#   TAG=before|after   label stored with each result row (default: run)
#   TARGET=...         cargo target dir with outsy, outsyd, outsy-helper (default release)
#   PROFILES="lan wan wan-loss mtu1280"   DUR=seconds per measurement (default 8)
#
# Own namespaces (ob-*) and state (/tmp/outsy-bench) so it can run beside other labs.
# Workload: 4 parallel TCP streams of 128 KiB writes (netperf.py), plus 64-byte TCP
# request/response at 10 ms spacing for latency. Rows go to labs/results/bench.jsonl.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
export LAB=/tmp/outsy-bench
export TARGET=${TARGET:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/target/release}
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
. "$HERE/provision.sh"
declare -A NS=([w]=ob-w [h]=ob-h [l]=ob-l)
TAG=${TAG:-run}
DUR=${DUR:-8}
PROFILES=${PROFILES:-"lan wan wan-loss mtu1280"}
WG=${WG:-$(command -v wg)}
NP="$HERE/lib/netperf.py"
OUT="$HERE/results/bench.jsonl"
mkdir -p "$HERE/results" "$LAB"

bench_down() {
  for k in w h l; do for f in daemon helper; do [ -f "$LAB/$k/$f.pid" ] && kill "$(cat "$LAB/$k/$f.pid")" 2>/dev/null; done; done
  for f in "$LAB"/srv-*.pid "$LAB"/fixture-*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
  sleep 0.3
  for n in ob-w ob-h ob-l ob-lw ob-lh ob-u; do ip netns del $n 2>/dev/null; done
  return 0
}
trap bench_down EXIT

bench_up() {
  bench_down
  rm -rf "$LAB/w" "$LAB/h" "$LAB/l" "$LAB/admin" "$LAB"/*.pid "$LAB"/*.log
  mkdir -p "$LAB/bin"; chmod 755 "$LAB" "$LAB/bin"
  for b in outsy outsyd outsy-helper; do install -m 755 "$TARGET/$b" "$LAB/bin/$b" || return 1; done
  for n in ob-u ob-w ob-h ob-l ob-lw ob-lh; do ip netns add $n; nsx $n ip link set lo up; done
  nsx ob-u ip link add br0 type bridge; nsx ob-u ip link set br0 up
  for k in w h l; do
    ip link add u-$k netns ob-u type veth peer name eth0 netns ${NS[$k]}
    nsx ob-u ip link set u-$k master br0; nsx ob-u ip link set u-$k up
    nsx ${NS[$k]} ip addr add ${UIP[$k]}/24 dev eth0; nsx ${NS[$k]} ip link set eth0 up
  done
  for s in w h; do
    ln=ob-l$s
    ip link add lan0 netns ${NS[$s]} type veth peer name eth0 netns $ln
    nsx ${NS[$s]} ip addr add 192.168.51.1/24 dev lan0; nsx ${NS[$s]} ip link set lan0 up
    nsx $ln ip addr add 192.168.51.50/24 dev eth0; nsx $ln ip link set eth0 up
    nsx $ln ip route add default via 192.168.51.1
  done
}

# netem on the two underlay ends: half the delay and half the loss each way.
profile() { # profile <name>
  local delay=0 loss=0 mtu=1500
  case $1 in lan) ;; wan) delay=25;; wan-loss) delay=25; loss=0.5;; mtu1280) mtu=1280;; esac
  for k in w l; do
    nsx ${NS[$k]} ip link set eth0 mtu $mtu
    nsx ob-u ip link set u-$k mtu $mtu
    nsx ${NS[$k]} tc qdisc del dev eth0 root 2>/dev/null
    if [ "$delay" != 0 ] || [ "$loss" != 0 ]; then
      nsx ${NS[$k]} tc qdisc add dev eth0 root netem delay ${delay}ms loss ${loss}% limit 20000
    fi
  done
  nsx ob-u ip link set br0 mtu $mtu
}

srv() { # srv <ns> <name> tcp|udp <port>
  ( exec ip netns exec "$1" python3 -u "$NP" "$3-server" "$4" >/dev/null 2>&1 ) 2>/dev/null &
  echo $! >"$LAB/srv-$2.pid"
}
srv_echo() { ( exec ip netns exec "$1" python3 -u "$NP" tcp-echo "$3" >/dev/null 2>&1 ) & echo $! >"$LAB/srv-$2.pid"; }
srv_udp() { ( exec ip netns exec "$1" python3 -u "$NP" udp-echo "$3" >/dev/null 2>&1 ) & echo $! >"$LAB/srv-$2.pid"; }

cpu_ticks() { awk '{print $14+$15}' /proc/$1/stat 2>/dev/null || echo 0; }
rss_kb() { awk '/VmRSS/{print $2}' /proc/$1/status 2>/dev/null || echo 0; }

# measure <path> <profile> <host>   (client in the laptop, servers already listening)
measure() {
  local path=$1 prof=$2 host=$3
  local dl dw cl0 cw0 t0
  dl=$(cat "$LAB/l/daemon.pid"); dw=$(cat "$LAB/w/daemon.pid")
  cl0=$(cpu_ticks $dl); cw0=$(cpu_ticks $dw); t0=$(date +%s.%N)
  local tcp udp
  if [ "${THREADS:-0}" = 1 ] && [ "$path" = outsy ]; then
    ( sleep $((DUR / 2)); for d in $dl $dw; do echo "-- threads of $d"; top -H -b -n 1 -w 160 -p $d | sed -n '7,14p'; done >>"$LAB/threads.log" ) &
  fi
  tcp=$(nsx ${NS[l]} python3 "$NP" tcp-client "$host" 9100 "$DUR" 4 2>&1 | tail -1)
  local t1; t1=$(date +%s.%N)
  local cl1 cw1; cl1=$(cpu_ticks $dl); cw1=$(cpu_ticks $dw)
  udp=$(nsx ${NS[l]} python3 "$NP" tcp-rtt "${host_e:-$host}" 9101 "$DUR" 10 2>&1 | tail -1)
  python3 - "$path" "$prof" "$TAG" "$tcp" "$udp" "$cl0" "$cl1" "$cw0" "$cw1" "$t0" "$t1" "$(rss_kb $dl)" "$(rss_kb $dw)" "$OUT" <<'PY'
import json, sys, os
path, prof, tag, tcp, udp, cl0, cl1, cw0, cw1, t0, t1, rl, rw, out = sys.argv[1:]
def j(s):
    try: return json.loads(s)
    except Exception: return {"error": s[:120]}
hz = os.sysconf("SC_CLK_TCK")
el = float(t1) - float(t0)
row = {"tag": tag, "path": path, "profile": prof, "tcp": j(tcp), "udp": j(udp), "hw": "12-core WSL2, kernel %s" % os.uname().release}
if path == "outsy":
    row["cpu_laptop_pct"] = round((int(cl1) - int(cl0)) / hz / el * 100, 1)
    row["cpu_gateway_pct"] = round((int(cw1) - int(cw0)) / hz / el * 100, 1)
    row["rss_mb"] = [round(int(rl) / 1024, 1), round(int(rw) / 1024, 1)]
open(out, "a").write(json.dumps(row) + "\n")
t = row["tcp"].get("goodput_mbps", float("nan")); u = row["udp"]
print(f"{tag:8} {prof:9} {path:8} tcp {t:8.1f} Mbps  rtt p50 {u.get('p50_ms', float('nan')):7.2f} p95 {u.get('p95_ms', float('nan')):7.2f} p99 {u.get('p99_ms', float('nan')):7.2f} ms  recv {u.get('received')}/{u.get('sent')}" + (f"  cpu {row['cpu_laptop_pct']}%/{row['cpu_gateway_pct']}%" if path == 'outsy' else ""))
PY
}

wg_up() {
  local kl kw
  kl=$($WG genkey); kw=$($WG genkey)
  for p in "l $kl $kw 10.99.0.1 w" "w $kw $kl 10.99.0.2 l"; do
    set -- $p
    local k=$1 priv=$2 peerpriv=$3 addr=$4 other=$5
    nsx ${NS[$k]} ip link add wg0 type wireguard
    echo "$priv" >"$LAB/wg-$k.key"
    local peerpub; peerpub=$(echo "$peerpriv" | $WG pubkey)
    local allowed ep=""
    if [ "$k" = l ]; then allowed=10.99.0.2/32; ep="endpoint 10.77.0.2:51820"; else allowed=10.99.0.1/32; fi
    nsx ${NS[$k]} $WG set wg0 listen-port 51820 private-key "$LAB/wg-$k.key" peer "$peerpub" allowed-ips $allowed $ep
    nsx ${NS[$k]} ip addr add $addr/24 dev wg0
  done
}
wg_mtu() { for k in l w; do nsx ${NS[$k]} ip link set wg0 mtu $1 up; done; }

echo "== bench tag=$TAG dur=${DUR}s profiles: $PROFILES"
bench_up || exit 2
provision_policy || exit 2
provision_nodes || exit 2
provision_grants || exit 2
admin service add workshop echo --addr 192.168.51.50 --port 9101 >/dev/null || exit 2
admin grant add --to group:operators --action connect --site workshop --service echo --proto tcp --port 9101 >/dev/null
sign_and_deliver 1h || exit 2
for k in w h l; do start_node $k || exit 2; done
wait_peer l gw-workshop 20 || { echo "no session" >&2; exit 2; }
ALIAS=$(outsy l resolve printer --site workshop 2>/dev/null | sed -n 's/.*-> \([0-9.]*\).*/\1/p')
ALIAS_E=$(outsy l resolve echo --site workshop 2>/dev/null | sed -n 's/.*-> \([0-9.]*\).*/\1/p')
wg_up
# servers: LAN device (outsy path), gateway underlay + wg address (bare, wg)
srv ob-lw lan tcp 9100; srv_echo ob-lw lane 9101
srv ob-w gw tcp 9100; srv_echo ob-w gwe 9101
sleep 1

echo "-- idle cost (10s, no traffic)"
dl=$(cat "$LAB/l/daemon.pid"); dw=$(cat "$LAB/w/daemon.pid")
a=$(cpu_ticks $dl); b=$(cpu_ticks $dw); sleep 10; c=$(cpu_ticks $dl); d=$(cpu_ticks $dw)
python3 - "$TAG" "$a" "$c" "$b" "$d" "$(rss_kb $dl)" "$(rss_kb $dw)" "$OUT" <<'PY'
import json, sys, os
tag, a, c, b, d, rl, rw, out = sys.argv[1:]
hz = os.sysconf("SC_CLK_TCK")
row = {"tag": tag, "path": "outsy", "profile": "idle", "cpu_laptop_pct": round((int(c)-int(a))/hz/10*100, 2), "cpu_gateway_pct": round((int(d)-int(b))/hz/10*100, 2), "rss_mb": [round(int(rl)/1024,1), round(int(rw)/1024,1)]}
open(out, "a").write(json.dumps(row) + "\n")
print(f"{tag:8} idle      outsy    cpu laptop {row['cpu_laptop_pct']}% gateway {row['cpu_gateway_pct']}%  rss {row['rss_mb']} MB")
PY

for p in $PROFILES; do
  echo "-- profile $p"
  profile $p
  [ "$p" = mtu1280 ] && wg_mtu 1200 || wg_mtu 1420
  [ "${SKIP_BARE:-0}" = 1 ] || measure bare $p 10.77.0.2
  [ "${SKIP_WG:-0}" = 1 ] || measure wireguard $p 10.99.0.2
  # The link under a live session just changed; let it notice (path MTU, delay)
  # before measuring. SETTLE=0 measures the transition itself.
  [ "${SETTLE:-6}" = 0 ] || nsx ${NS[l]} python3 "$NP" tcp-client "$ALIAS" 9100 "${SETTLE:-6}" 4 >/dev/null 2>&1
  host_e=$ALIAS_E measure outsy $p "$ALIAS"
done
