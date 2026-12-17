#!/bin/bash
# Latency of small urgent messages while bulk traffic saturates the link:
# raw QUIC datagrams against the SDK's scheduler, over a shaped network.
#   labs/latency.sh [rate-mbit] [one-way-delay-ms] [seconds]
# Needs root, iproute2 (tc) and a built outsy-sdk example. Writes
# labs/results/latency.jsonl.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
RATE=${1:-20}
DELAY=${2:-20}
SECS=${3:-10}
NS=outsy-lat
mkdir -p "$HERE/results"
OUT=$HERE/results/latency.jsonl
: >"$OUT"
cleanup() { ip netns del "$NS" 2>/dev/null || true; }
trap cleanup EXIT
cleanup
(cd "$ROOT" && cargo build --release -q -p outsy-sdk --example latency_under_load)
BIN=${CARGO_TARGET_DIR:-$ROOT/target}/release/examples/latency_under_load
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
# Everything crosses the shaped loopback: delay each way, then a rate limit.
ip netns exec "$NS" tc qdisc add dev lo root handle 1: netem delay "${DELAY}ms" limit 100000
ip netns exec "$NS" tc qdisc add dev lo parent 1:1 handle 10: tbf rate "${RATE}mbit" burst 32kb latency 400ms
BULK=$((RATE * 2))
echo "link ${RATE} Mbit/s, ${DELAY} ms each way, bulk offered ${BULK} Mbit/s, ${SECS} s"
for run in "raw 1024" "raw 64" "sdk 64"; do
  set -- $run
  line=$(ip netns exec "$NS" "$BIN" "$1" "$2" "$SECS" "$BULK")
  echo "$line" | tee -a "$OUT"
done
