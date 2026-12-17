#!/bin/bash
# What a viewer sees on a shaped link: an adaptive stream against an encoder
# that ignores the network, with and without packet loss.
#   labs/media.sh [rate-mbit] [one-way-delay-ms] [seconds]
# Needs root, iproute2 (tc). Writes labs/results/media.jsonl.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
RATE=${1:-10}
DELAY=${2:-25}
SECS=${3:-15}
NS=outsy-media
mkdir -p "$HERE/results"
OUT=$HERE/results/media.jsonl
: >"$OUT"
cleanup() { ip netns del "$NS" 2>/dev/null || true; }
trap cleanup EXIT
(cd "$ROOT" && cargo build --release -q -p outsy-media --example stream_quality)
BIN=${CARGO_TARGET_DIR:-$ROOT/target}/release/examples/stream_quality
FIXED=$((RATE * 12 / 10))
for loss in 0 2; do
  cleanup
  ip netns add "$NS"
  ip netns exec "$NS" ip link set lo up
  ip netns exec "$NS" tc qdisc add dev lo root handle 1: netem delay "${DELAY}ms" loss "${loss}%" limit 100000
  ip netns exec "$NS" tc qdisc add dev lo parent 1:1 handle 10: tbf rate "${RATE}mbit" burst 32kb latency 400ms
  echo "link ${RATE} Mbit/s, ${DELAY} ms each way, loss ${loss}%, ${SECS} s"
  for mode in "adaptive 0" "fixed $FIXED"; do
    set -- $mode
    ip netns exec "$NS" "$BIN" "$1" "$SECS" "${2:-0}" 30 | tee -a "$OUT"
  done
done
