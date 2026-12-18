#!/bin/bash
# A real X11 screen driven across Outsy on a delayed, lossy link.
#   labs/desktop.sh [one-way-delay-ms] [loss-percent] [video|tiles] [mbit|0] [busy]
# Needs root, iproute2 (tc) and Xvfb.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
DELAY=${1:-25}
LOSS=${2:-2}
MODE=${3:-tiles}
RATE=${4:-0}
BUSY=${5:-}
# A narrow link has a short queue; an unlimited one must not drop.
SHAPE="limit 100000"
[ "$RATE" = 0 ] || SHAPE="rate ${RATE}mbit limit 100"
NS=outsy-desktop
cleanup() { ip netns del "$NS" 2>/dev/null || true; }
trap cleanup EXIT
(cd "$ROOT" && cargo build --release -q -p outsy-media --example x11_desktop)
BIN=${CARGO_TARGET_DIR:-$ROOT/target}/release/examples/x11_desktop
cleanup
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" tc qdisc add dev lo root netem delay "${DELAY}ms" loss "${LOSS}%" $SHAPE
echo "link ${DELAY} ms each way, loss ${LOSS}%, screen as ${MODE}, rate ${RATE} Mbit/s (0: unlimited) ${BUSY}"
# The X server lives in the same namespace; its socket is local, not delayed.
ip netns exec "$NS" bash -c '
  # A private socket directory: under WSL the shared one is read-only. The
  # mount is seen by this command only.
  mkdir -p /tmp/.X11-unix
  mount -t tmpfs -o mode=1777 none /tmp/.X11-unix
  Xvfb :99 -screen 0 800x600x24 -nolisten tcp >/dev/null 2>&1 &
  x=$!
  trap "kill $x" EXIT
  for _ in $(seq 100); do [ -S /tmp/.X11-unix/X99 ] && break; sleep 0.1; done
  DISPLAY=:99 timeout 120 "$1" "$2" $3
' _ "$BIN" "$MODE" "$BUSY"
