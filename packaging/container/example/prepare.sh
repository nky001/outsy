#!/bin/sh
# Create the files compose.yaml mounts, using the outsy CLI image (or a local binary).
#   OUTSY="docker run --rm -v $PWD/data:/w -w /w -e OUTSY_ADMIN_DIR=/w/admin ghcr.io/nky001/outsy:latest" prepare.sh
set -eu
OUTSY=${OUTSY:-outsy}
D=${1:-./data}
CONTROL=${CONTROL_ADDR:-control.outsy.internal}
RELAY=${RELAY_ADDR:-relay.outsy.internal}
mkdir -p "$D"
export OUTSY_ADMIN_DIR="$D/admin"
[ -f "$D/admin/tenant.json" ] || $OUTSY network init
$OUTSY network export-control --out "$D/control"
$OUTSY service issue --name control.outsy.internal --san "$CONTROL" --out "$D/control-tls"
$OUTSY service issue --name relay.outsy.internal --san "$RELAY" --out "$D/relay-tls"
echo "prepared $D (admin/ holds the tenant secrets: keep it offline, not in the compose volumes)"
