#!/bin/bash
# Vertical slice: static peers, two isolated sites with overlapping LANs.
# Run as root on Linux. Builds nothing: point BIN at the cargo target dir.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
. "$HERE/provision.sh"
mkdir -p "$LAB"; : >"$RESULTS"

trap 'topo_down' EXIT
topo_up || { echo "topology failed"; exit 2; }
provision_all || { echo "provisioning failed"; exit 2; }
start_fixture ${NSP}-lw workshop
start_fixture ${NSP}-lh home
for k in w h l; do start_node $k || exit 2; done
wait_peer l gw-workshop 20 || echo "laptop never reached the workshop gateway" >&2

echo "== static-two-site"
expect svc-01-discover-visible "printer.workshop.outsy.internal" outsy l discover
expect_not svc-02-discover-hides-unshared "printer.home" outsy l discover
expect svc-03-resolve-site-qualified "198.19." outsy l resolve printer --site workshop
expect svc-04-resolve-over-wire "rcode=0" outsy l resolve printer --site workshop --dns
ALIAS=$(outsy l resolve printer --site workshop 2>/dev/null | sed -n 's/.*-> \([0-9.]*\).*/\1/p')
expect svc-05-flow-reaches-workshop-device "FIXTURE=workshop" fetch l "$ALIAS"
expect svc-06-device-sees-gateway-not-roaming "client=192.168.51.1" fetch l "$ALIAS"
expect svc-07-home-denied-cause "discovery_denied" outsy l explain printer.home
expect_rc svc-08-explain-exit-code 10 outsy l explain printer.home
expect svc-09-key-agreement "X25519MLKEM768" outsy l status
expect_not svc-10-no-classical "(0 hybrid" outsy l status
summary
