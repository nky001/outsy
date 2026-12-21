#!/bin/bash
# Keys bound to a TPM, with swtpm standing in for the chips: a member whose
# device key lives in its TPM (and whose ML-DSA seed is sealed to it), a
# coordinator whose operator and issuer keys are sealed to its own, and copies
# of each tried on another machine.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
mkdir -p "$LAB"; : >"$RESULTS"
NS1=tpm
CTL=$LAB/tpm-ctl
CIP=127.0.0.1
EX=$TARGET/examples/member
PIDS=()
TPMS="a b ctl"
tpm_dev() { echo "unix:$LAB/tpm-chip-$1/sock"; }
down() {
  [ ${#PIDS[@]} -gt 0 ] && kill "${PIDS[@]}" 2>/dev/null
  PIDS=()
  for t in $TPMS; do
    [ -f "$LAB/tpm-chip-$t/pid" ] && kill "$(cat "$LAB/tpm-chip-$t/pid")" 2>/dev/null
  done
  ip netns pids $NS1 2>/dev/null | xargs -r kill 2>/dev/null
  ip netns del $NS1 2>/dev/null
  return 0
}
trap down EXIT
down
rm -rf "$LAB"/tpm-*
mkdir -p "$LAB/bin" "$CTL"; chmod 755 "$LAB" "$LAB/bin"
command -v swtpm >/dev/null || { blocked tpm-00-swtpm "swtpm is not installed"; summary; exit 0; }
for b in outsy outsy-control; do install -m 755 "$TARGET/$b" "$BIN/$b" || exit 2; done
install -m 755 "$EX" "$BIN/member" || exit 2
ip netns add $NS1; nsx $NS1 ip link set lo up
# One software TPM per machine: each has its own seeds, as separate chips do.
for t in $TPMS; do
  d=$LAB/tpm-chip-$t; mkdir -p "$d"
  swtpm socket --tpm2 --tpmstate dir="$d" --server type=unixio,path="$d/sock" \
    --ctrl type=unixio,path="$d/ctrl" --flags not-need-init,startup-clear \
    --daemon --pid file="$d/pid" --log file="$d/log" || exit 2
done
sleep 0.5

admin() { OUTSY_ADMIN_DIR="$LAB/tpm-admin" "$BIN/outsy" "$@"; }
in_ns() { nsx $NS1 env OUTSY_ADMIN_DIR="$LAB/tpm-admin" "$@"; }
publish() { in_ns "$BIN/outsy" policy publish "$1" --control $CIP:7444 2>&1; }
resign() { admin policy sign --lease 1h --out "$LAB/tpm-policy.json" >/dev/null && publish "$LAB/tpm-policy.json" >/dev/null || { echo "publish failed"; exit 2; }; }
ctl_start() {
  [ -n "${CTLPID:-}" ] && kill "$CTLPID" 2>/dev/null && sleep 0.5
  ( exec ip netns exec $NS1 env "$@" "$BIN/outsy-control" --listen 0.0.0.0:7444 --state "$CTL" \
      --cert "$CTL/chain.pem" --key "$CTL/key.pem" ${OPERATOR:+--operator "$OPERATOR"} >>"$LAB/tpm-control.log" 2>&1 ) &
  CTLPID=$!; PIDS+=($CTLPID); sleep 1
}
said() { for _ in $(seq $(( $3 * 5 ))); do grep -q -- "$2" "$1" && { grep -- "$2" "$1" | head -1; return 0; }; sleep 0.2; done; cat "$1"; return 1; }
pq_ext() { openssl crl2pkcs7 -nocrl -certfile "$1" | openssl pkcs7 -print_certs -noout -text | grep -c "2.25.998978253574842796" | sed "s/^/ml-dsa-keys=/"; }

echo "== a hybrid network and its coordinator"
admin network init --hybrid >/dev/null || exit 2
for n in a b c; do
  admin invite create --name $n --token --control $CIP:7444 --out "$LAB/tpm-$n.token" 2>/dev/null || exit 2
done
admin invite create --name d --out "$LAB/tpm-d.invite" >/dev/null 2>&1 || exit 2
admin policy sign --lease 1h --out "$LAB/tpm-policy.json" >/dev/null || exit 2
admin network export-control --out "$CTL" >/dev/null || exit 2
admin service issue --name control.outsy.internal --out "$CTL" >/dev/null || exit 2
ctl_start
publish "$LAB/tpm-policy.json" >/dev/null || exit 2

echo "== a member whose device key lives in its TPM"
expect tpm-01-member-joins-with-a-tpm-key "joined as n-" bash -c \
  "ip netns exec $NS1 env TPM=$(tpm_dev a) $BIN/member join $LAB/tpm-a <$LAB/tpm-a.token 2>&1"
expect tpm-02-key-file-holds-a-tpm-wrapped-key "OUTSY TPM KEY" cat "$LAB/tpm-a/identity/key.pem"
expect_not tpm-03-no-private-key-on-disk "PRIVATE KEY" cat "$LAB/tpm-a/identity/key.pem"
expect tpm-04-ml-dsa-seed-sealed-to-the-same-tpm "OUTSY TPM SEALED" cat "$LAB/tpm-a/identity/pq.pem"
expect_not tpm-05-no-plain-seed-on-disk "ML-DSA-65 SEED" cat "$LAB/tpm-a/identity/pq.pem"
expect tpm-06-its-certificate-is-hybrid "ml-dsa-keys=2" pq_ext "$LAB/tpm-a/identity/chain.pem"
expect tpm-07-software-member-joins "joined as n-" bash -c "ip netns exec $NS1 $BIN/member join $LAB/tpm-b <$LAB/tpm-b.token 2>&1"
( exec ip netns exec $NS1 "$BIN/member" serve "$LAB/tpm-b" >"$LAB/tpm-serve.log" 2>&1 ) &
PIDS+=($!)
said "$LAB/tpm-serve.log" serving 10 >/dev/null
sleep 2
expect tpm-08-tpm-member-talks-end-to-end "a said hello" timeout 40 ip netns exec $NS1 "$BIN/member" call "$LAB/tpm-a" b hello
( exec ip netns exec $NS1 env CHECK_SECS=1 RENEW_BEFORE_DAYS=100 "$BIN/member" listen "$LAB/tpm-a" 127.0.0.1:0 >"$LAB/tpm-renew.log" 2>&1 ) &
RPID=$!; PIDS+=($RPID)
expect tpm-09-tpm-signs-its-renewal "identity renewed" said "$LAB/tpm-renew.log" "identity renewed" 20
kill $RPID 2>/dev/null; wait $RPID 2>/dev/null
expect tpm-10-renewed-key-still-in-the-tpm "OUTSY TPM KEY" cat "$LAB/tpm-a/identity/key.pem"
expect tpm-11-enroll-with-tpm "enrolled as n-" bash -c \
  "OUTSY_STATE_DIR=$LAB/tpm-d ip netns exec $NS1 $BIN/outsy enroll --invite-stdin --control $CIP:7444 --bundle $LAB/tpm-admin/trust.json --tpm $(tpm_dev b) <$LAB/tpm-d.invite 2>&1"

echo "== the same disk on a machine with another TPM, and with none"
cp -a "$LAB/tpm-a" "$LAB/tpm-copy"
expect tpm-12-copy-refused-by-another-tpm "another TPM" bash -c \
  "ip netns exec $NS1 env OUTSY_TPM=$(tpm_dev b) $BIN/member call $LAB/tpm-copy b hello 2>&1"
expect_not tpm-13-copy-useless-without-a-tpm "said hello" bash -c \
  "ip netns exec $NS1 env OUTSY_TPM=$LAB/no-such-tpm timeout 20 $BIN/member call $LAB/tpm-copy b hello 2>&1"
expect tpm-14-original-still-works "a said hello" timeout 40 ip netns exec $NS1 "$BIN/member" call "$LAB/tpm-a" b hello

echo "== operator and issuer keys sealed to the coordinator's TPM"
admin policy pull --from "$CTL/current.json" >/dev/null
admin operator issue --scope members,lease --valid-for 30d --out "$CTL/operator.json" >/dev/null || exit 2
cp "$CTL/operator.json" "$LAB/tpm-operator.plain"
expect tpm-15-operator-key-sealed "sealed to" admin tpm seal "$CTL/operator.json" --device "$(tpm_dev ctl)"
expect_not tpm-16-sealed-file-hides-the-key "\"seed\"" cat "$CTL/operator.json"
expect tpm-17-issuer-key-sealed "sealed to" admin tpm seal "$CTL/issuer.json" --device "$(tpm_dev ctl)"
expect tpm-18-service-key-sealed "sealed to" admin tpm seal "$CTL/key.pem" --device "$(tpm_dev ctl)"
OPERATOR=$CTL/operator.json ctl_start
expect tpm-19-coordinator-unseals-its-keys "operator key loaded" said "$LAB/tpm-control.log" "operator key loaded" 10
expect tpm-20-and-issues-with-them "joined as n-" bash -c "ip netns exec $NS1 $BIN/member join $LAB/tpm-c <$LAB/tpm-c.token 2>&1"
kill "$CTLPID" 2>/dev/null; sleep 0.5
: >"$LAB/tpm-copy-control.log"
( exec ip netns exec $NS1 env OUTSY_TPM="$(tpm_dev b)" "$BIN/outsy-control" --listen 0.0.0.0:7445 --state "$CTL" \
    --cert "$CTL/chain.pem" --key "$CTL/key.pem" --operator "$CTL/operator.json" >"$LAB/tpm-copy-control.log" 2>&1 )
expect tpm-21-copied-coordinator-cannot-start "another TPM" cat "$LAB/tpm-copy-control.log"
CTLPID=""

summary
