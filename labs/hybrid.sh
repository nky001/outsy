#!/bin/bash
# A network moving to Ed25519 + ML-DSA-65 signatures, end to end: migration,
# members and an operator key on the hybrid network, a policy whose ML-DSA half
# is wrong, and a member whose clock is two hours fast.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
mkdir -p "$LAB"; : >"$RESULTS"
NS1=hyb
CTL=$LAB/hyb-ctl
SOCK=$CTL/control.sock
CIP=127.0.0.1
EX=$TARGET/examples/member
PIDS=()
down() {
  [ ${#PIDS[@]} -gt 0 ] && kill "${PIDS[@]}" 2>/dev/null
  PIDS=()
  ip netns pids $NS1 2>/dev/null | xargs -r kill 2>/dev/null
  ip netns del $NS1 2>/dev/null
  return 0
}
trap down EXIT
down
rm -rf "$LAB"/hyb-*
mkdir -p "$LAB/bin" "$CTL"; chmod 755 "$LAB" "$LAB/bin"
for b in outsy outsy-control; do install -m 755 "$TARGET/$b" "$BIN/$b" || exit 2; done
install -m 755 "$EX" "$BIN/member" || exit 2
ip netns add $NS1; nsx $NS1 ip link set lo up

admin() { OUTSY_ADMIN_DIR="$LAB/hyb-admin" "$BIN/outsy" "$@"; }
in_ns() { nsx $NS1 env OUTSY_ADMIN_DIR="$LAB/hyb-admin" "$@"; }
state() { local d=$1; shift; nsx $NS1 env OUTSY_STATE_DIR="$LAB/$d" "$BIN/outsy" "$@"; }
publish() { in_ns "$BIN/outsy" policy publish "$1" --control $CIP:7444 2>&1; }
resign() { admin policy sign --lease 1h --out "$LAB/hyb-policy.json" >/dev/null && publish "$LAB/hyb-policy.json" >/dev/null || { echo "publish failed"; exit 2; }; }
ctl_start() {
  [ -n "${CTLPID:-}" ] && kill "$CTLPID" 2>/dev/null && sleep 0.5
  ( exec ip netns exec $NS1 "$BIN/outsy-control" --listen 0.0.0.0:7444 --state "$CTL" \
      --cert "$CTL/chain.pem" --key "$CTL/key.pem" --admin-socket "$SOCK" "$@" >>"$LAB/hyb-control.log" 2>&1 ) &
  CTLPID=$!; PIDS+=($CTLPID); sleep 1
}
said() { for _ in $(seq $(( $3 * 5 ))); do grep -q -- "$2" "$1" && { grep -- "$2" "$1" | head -1; return 0; }; sleep 0.2; done; cat "$1"; return 1; }
join() { nsx $NS1 "$BIN/member" join "$LAB/$1" <"$2" 2>&1; }

echo "== a classical network with one member"
admin network init >/dev/null || exit 2
admin invite create --name old --token --control $CIP:7444 --out "$LAB/hyb-old.token" 2>/dev/null || exit 2
admin policy sign --lease 1h --out "$LAB/hyb-policy.json" >/dev/null || exit 2
admin network export-control --out "$CTL" >/dev/null || exit 2
admin service issue --name control.outsy.internal --out "$CTL" >/dev/null || exit 2
ctl_start
publish "$LAB/hyb-policy.json" >/dev/null || exit 2
expect hyb-01-member-before-migration "joined as n-" join hyb-old "$LAB/hyb-old.token"

echo "== it adds an ML-DSA key"
expect hyb-02-key-added "ML-DSA-65 key added" admin network add-pq
# The coordinator keeps its trust file: the key reaches it in the signed policy.
admin policy pull --from "$CTL/current.json" >/dev/null
admin invite create --name new --token --control $CIP:7444 --out "$LAB/hyb-new.token" 2>/dev/null
resign
expect hyb-03-old-member-takes-the-hybrid-policy "stored" state hyb-old policy install "$LAB/hyb-policy.json"
expect hyb-04-old-member-pins-the-second-key "pq_signer" cat "$LAB/hyb-old/trust.json"
expect hyb-05-new-member-joins "joined as n-" join hyb-new "$LAB/hyb-new.token"

echo "== members talk on the hybrid network"
( exec ip netns exec $NS1 "$BIN/member" serve "$LAB/hyb-new" >"$LAB/hyb-serve.log" 2>&1 ) &
PIDS+=($!)
said "$LAB/hyb-serve.log" serving 10 >/dev/null
sleep 2
expect hyb-06-end-to-end "old said hello" timeout 40 ip netns exec $NS1 "$BIN/member" call "$LAB/hyb-old" new hello

echo "== an operator key on the hybrid network"
admin policy pull --from "$CTL/current.json" >/dev/null
admin operator issue --scope members,lease --valid-for 30d --out "$LAB/hyb-operator.json" >/dev/null || exit 2
ctl_start --operator "$LAB/hyb-operator.json"
admin server --socket "$SOCK" invite --name extra >"$LAB/hyb-extra.invite" 2>/dev/null
mkdir -p "$LAB/hyb-extra"
expect hyb-07-operator-adds-a-member "enrolled as n-" bash -c \
  "OUTSY_STATE_DIR=$LAB/hyb-extra ip netns exec $NS1 $BIN/outsy enroll --invite-stdin --control $CIP:7444 --bundle $LAB/hyb-admin/trust.json <$LAB/hyb-extra.invite 2>&1"

echo "== a right Ed25519 half with a wrong ML-DSA half"
admin policy pull --from "$CTL/current.json" >/dev/null
admin policy sign --lease 2h --out "$LAB/hyb-good.json" >/dev/null || exit 2
python3 - "$LAB/hyb-good.json" "$LAB/hyb-bad.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
s = p["pq_signature"]
p["pq_signature"] = s[:100] + ("0" if s[100] != "0" else "1") + s[101:]
json.dump(p, open(sys.argv[2], "w"))
PY
expect_not hyb-08-node-refuses-a-wrong-ml-dsa-half "stored" state hyb-old policy install "$LAB/hyb-bad.json"
expect_not hyb-09-coordinator-refuses-it-too "stored" publish "$LAB/hyb-bad.json"
expect hyb-10-the-intact-one-is-accepted "stored" state hyb-old policy install "$LAB/hyb-good.json"

echo "== a clock two hours fast"
admin invite create --name fast --token --valid-for 24h --control $CIP:7444 --out "$LAB/hyb-fast.token" 2>/dev/null || exit 2
ctl_start
resign
expect clk-01-the-difference-is-named "2 hours ahead of the server" bash -c \
  "ip netns exec $NS1 faketime -f +2h $BIN/member join $LAB/hyb-fast <$LAB/hyb-fast.token 2>&1"

echo "== ECDSA + ML-DSA-65 device certificates"
# A new issuer with its own ML-DSA key, vouched for by the root's; the
# coordinator keeps its trust file.
mkdir -p "$LAB/hyb-export"
admin network export-control --out "$LAB/hyb-export" >/dev/null || exit 2
install -m 600 "$LAB/hyb-export/issuer.json" "$CTL/issuer.json"
admin service issue --name control.outsy.internal --out "$CTL" >/dev/null || exit 2
ctl_start
pq_ext() { openssl crl2pkcs7 -nocrl -certfile "$1" | openssl pkcs7 -print_certs -noout -text | grep -c "2.25.998978253574842796" | sed "s/^/ml-dsa-keys=/"; }
expect hyb-11-coordinator-certificate-carries-an-ml-dsa-key "ml-dsa-keys=2" pq_ext "$CTL/chain.pem"
admin policy pull --from "$CTL/current.json" >/dev/null
admin invite create --name pq --token --control $CIP:7444 --out "$LAB/hyb-pq.token" 2>/dev/null || exit 2
resign
expect hyb-12-member-joins-with-a-hybrid-certificate "joined as n-" join hyb-pq "$LAB/hyb-pq.token"
expect hyb-13-leaf-and-issuer-carry-ml-dsa-keys "ml-dsa-keys=2" pq_ext "$LAB/hyb-pq/identity/chain.pem"
expect hyb-14-ml-dsa-seed-kept-apart-from-the-key "OUTSY ML-DSA-65 SEED" cat "$LAB/hyb-pq/identity/pq.pem"
expect_not hyb-15-classical-key-file-has-no-seed "ML-DSA" cat "$LAB/hyb-pq/identity/key.pem"
# A member from before: it asks for an ML-DSA key at its next check.
( exec ip netns exec $NS1 env CHECK_SECS=1 "$BIN/member" listen "$LAB/hyb-old" 127.0.0.1:0 >"$LAB/hyb-old-listen.log" 2>&1 ) &
OLDPID=$!; PIDS+=($OLDPID)
expect hyb-16-older-member-moves-to-a-hybrid-certificate "identity renewed" said "$LAB/hyb-old-listen.log" "identity renewed" 20
kill $OLDPID 2>/dev/null; wait $OLDPID 2>/dev/null
expect hyb-17-its-chain-now-carries-ml-dsa-keys "ml-dsa-keys=2" pq_ext "$LAB/hyb-old/identity/chain.pem"

echo "== hybrid authentication required"
admin policy pull --from "$CTL/current.json" >/dev/null
expect hyb-18-require-hybrid "refuses peers without an ML-DSA-65 key" admin network require-hybrid
resign
( exec ip netns exec $NS1 "$BIN/member" serve "$LAB/hyb-pq" >"$LAB/hyb-pq-serve.log" 2>&1 ) &
PIDS+=($!)
said "$LAB/hyb-pq-serve.log" serving 10 >/dev/null
sleep 2
expect hyb-19-hybrid-members-still-talk "old said hello" timeout 40 ip netns exec $NS1 "$BIN/member" call "$LAB/hyb-old" pq hello
expect_not hyb-20-a-classical-member-is-refused "said hello" timeout 20 ip netns exec $NS1 "$BIN/member" call "$LAB/hyb-new" pq hello
state hyb-offline identity init --csr-out "$LAB/hyb-offline.csr" >/dev/null 2>&1
expect hyb-21-no-classical-certificate-is-issued "requires hybrid certificates" admin node issue --csr "$LAB/hyb-offline.csr" --name offline --out "$LAB/hyb-offline.chain"
rm -rf "$LAB/hyb-offline"
state hyb-offline identity init --hybrid --csr-out "$LAB/hyb-offline.csr" >/dev/null 2>&1
admin node issue --csr "$LAB/hyb-offline.csr" --name offline --out "$LAB/hyb-offline.chain" >/dev/null 2>&1
expect hyb-22-a-hybrid-request-is-issued "ml-dsa-keys=2" pq_ext "$LAB/hyb-offline.chain"

summary
