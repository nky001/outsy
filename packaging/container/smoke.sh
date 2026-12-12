#!/bin/bash
# Docker-free smoke test of the image contents. Assembles the same file layout
# as the Dockerfile runtime stages (binaries + the shared libraries ldd reports,
# nothing else) into a scratch rootfs and runs each entrypoint in a chroot as the
# distroless nonroot uid. Run as root on Linux:
#   BIN=target/release packaging/container/smoke.sh
set -u
BIN=${BIN:-target/release}
UIDN=65532
R=$(mktemp -d /tmp/outsy-rootfs.XXXXXX)
fail=0
ok()  { echo "  PASS  $1"; }
bad() { echo "  FAIL  $1: $2"; fail=1; }
chmod 755 "$R"
trap 'rm -rf "$R"' EXIT

mkdir -p "$R"/usr/local/bin "$R"/etc/outsy "$R"/var/lib/outsy "$R"/run/outsy "$R"/var/lib/outsy-control "$R"/tmp
for b in outsy outsyd outsy-control outsy-relay outsy-helper; do
  cp "$BIN/$b" "$R/usr/local/bin/$b" || { bad "copy $b" "missing binary"; exit 1; }
  for lib in $(ldd "$BIN/$b" | awk '/=>/ {print $3} /ld-linux/ {print $1}'); do
    [ -e "$lib" ] && install -D "$lib" "$R$lib"
  done
done
cp -L /etc/passwd "$R/etc/passwd" 2>/dev/null
echo "rootfs $(du -sh "$R" | cut -f1) (binaries + libc only)"
run() { chroot --userspec=$UIDN:$UIDN "$R" "$@"; }

out=$(run /usr/local/bin/outsy --version 2>&1) && ok "cli: $out" || bad cli "$out"
for b in outsyd outsy-control outsy-relay outsy-helper; do
  out=$(run /usr/local/bin/$b --version 2>&1) && ok "$b --version: $out" || bad "$b --version" "$out"
done

# outsyd check-config accepts a good file and rejects a bad one with guidance.
printf 'name = "n"\nrole = "roaming"\n' >"$R/etc/outsy/node.toml"
out=$(OUTSY_CONFIG=/etc/outsy/node.toml run /usr/local/bin/outsyd check-config 2>&1) && ok "node: check-config" || bad "node check-config" "$out"
printf 'name = "n"\nrole = "gateway"\n' >"$R/etc/outsy/node.toml"
out=$(OUTSY_CONFIG=/etc/outsy/node.toml run /usr/local/bin/outsyd check-config 2>&1); rc=$?
[ $rc = 2 ] && echo "$out" | grep -q net.listen && ok "node: bad config rejected with guidance" || bad "node bad config" "rc=$rc $out"

# coordinator and relay start and keep running with the example files.
if [ -n "${DATA:-}" ] && [ -f "$DATA/control-tls/chain.pem" ]; then
  mkdir -p "$R/data"; cp -r "$DATA/." "$R/data/"; chown -R $UIDN:$UIDN "$R/data" "$R/var/lib/outsy-control"
  cp -r "$DATA/control/." "$R/var/lib/outsy-control/"; chown -R $UIDN:$UIDN "$R/var/lib/outsy-control"
  run /usr/local/bin/outsy-control --state /var/lib/outsy-control --cert /data/control-tls/chain.pem --key /data/control-tls/key.pem --listen 127.0.0.1:17444 >"$R/tmp/control.log" 2>&1 &
  cp=$!
  # the relay needs a policy file to read; an absent one must fail closed, not crash
  run /usr/local/bin/outsy-relay --listen 127.0.0.1:17445 --trust /data/relay-tls/trust.json --cert /data/relay-tls/chain.pem --key /data/relay-tls/key.pem --policy /var/lib/outsy-control/current.json >"$R/tmp/relay.log" 2>&1 &
  rp=$!
  sleep 2
  kill -0 $cp 2>/dev/null && ok "control: running as uid $UIDN" || bad control "$(cat "$R/tmp/control.log")"
  kill -0 $rp 2>/dev/null && ok "relay: running as uid $UIDN" || bad relay "$(cat "$R/tmp/relay.log")"
  kill $cp $rp 2>/dev/null
else
  echo "  skip  control/relay start (set DATA to the output of example/prepare.sh)"
fi
exit $fail
