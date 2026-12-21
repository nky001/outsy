#!/bin/bash
# Two isolated Linux sites plus a roaming laptop, built from network namespaces.
#
#   os-lw (workshop LAN device 192.168.51.50)       os-lh (home LAN device 192.168.51.50)
#        | lan0                                          | lan0
#   os-w (workshop gateway)  os-h (home gateway)    os-l (roaming laptop)
#        \________ os-u: underlay bridge 10.77.0.0/24 ________/
#
# Both LANs use the same prefix and both devices have the same name and address.
# Every node runs the real outsy-helper (root) and outsyd (uid 65534).

LAB=${LAB:-/tmp/outsy-lab}
# Namespace prefix: labs with different NSP and LAB can run side by side.
NSP=${NSP:-os}
export NSP
TARGET=${TARGET:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/target/debug}
BIN=$LAB/bin
DUID=65534
export LAB BIN

declare -A NS=([w]=${NSP}-w [h]=${NSP}-h [l]=${NSP}-l)
declare -A UIP=([w]=10.77.0.2 [h]=10.77.0.3 [l]=10.77.0.4)

nsx() { local n=$1; shift; ip netns exec "$n" "$@"; }

# Run a node-scoped command inside that node's namespace and state.
nodeenv() { local k=$1; shift; nsx "${NS[$k]}" env OUTSY_STATE_DIR="$LAB/$k/state" OUTSY_RUN_DIR="$LAB/$k/run" OUTSY_CONFIG="$LAB/$k/node.toml" OUTSY_ADMIN_DIR="$LAB/admin" "$@"; }
outsy() { local k=$1; shift; nodeenv "$k" "$BIN/outsy" "$@"; }
admin() { OUTSY_ADMIN_DIR="$LAB/admin" "$BIN/outsy" "$@"; }

topo_down() {
  for k in w h l; do
    for f in "$LAB/$k/daemon.pid" "$LAB/$k/helper.pid"; do
      [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null
    done
  done
  for f in "$LAB"/fixture-*.pid "$LAB"/relay.pid "$LAB"/control.pid; do
    [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null
  done
  sleep 0.3
  for n in ${NSP}-w ${NSP}-h ${NSP}-l ${NSP}-lw ${NSP}-lh ${NSP}-u; do
    # Anything still running in the namespace, including processes no pid file names.
    ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null
    ip netns del $n 2>/dev/null
  done
  return 0
}

topo_up() {
  topo_down
  rm -rf "$LAB/w" "$LAB/h" "$LAB/l" "$LAB/admin" "$LAB"/*.log "$LAB"/*.pid
  mkdir -p "$LAB/bin"; chmod 755 "$LAB" "$LAB/bin"
  for b in outsy outsyd outsy-helper outsy-control outsy-relay; do install -m 755 "$TARGET/$b" "$LAB/bin/$b" || return 1; done
  for n in ${NSP}-u ${NSP}-w ${NSP}-h ${NSP}-l ${NSP}-lw ${NSP}-lh; do ip netns add $n; nsx $n ip link set lo up; done
  nsx ${NSP}-u ip link add br0 type bridge
  nsx ${NSP}-u ip link set br0 up
  for k in w h l; do
    ip link add u-$k netns ${NSP}-u type veth peer name eth0 netns ${NS[$k]}
    nsx ${NSP}-u ip link set u-$k master br0
    nsx ${NSP}-u ip link set u-$k up
    nsx ${NS[$k]} ip addr add ${UIP[$k]}/24 dev eth0
    nsx ${NS[$k]} ip link set eth0 up
  done
  for s in w h; do
    ln=${NSP}-l$s
    ip link add lan0 netns ${NS[$s]} type veth peer name eth0 netns $ln
    nsx ${NS[$s]} ip addr add 192.168.51.1/24 dev lan0
    nsx ${NS[$s]} ip link set lan0 up
    nsx $ln ip addr add 192.168.51.50/24 dev eth0
    nsx $ln ip link set eth0 up
    nsx $ln ip route add default via 192.168.51.1
  done
}

# Fixture device: answers every TCP connection on :9100 with who it is and who it saw.
start_fixture() {
  local ns=$1 name=$2
  # A second call must not truncate the script while the first is still loading it.
  cat >"$LAB/fixture-$name.py" <<'PY'
import socketserver, sys
name = sys.argv[1]
class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(f"FIXTURE={name} client={self.client_address[0]}\n".encode())
        # Drain uploads and acknowledge a bulk transfer, so tests can prove delivery.
        self.request.settimeout(20)
        got = 0
        try:
            while chunk := self.request.recv(65536):
                got += len(chunk)
                if got >= 200000:
                    self.request.sendall(b"GOT 200000\n")
                    break
        except OSError:
            pass
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
S(("0.0.0.0", 9100), H).serve_forever()
PY
  # exec chain keeps $! equal to the server's own pid, so teardown kills the right process
  ( exec ip netns exec "$ns" python3 -u "$LAB/fixture-$name.py" "$name" >"$LAB/fixture-$name.log" 2>&1 ) &
  echo $! >"$LAB/fixture-$name.pid"
  for _ in $(seq 100); do nsx "$ns" ss -Hltn 'sport = :9100' | grep -q . && return 0; sleep 0.05; done
  echo "fixture $name did not start:" >&2
  cat "$LAB/fixture-$name.log" >&2
  return 1
}

# Ask a service the way a user would: TCP connect from a node's namespace.
fetch() {
  local k=$1 host=$2 port=${3:-9100}
  nsx "${NS[$k]}" python3 - "$host" "$port" <<'PY' 2>&1
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3)
    s.settimeout(3)
    print(s.recv(200).decode().strip())
except Exception as e:
    print("ERR", type(e).__name__, e)
    sys.exit(1)
PY
}

write_config() {
  local k=$1 role=$2
  mkdir -p "$LAB/$k/state" "$LAB/$k/run"
  {
    echo "name = \"$k\""
    echo "role = \"$role\""
    echo "[net]"
    if [ "$role" = gateway ]; then
      echo "listen = \"${UIP[$k]}:7443\""
      echo "lan_interface = \"lan0\""
    fi
    echo "dns_listen = \"127.0.0.1:5354\""
    [ -n "${EXTRA_NET:-}" ] && echo "$EXTRA_NET"
    [ -n "${EXTRA_CFG:-}" ] && echo "$EXTRA_CFG"
  } >"$LAB/$k/node.toml"
}

# Enroll one node through the real CLI: device key -> CSR -> issue -> install.
enroll() {
  local k=$1 role=$2 name=$3; shift 3
  write_config "$k" "$role"
  outsy "$k" identity init >/dev/null || return 1
  local site=()
  [ "$role" = gateway ] && site=(--site "$1") && shift
  admin node issue --csr "$LAB/$k/state/identity/node.csr" --name "$name" --role "$role" "${site[@]}" "$@" --out "$LAB/$k/chain.pem" 2>/dev/null || return 1
  outsy "$k" identity install --chain "$LAB/$k/chain.pem" --bundle "$LAB/admin/trust.json" \
    --fingerprint "$(admin_fingerprint)" >/dev/null || return 1
}

admin_fingerprint() { admin network fingerprint; }

deliver() { # deliver <signed-policy-file> <node...>
  local f=$1; shift
  for k in "$@"; do outsy "$k" policy install "$f" >/dev/null || return 1; done
}

start_node() {
  local k=$1
  chown -R $DUID:$DUID "$LAB/$k/state" "$LAB/$k/run"
  chmod 755 "$LAB/$k" "$LAB/$k/run" 2>/dev/null
  # Journal for the helper lives in a root-only dir; the daemon never touches it.
  mkdir -p "$LAB/$k/helper"
  rm -f "$LAB/$k/run/helper.sock"
  ( exec ip netns exec "${NS[$k]}" env OUTSY_STATE_DIR="$LAB/$k/state" OUTSY_RUN_DIR="$LAB/$k/run" OUTSY_CONFIG="$LAB/$k/node.toml" \
      "$BIN/outsy-helper" serve --socket "$LAB/$k/run/helper.sock" --journal "$LAB/$k/helper/journal.json" --allow-uid $DUID \
      >"$LAB/$k/helper.log" 2>&1 ) &
  echo $! >"$LAB/$k/helper.pid"
  for _ in $(seq 50); do [ -S "$LAB/$k/run/helper.sock" ] && break; sleep 0.1; done
  rm -f "$LAB/$k/run/outsyd.sock"
  ( exec ip netns exec "${NS[$k]}" setpriv --reuid=$DUID --regid=$DUID --clear-groups \
      env OUTSY_STATE_DIR="$LAB/$k/state" OUTSY_RUN_DIR="$LAB/$k/run" OUTSY_CONFIG="$LAB/$k/node.toml" RUST_LOG="${RUST_LOG:-info}" \
      ${OUTSY_PATH_CHECK_SECS:+OUTSY_PATH_CHECK_SECS=$OUTSY_PATH_CHECK_SECS} \
      "$BIN/outsyd" run >"$LAB/$k/daemon.log" 2>&1 ) &
  echo $! >"$LAB/$k/daemon.pid"
  for _ in $(seq 80); do
    kill -0 "$(cat "$LAB/$k/daemon.pid")" 2>/dev/null || break
    [ -S "$LAB/$k/run/outsyd.sock" ] && return 0
    sleep 0.1
  done
  echo "node $k did not come up:" >&2
  tail -5 "$LAB/$k/daemon.log" >&2
  return 1
}

stop_node() {
  local k=$1
  for f in daemon helper; do
    [ -f "$LAB/$k/$f.pid" ] && kill "$(cat "$LAB/$k/$f.pid")" 2>/dev/null
  done
  sleep 0.5
}

wait_peer() { # wait_peer <node> <peer-name> [secs]
  local k=$1 name=$2 t=${3:-15}
  for _ in $(seq $((t * 4))); do
    outsy "$k" peers 2>/dev/null | grep -q "^$name " && return 0
    sleep 0.25
  done
  return 1
}
