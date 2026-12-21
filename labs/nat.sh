#!/bin/bash
# Path selection lab: two members behind separate NATs, a coordinator and a relay
# on the public side. The library picks the path: through both NATs when they
# keep their ports, the relay when one side is symmetric, TCP when UDP is dropped.
#
#   nat-a (192.168.71.2) -- nat-ra -- 10.80.0.0/24 -- nat-rb -- nat-b (192.168.72.2)
#                                          |
#                              nat-c: outsy-control, outsy-relay
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib/topo.sh"
. "$HERE/lib/assert.sh"
mkdir -p "$LAB"; : >"$RESULTS"
NATS="nat-pub nat-c nat-ra nat-rb nat-a nat-b"
CTL=$LAB/nat-ctl
CIP=10.80.0.1
EX=$TARGET/examples/member
PIDS=()

down() {
  [ ${#PIDS[@]} -gt 0 ] && kill "${PIDS[@]}" 2>/dev/null
  PIDS=()
  for n in $NATS; do
    ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null
    ip netns del $n 2>/dev/null
  done
  return 0
}
trap down EXIT

on_public() { # on_public <ns> <address>
  ip link add "v-$1" netns nat-pub type veth peer name pub0 netns "$1"
  nsx nat-pub ip link set "v-$1" master br0; nsx nat-pub ip link set "v-$1" up
  nsx "$1" ip addr add "$2/24" dev pub0; nsx "$1" ip link set pub0 up
}

router() { # router <ns> <public-address> <lan-host> <subnet>
  on_public "$1" "$2"
  ip link add lan0 netns "$1" type veth peer name eth0 netns "$3"
  nsx "$1" ip addr add "$4.1/24" dev lan0; nsx "$1" ip link set lan0 up
  nsx "$3" ip addr add "$4.2/24" dev eth0; nsx "$3" ip link set eth0 up
  nsx "$3" ip route add default via "$4.1"
  nsx "$1" sysctl -qw net.ipv4.ip_forward=1
}

nat_rules() { # nat_rules <router> <masquerade-flags>
  nsx "$1" nft -f - <<EOF
flush ruleset
table ip nat {
  chain post {
    type nat hook postrouting priority 100;
    oifname "pub0" masquerade $2
  }
}
table ip filter {
  chain in {
    type filter hook input priority 0; policy accept;
    iifname "pub0" ct state new drop
  }
}
EOF
}

up() {
  down
  rm -rf "$CTL" "$LAB"/nat-admin "$LAB"/nat-relay "$LAB"/nat-d* "$LAB"/nat-*.log "$LAB"/nat-*.token
  mkdir -p "$LAB/bin" "$CTL" "$LAB/nat-relay"; chmod 755 "$LAB" "$LAB/bin"
  for b in outsy outsy-control outsy-relay; do install -m 755 "$TARGET/$b" "$BIN/$b" || return 1; done
  install -m 755 "$EX" "$BIN/member" || return 1
  for n in $NATS; do ip netns add $n; nsx $n ip link set lo up; done
  nsx nat-pub ip link add br0 type bridge; nsx nat-pub ip link set br0 up
  on_public nat-c $CIP
  router nat-ra 10.80.0.2 nat-a 192.168.71
  router nat-rb 10.80.0.3 nat-b 192.168.72
  nat_rules nat-ra ""
  nat_rules nat-rb ""
}

admin() { OUTSY_ADMIN_DIR="$LAB/nat-admin" "$BIN/outsy" "$@"; }
said() { for _ in $(seq $(( $3 * 5 ))); do grep -q -- "$2" "$1" && { grep -- "$2" "$1" | head -1; return 0; }; sleep 0.2; done; cat "$1"; return 1; }

echo "== provisioning"
up || exit 2
admin network init >/dev/null || exit 2
admin invite create --name desk --token --control $CIP:7444 --control $CIP:7446 --out "$LAB/nat-desk.token" 2>/dev/null || exit 2
admin invite create --name phone --token --control $CIP:7444 --control $CIP:7446 --out "$LAB/nat-phone.token" 2>/dev/null || exit 2
admin invite create --name tablet --token --control $CIP:7446 --control $CIP:7444 --out "$LAB/nat-tablet.token" 2>/dev/null || exit 2
admin invite create --name late --token --control $CIP:7444 --out "$LAB/nat-late.token" 2>/dev/null || exit 2
admin policy sign --lease 1h --out "$LAB/nat-policy.json" >/dev/null || exit 2
admin network export-control --out "$CTL" >/dev/null || exit 2
admin service issue --name control.outsy.internal --out "$CTL" >/dev/null || exit 2
admin service issue --name relay.outsy.internal --out "$LAB/nat-relay" >/dev/null || exit 2
( exec ip netns exec nat-c "$BIN/outsy-control" --listen 0.0.0.0:7444 --state "$CTL" \
    --cert "$CTL/chain.pem" --key "$CTL/key.pem" >"$LAB/nat-control.log" 2>&1 ) &
FIRST=$!; PIDS+=($FIRST)
sleep 1
nsx nat-c env OUTSY_ADMIN_DIR="$LAB/nat-admin" "$BIN/outsy" policy publish "$LAB/nat-policy.json" --control $CIP:7444 >/dev/null || exit 2
( exec ip netns exec nat-c "$BIN/outsy-relay" --listen 0.0.0.0:7445 --tcp 0.0.0.0:443 --trust "$CTL/trust.json" \
    --cert "$LAB/nat-relay/chain.pem" --key "$LAB/nat-relay/key.pem" --policy "$CTL/current.json" >"$LAB/nat-relay.log" 2>&1 ) &
PIDS+=($!)
expect nat-00-desk-joins-from-behind-nat "joined as n-" nsx nat-b "$BIN/member" join "$LAB/nat-db" <"$LAB/nat-desk.token"
expect nat-00-phone-joins-from-behind-nat "joined as n-" nsx nat-a "$BIN/member" join "$LAB/nat-da" <"$LAB/nat-phone.token"

desk_up() {
  [ -n "${DESK:-}" ] && kill "$DESK" 2>/dev/null && sleep 0.5
  : >"$LAB/nat-desk.log"
  ( exec ip netns exec nat-b env RELAY=$CIP:7445 "$BIN/member" listen "$LAB/nat-db" 0.0.0.0:7450 >"$LAB/nat-desk.log" 2>&1 ) &
  DESK=$!; PIDS+=($DESK)
  said "$LAB/nat-desk.log" listening 10 >/dev/null
  sleep 2
}
call() { # call <case> <route>
  : >"$LAB/nat-phone.log"
  ( exec ip netns exec nat-a env RELAY=$CIP:7445 RELAY_TCP=$CIP:443 "$BIN/member" connect "$LAB/nat-da" desk >"$LAB/nat-phone.log" 2>&1 ) &
  local pid=$!; PIDS+=($pid)
  expect "$1" "connected to desk via $2" said "$LAB/nat-phone.log" "connected to desk" 60
  kill $pid 2>/dev/null; sleep 0.3
}

echo "== both NATs keep their ports"
desk_up
call nat-01-through-both-nats Punched

echo "== one NAT picks a new port for every destination"
nat_rules nat-rb "random,fully-random"
desk_up
call nat-02-symmetric-nat-uses-the-relay Relayed

echo "== the caller's network drops UDP"
nat_rules nat-rb ""
desk_up
nsx nat-ra nft add chain ip filter udpblock '{ type filter hook forward priority 0; }'
nsx nat-ra nft add rule ip filter udpblock meta l4proto udp drop
call nat-03-no-udp-uses-tcp Tcp

echo "== a flood of handshakes from one address"
nat_rules nat-ra ""
( exec ip netns exec nat-a "$BIN/member" hammer $CIP:7444 "$CTL/trust.json" 15 >"$LAB/nat-hammer.log" 2>&1 ) &
HAMMER=$!; PIDS+=($HAMMER)
# The generator prepares its packets first.
sleep 22
expect load-01-another-address-still-enrolls "joined as n-" nsx nat-b "$BIN/member" join "$LAB/nat-dl" <"$LAB/nat-late.token"
rss_kb() { awk '/^VmRSS/ {print $2}' "/proc/$FIRST/status"; }
expect load-02-memory-stays-bounded "bounded" bash -c "[ $(rss_kb) -lt 250000 ] && echo bounded at $(rss_kb) kB"
wait $HAMMER
# The requirement is 10,000 handshakes a second from one address.
rate() { awk '/^started/ {print int($2 / 15)}' "$LAB/nat-hammer.log"; }
expect load-03-flood-was-real "flood reached" bash -c "[ $(rate) -ge 10000 ] && echo flood reached $(rate)/s || echo only $(rate)/s"

echo "== two coordinators on one state directory"
nat_rules nat-ra ""
second() {
  ( exec ip netns exec nat-c "$BIN/outsy-control" --listen 0.0.0.0:7446 --state "$CTL" \
      --cert "$CTL/chain.pem" --key "$CTL/key.pem" >>"$LAB/nat-control2.log" 2>&1 ) &
  SECOND=$!; PIDS+=($SECOND)
}
second; sleep 2
expect ha-01-second-redeems-an-invite "joined as n-" nsx nat-a "$BIN/member" join "$LAB/nat-dt" <"$LAB/nat-tablet.token"
kill "$SECOND" 2>/dev/null; sleep 1
expect ha-02-the-first-knows-it-was-redeemed "already redeemed" bash -c "ip netns exec nat-a $BIN/member join $LAB/nat-dx <$LAB/nat-tablet.token 2>&1"
second; sleep 2
kill "$FIRST" 2>/dev/null; sleep 1
desk_up
call ha-03-one-coordinator-gone-nothing-changes Punched

summary
