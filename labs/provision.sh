#!/bin/bash
# Build the overlap fixture: tenant, two sites with the SAME LAN prefix, a printer
# at the same address with the same name in each, one roaming laptop that may
# use the workshop printer only. Uses the real CLI for every step.
# Sourced by the scenarios after topo.sh.

provision_policy() {
  rm -rf "$LAB/admin"
  admin network init >/dev/null || return 1
  admin site create workshop --endpoint 10.77.0.2:7443 >/dev/null || return 1
  admin site create home --endpoint 10.77.0.3:7443 >/dev/null || return 1
  admin site export workshop --cidr 192.168.51.0/24 --interface lan0 >/dev/null || return 1
  admin site export home --cidr 192.168.51.0/24 --interface lan0 >/dev/null || return 1
  admin service add workshop printer --addr 192.168.51.50 --port 9100 --dns-sd _pdl-datastream._tcp >/dev/null || return 1
  admin service add home printer --addr 192.168.51.50 --port 9100 --dns-sd _pdl-datastream._tcp >/dev/null || return 1
}

provision_nodes() {
  enroll w gateway gw-workshop workshop || return 1
  enroll h gateway gw-home home || return 1
  enroll l roaming laptop --group operators || return 1
}

provision_grants() {
  admin grant add --to group:operators --action discover --site workshop >/dev/null || return 1
  admin grant add --to group:operators --action connect --site workshop --service printer --proto tcp --port 9100 >/dev/null || return 1
  # The home LAN may reach the workshop printer; nothing else crosses.
  admin grant add --to site-lan:home --action connect --site workshop --service printer --proto tcp --port 9100 >/dev/null || return 1
}

sign_and_deliver() { # sign_and_deliver [lease]
  admin policy sign --lease "${1:-1h}" --out "$LAB/policy.signed.json" >/dev/null || return 1
  deliver "$LAB/policy.signed.json" w h l
}

provision_all() {
  provision_policy && provision_nodes && provision_grants && sign_and_deliver "$@"
}
