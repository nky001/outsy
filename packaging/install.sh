#!/bin/bash
# Install, upgrade, rollback and uninstall Outsy.
#   install.sh install <release-dir>   (dir holds outsy, outsyd, outsy-helper)
#   install.sh rollback
#   install.sh uninstall [--purge]
# ROOT=<dir> redirects every path (tests use a scratch root). SKIP_SYSTEMD=1 skips systemctl/useradd.
set -eu
ROOT=${ROOT:-}
HERE=$(cd "$(dirname "$0")" && pwd)
OPT=$ROOT/opt/outsy
BINDIR=$ROOT/usr/local/bin
ETC=$ROOT/etc/outsy
STATE=$ROOT/var/lib/outsy
UNITS=$ROOT/etc/systemd/system
SKIP_SYSTEMD=${SKIP_SYSTEMD:-0}
say() { echo "outsy-install: $*"; }
die() { echo "outsy-install: $*" >&2; exit 1; }
sysd() { [ "$SKIP_SYSTEMD" = 1 ] || systemctl "$@"; }

ids() {
  OUID=$(id -u outsy 2>/dev/null || echo 65534); OGID=$(id -g outsy 2>/dev/null || echo 65534)
}

link_current() { # link_current <release>
  mkdir -p "$BINDIR"
  ln -sfn "$1" "$OPT/current.new"; mv -T "$OPT/current.new" "$OPT/current"
  for b in outsy outsyd outsy-helper; do ln -sfn /opt/outsy/current/$b "$BINDIR/$b"; done
  # a scratch ROOT must resolve /opt/outsy relative to itself
  if [ -n "$ROOT" ]; then for b in outsy outsyd outsy-helper; do ln -sfn "$OPT/current/$b" "$BINDIR/$b"; done; fi
}

do_install() {
  rel=${1:?release dir required}
  [ "$(id -u)" = 0 ] || [ -n "$ROOT" ] || die "run as root"
  for b in outsy outsyd outsy-helper; do [ -x "$rel/$b" ] || die "$rel/$b missing"; done
  if [ -f "$rel/SHA256SUMS" ]; then (cd "$rel" && sha256sum -c SHA256SUMS >/dev/null) || die "checksum mismatch in $rel"; fi
  ver=${RELEASE_LABEL:-$("$rel/outsy" --version | awk '{print $2}')}
  mkdir -p "$OPT/releases" "$ETC" "$STATE" "$UNITS"
  dest=$OPT/releases/$ver
  rm -rf "$dest.tmp"; mkdir -p "$dest.tmp"
  install -m 755 "$rel/outsy" "$rel/outsyd" "$rel/outsy-helper" "$dest.tmp/"
  rm -rf "$dest"; mv "$dest.tmp" "$dest"
  if [ ! -f "$ETC/node.toml" ]; then
    install -m 644 "$HERE/node.toml.template" "$ETC/node.toml.new"
    say "wrote $ETC/node.toml.new: edit it, validate with 'outsy config check --file', rename to node.toml"
  fi
  if [ "$SKIP_SYSTEMD" != 1 ]; then
    id outsy >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin outsy
  fi
  ids
  chown "$OUID:$OGID" "$STATE" 2>/dev/null || true; chmod 700 "$STATE"
  # Config must validate with the NEW binary before it replaces the old one.
  if [ -f "$ETC/node.toml" ]; then
    "$dest/outsy" config check --file "$ETC/node.toml" >/dev/null || die "existing $ETC/node.toml is invalid for $ver; fix it first (nothing was changed)"
  fi
  prev=$(readlink "$OPT/current" 2>/dev/null || true)
  [ -n "$prev" ] && [ "$prev" != "$dest" ] && echo "$prev" >"$OPT/previous"
  for u in outsyd outsy-helper; do
    sed -e "s/@OUTSY_UID@/$OUID/; s/@OUTSY_GID@/$OGID/" "$HERE/systemd/$u.service" >"$UNITS/$u.service"
  done
  link_current "$dest"
  sysd daemon-reload
  if [ "$SKIP_SYSTEMD" != 1 ] && [ -f "$ETC/node.toml" ]; then sysd enable outsy-helper outsyd; sysd restart outsy-helper outsyd; fi
  say "installed $ver (previous: ${prev:-none})"
}

do_rollback() {
  [ -f "$OPT/previous" ] || die "no previous release recorded"
  prev=$(cat "$OPT/previous")
  [ -x "$prev/outsyd" ] || die "previous release $prev is gone"
  cur=$(readlink "$OPT/current")
  link_current "$prev"; echo "$cur" >"$OPT/previous"
  sysd restart outsy-helper outsyd || true
  say "rolled back to $prev; state in $STATE untouched"
}

do_uninstall() {
  sysd disable --now outsyd outsy-helper 2>/dev/null || true
  # Remove exactly what Outsy owns (route proto 201, table inet outsy, owned tun); foreign objects stay.
  if [ -x "$OPT/current/outsy-helper" ] && [ -z "$ROOT" ]; then
    "$OPT/current/outsy-helper" teardown --journal /var/lib/outsy-helper/journal.json || say "teardown reported a problem; run 'outsy-helper status'"
  elif [ -x "$OPT/current/outsy-helper" ] && [ -f "${TEARDOWN_JOURNAL:-/nonexistent}" ]; then
    "$OPT/current/outsy-helper" teardown --journal "$TEARDOWN_JOURNAL"
  fi
  rm -f "$UNITS/outsyd.service" "$UNITS/outsy-helper.service"
  for b in outsy outsyd outsy-helper; do rm -f "$BINDIR/$b"; done
  rm -rf "$OPT"
  sysd daemon-reload
  if [ "${1:-}" = "--purge" ]; then rm -rf "$STATE" "$ETC" "$ROOT/var/lib/outsy-helper"; say "purged config and state"
  else say "kept $ETC and $STATE (use --purge to remove identity and policy)"; fi
}

case "${1:-}" in
  install) shift; do_install "$@";;
  rollback) do_rollback;;
  uninstall) shift; do_uninstall "$@";;
  *) echo "usage: install.sh install <release-dir> | rollback | uninstall [--purge]" >&2; exit 2;;
esac
