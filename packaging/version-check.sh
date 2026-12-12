#!/bin/bash
# Fails when any packaging file pins a different version than the workspace.
# Templates that take @VERSION@ at build time are checked for that placeholder.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
want=$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version *= *"\(.*\)"/\1/p}' Cargo.toml | head -1)
[ -n "$want" ] || { echo "cannot read workspace version from Cargo.toml" >&2; exit 2; }
bad=0
fail() { echo "MISMATCH $1" >&2; bad=1; }

pin() { # pin <file> <sed-extract-expr> [label]
  [ -f "$1" ] || { fail "$1 missing"; return; }
  got=$(sed -n "$2" "$1" | head -1)
  [ "$got" = "$want" ] || fail "$1: '$got' != '$want'"
}

pin packaging/pypi/pyproject.toml 's/^version *= *"\(.*\)"/\1/p'

# Templates fed by make-manifests.sh / build-deb.sh must keep their placeholder.
for f in packaging/windows/templates/*.tmpl packaging/linux/deb/control.in; do
  case "$f" in *winget.installer*|*winget.locale*|*winget.version*|*scoop*|*choco.nuspec*|*control.in)
    grep -q '@VERSION@' "$f" || fail "$f lost its @VERSION@ placeholder";; esac
done

# Internal path dependencies must pin the same version, or `cargo publish` breaks.
for f in crates/*/Cargo.toml apps/*/Cargo.toml; do
  while read -r line; do
    v=$(echo "$line" | sed -n 's/.*version *= *"\([^"]*\)".*/\1/p')
    [ -z "$v" ] || [ "$v" = "$want" ] || fail "$f: internal dependency pins '$v' (workspace is '$want'): $line"
  done < <(grep -E '^outsy[a-z-]* *= *\{.*path *=' "$f")
done

# Lockfile must carry the same version for workspace members.
if [ -f Cargo.lock ]; then
  lock=$(awk '/^name = "outsy"$/{getline; print; exit}' Cargo.lock | sed 's/version = "\(.*\)"/\1/')
  [ "$lock" = "$want" ] || fail "Cargo.lock: outsy is '$lock', expected '$want' (run cargo update -w)"
fi

[ $bad = 0 ] && echo "version consistent: $want"
exit $bad
