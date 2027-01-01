#!/bin/bash
# Prints the dependency-ordered crates.io publish list and checks every
# publishable crate with `cargo package --list` and `cargo publish --dry-run`.
# This script never uploads: it has no code path that runs `cargo publish`
# without --dry-run. Siblings that are not on crates.io yet cannot be resolved
# by a dry run, so dependents are reported as "waits for <deps>" instead of failing.
set -u
cd "$(dirname "$0")/.."

ORDER=$(cargo metadata --format-version 1 --no-deps | python3 -c '
import json, sys
m = json.load(sys.stdin)
pk = {p["name"]: p for p in m["packages"] if p.get("publish") != []}
# A dev-dependency that names a version has to be on crates.io first too.
deps = {n: sorted({d["name"] for d in p["dependencies"] if d["name"] in pk and (d.get("kind") != "dev" or d["req"] != "*")}) for n, p in pk.items()}
done, out = set(), []
while len(out) < len(pk):
    ready = sorted(n for n in pk if n not in done and all(d in done for d in deps[n]))
    if not ready:
        sys.exit("dependency cycle among: " + ", ".join(n for n in pk if n not in done))
    for n in ready:
        out.append(n); done.add(n)
for n in out:
    print(n, ",".join(deps[n]))
')

echo "publish order (dependencies first):"
i=0
echo "$ORDER" | while read -r name deps; do i=$((i + 1)); printf '%2d. %s%s\n' "$i" "$name" "${deps:+  (needs: $deps)}"; done

rc=0
[ -n "$ORDER" ] || { echo "could not work out the publish order" >&2; exit 1; }
echo
while read -r name deps; do
  echo "== $name"
  cargo package -p "$name" --list --allow-dirty >/dev/null 2>"${TMPDIR:-/tmp}/pkg.err" || { echo "  package list FAILED"; cat "${TMPDIR:-/tmp}/pkg.err"; rc=1; continue; }
  echo "  package list ok ($(cargo package -p "$name" --list --allow-dirty 2>/dev/null | wc -l) files)"
  if [ -z "$deps" ]; then
    cargo publish -p "$name" --dry-run --allow-dirty >/dev/null 2>"${TMPDIR:-/tmp}/pub.err" && echo "  dry-run ok" || { echo "  dry-run FAILED"; tail -5 "${TMPDIR:-/tmp}/pub.err"; rc=1; }
  else
    echo "  dry-run skipped: waits for $deps to exist on crates.io"
  fi
done <<<"$ORDER"
exit $rc
