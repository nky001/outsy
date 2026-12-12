#!/bin/bash
# Release gate: every check that must be green before cutting a release.
# Usage: packaging/release-check.sh [--quick]   (--quick skips tests and packaging)
# Missing optional tools are reported as SKIPPED, never silently ignored; a
# check that runs and fails makes the whole script exit non-zero.
set -u
cd "$(dirname "$0")/.."
quick=0; [ "${1:-}" = "--quick" ] && quick=1
declare -a results
rc=0

run() { # run <name> <cmd...>
  local name=$1; shift
  echo "== $name"
  if "$@"; then results+=("PASS    $name"); else results+=("FAIL    $name"); rc=1; fi
}
need() { command -v "$1" >/dev/null 2>&1; }
skip() { echo "== $1 (skipped: $2)"; results+=("SKIPPED $1 ($2)"); }

run "version consistency" packaging/version-check.sh
run "rustfmt" cargo fmt --all -- --check
run "clippy -D warnings" cargo clippy --workspace --all-targets --locked -- -D warnings
if [ $quick = 0 ]; then
  run "tests" cargo test --workspace --locked
fi
if cargo deny --version >/dev/null 2>&1; then run "cargo-deny" cargo deny check; else skip "cargo-deny" "not installed: cargo install cargo-deny --locked"; fi
if cargo audit --version >/dev/null 2>&1; then run "cargo-audit" cargo audit --deny warnings; else skip "cargo-audit" "not installed: cargo install cargo-audit --locked"; fi
if [ $quick = 0 ]; then
  run "publish order and package list" packaging/publish-order.sh
fi
for s in packaging/*.sh packaging/*/*.sh labs/*.sh labs/lib/*.sh; do
  [ -f "$s" ] || continue
  bash -n "$s" 2>/dev/null || { echo "syntax error: $s"; results+=("FAIL    bash -n $s"); rc=1; }
done

echo; echo "== summary"
printf '%s\n' "${results[@]}"
exit $rc
