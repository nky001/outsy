#!/bin/bash
# Acceptance runner: unit and integration tests plus every lab script. Reports
# each area as pass / fail / needs-real-hardware (or "not run" with the reason).
#   labs/results/acceptance.jsonl   one line per case
#   labs/results/<script>.jsonl     raw per-script results
# Usage: acceptance.sh [--skip-cargo] [script ...]   (default: every lab script)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
OUT="$HERE/results"; mkdir -p "$OUT"
export LAB=${LAB:-/tmp/outsy-lab}
SKIP_CARGO=0
[ "${1:-}" = "--skip-cargo" ] && { SKIP_CARGO=1; shift; }
SCRIPTS=("$@")
[ ${#SCRIPTS[@]} -eq 0 ] && SCRIPTS=(static-two-site overlap-and-failures failure-paths operator-workflow relay-control membership nat hybrid tpm operator-safety ops confirm)
: >"$OUT/acceptance.jsonl"

add() { # add <area> <case> <status> <detail>
  python3 - "$OUT/acceptance.jsonl" "$1" "$2" "$3" "$4" <<'PY'
import json, sys
p, area, case, status, detail = sys.argv[1:6]
open(p, "a").write(json.dumps({"area": area, "case": case, "status": status, "detail": detail[:400]}) + "\n")
PY
}

echo "== unit and integration tests"
if [ $SKIP_CARGO = 0 ]; then
  log=$(cd "$ROOT" && cargo test --workspace 2>&1); rc=$?
  total=$(echo "$log" | grep -o '[0-9]* passed' | awk '{s+=$1} END{print s+0}')
  failed=$(echo "$log" | grep -o '[0-9]* failed' | awk '{s+=$1} END{print s+0}')
  if [ $rc = 0 ] && [ "$failed" = 0 ]; then add unit cargo-test-workspace pass "$total tests passed"; else add unit cargo-test-workspace fail "$failed failed: $(echo "$log" | grep -E 'FAILED|panicked' | head -3 | tr '\n' ' ')"; fi
fi

area_of() {
  case $1 in
    relay-*|rly-*|cc-*|ctl-*|dep-*|enroll-*) echo DEP-01;;
    path-*) echo PATH-01;;
    rev-*|exp-*|rst-*|trust-*|enr-*|mem-*|op-*|tok-*|psh-*|adr-*|sdk-*|key-*|nat-*|load-*|ha-*|api-*|hyb-*|clk-*|tpm-*|cert-*|adm-*|cf-*) echo TRUST-01;;
    ops-*|safe-*) echo OPS-01;;
    hw-*) echo HW-01;;
    *) echo LAN-01;;
  esac
}

for s in "${SCRIPTS[@]}"; do
  f="$HERE/$s.sh"
  [ -f "$f" ] || { add meta "$s" fail "script missing"; continue; }
  echo "== $s"
  # Results left by the previous script must never count for this one.
  rm -f "$LAB/results.jsonl"
  flock -o /tmp/outsy-lab.lock timeout -k 10 900 bash "$f" >"$OUT/$s.log" 2>&1 < /dev/null
  rc=$?
  cp "$LAB/results.jsonl" "$OUT/$s.jsonl" 2>/dev/null || { add meta "$s" fail "no results produced"; continue; }
  while IFS= read -r line; do
    c=$(echo "$line" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); print(d["case"])')
    st=$(echo "$line" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); print(d["status"])')
    dt=$(echo "$line" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); print(d["detail"])')
    [ "$st" = blocked ] && st=needs-real-hardware
    add "$(area_of "$c")" "$c" "$st" "$dt"
  done <"$OUT/$s.jsonl"
  # A script that stops early fails the run even when every case so far passed.
  [ $rc = 0 ] || grep -q '"status":"fail"' "$OUT/$s.jsonl" || add meta "$s" fail "stopped early with exit code $rc"
done

# Areas that no script covered are listed, not hidden.
python3 - "$OUT/acceptance.jsonl" <<'PY'
import json, sys, collections
res = sys.argv[1]
ids = [
    ("DEP-01", "Self-hosted bootstrap and relay"),
    ("PATH-01", "Path capacity and migration"),
    ("TRUST-01", "Authentication, revocation and restore"),
    ("OPS-01", "Host change, rollback and recovery"),
    ("LAN-01", "Overlap, discovery and device binding"),
    ("HW-01", "Matter, Thread and BLE"),
]
rows = [json.loads(l) for l in open(res)]
by = collections.defaultdict(lambda: collections.Counter())
for r in rows:
    by[r["area"]][r["status"]] += 1
reasons = {
    "DEP-01": "coordinator/relay/shared-host and egress-allowlist steps need those components and a restricted-egress host",
    "HW-01": "no Matter controller, Thread Border Router or BLE radio in the lab",
}
extra = []
for sid, title in ids:
    if sid not in by:
        extra.append({"area": sid, "case": "(no cases ran)", "status": "not-run", "detail": reasons.get(sid, "no script covers this section yet")})
with open(res, "a") as f:
    for e in extra:
        f.write(json.dumps(e) + "\n")
        by[e["area"]]["not-run"] += 1
print()
print(f"{'area':<10}{'pass':>6}{'fail':>6}{'hardware':>10}{'not-run':>9}  title")
tot = collections.Counter()
for sid, title in ids:
    c = by[sid]
    tot.update(c)
    print(f"{sid:<10}{c['pass']:>6}{c['fail']:>6}{c['needs-real-hardware']:>10}{c['not-run']:>9}  {title}")
u = by.get("unit")
if u:
    tot.update(u)
    print(f"{'unit':<10}{u['pass']:>6}{u['fail']:>6}{0:>10}{0:>9}  cargo test --workspace")
print(f"{'total':<10}{tot['pass']:>6}{tot['fail']:>6}{tot['needs-real-hardware']:>10}{tot['not-run']:>9}")
for r in rows:
    if r["status"] == "fail":
        print("FAIL", r["case"], "-", r["detail"][:160])
sys.exit(1 if any(r["status"] == "fail" for r in rows) else 0)
PY
