#!/bin/bash
# Tiny case runner. Each case appends one JSON line to $RESULTS:
#   {"case":"...","status":"pass|fail|blocked","detail":"..."}
RESULTS=${RESULTS:-$LAB/results.jsonl}
PASS=0; FAIL=0; BLOCKED=0

jesc() { python3 -c 'import json,sys; print(json.dumps(sys.stdin.read().strip()))'; }

record() { # record <case> <status> <detail>
  local d; d=$(printf '%s' "$3" | jesc)
  printf '{"case":"%s","status":"%s","detail":%s}\n' "$1" "$2" "$d" >>"$RESULTS"
  case $2 in pass) PASS=$((PASS+1)); echo "  PASS  $1";; fail) FAIL=$((FAIL+1)); echo "  FAIL  $1: $3";; blocked) BLOCKED=$((BLOCKED+1)); echo "  BLOCKED $1: $3";; esac
}

# expect <case> <substring> <command...>: output must contain the substring.
expect() {
  local name=$1 want=$2; shift 2
  local out; out=$("$@" 2>&1)
  if printf '%s' "$out" | grep -qF -- "$want"; then record "$name" pass "$out"; else record "$name" fail "wanted '$want', got: $out"; fi
}

# expect_not <case> <substring> <command...>
expect_not() {
  local name=$1 bad=$2; shift 2
  local out; out=$("$@" 2>&1)
  if printf '%s' "$out" | grep -qF -- "$bad"; then record "$name" fail "unexpected '$bad' in: $out"; else record "$name" pass "$out"; fi
}

# expect_rc <case> <rc> <command...>
expect_rc() {
  local name=$1 want=$2; shift 2
  local out rc; out=$("$@" 2>&1); rc=$?
  if [ "$rc" = "$want" ]; then record "$name" pass "rc=$rc $out"; else record "$name" fail "wanted rc=$want got rc=$rc: $out"; fi
}

blocked() { record "$1" blocked "$2"; }

summary() {
  echo "pass=$PASS fail=$FAIL blocked=$BLOCKED"
  [ "$FAIL" = 0 ]
}
