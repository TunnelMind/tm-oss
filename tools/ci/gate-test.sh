#!/usr/bin/env bash
# Proves gate.py is not a false green: each case feeds a `needs` context and checks the verdict.
set -uo pipefail
here=$(dirname "$0"); fails=0
check() { # <want-exit> <label> <json>
  NEEDS_JSON=$3 python3 "$here/gate.py" >/dev/null 2>&1; got=$?
  if [ "$got" = "$1" ]; then echo "ok   $2"; else echo "FAIL $2 (exit $got, want $1)"; fails=$((fails+1)); fi
}
check 0 "all success"            '{"changes":{"result":"success"},"a":{"result":"success"}}'
check 0 "skipped by path filter" '{"changes":{"result":"success"},"a":{"result":"skipped"}}'
check 1 "one failure"            '{"changes":{"result":"success"},"a":{"result":"success"},"b":{"result":"failure"}}'
check 1 "one cancelled"          '{"changes":{"result":"success"},"a":{"result":"cancelled"}}'
check 1 "changes job failed"     '{"changes":{"result":"failure"},"a":{"result":"skipped"}}'
check 1 "empty context"          '{}'
check 1 "garbage"                'not json'
if [ "$fails" != 0 ]; then echo "gate-test: $fails FAIL"; exit 1; fi
echo "gate-test: PASS"
