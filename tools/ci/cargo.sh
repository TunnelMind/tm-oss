#!/usr/bin/env bash
# Runs cargo commands for one crate folder.
#   Usage: tools/ci/cargo.sh <crate-dir> '<cargo commands, && joined>'
# Outside CI, on a host that has ~/.crew/coord/build-guard.sh, every build goes through it
# with its own target dir, deleted afterwards (one build at a time, a disk floor).
# In CI, or anywhere without the guard, it runs directly in <crate-dir>.
set -euo pipefail
crate=$(cd "$1" && pwd); cmds=$2
guard=$HOME/.crew/coord/build-guard.sh
if [ -z "${CI:-}" ] && [ -x "$guard" ]; then
  name=$(basename "$crate")
  log=${TM_BUILD_LOG_DIR:-$HOME/.crew/coord/build-logs}/mono-$name-$(date -u +%Y%m%dT%H%M%SZ).log
  mkdir -p "$(dirname "$log")"
  rc=0; "$guard" "$crate/target-just-$$" "$log" -- bash -c "cd '$crate' && $cmds" || rc=$?
  tail -n 25 "$log"; echo "build log: $log"
  exit "$rc"
fi
cd "$crate" && bash -c "$cmds"
