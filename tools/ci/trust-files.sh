#!/usr/bin/env bash
# trust-files.sh <base-ref> — flag a pull request that edits a file deciding what this repo trusts.
#
# A mirror's record (TM_WEATHER_SYNC, RUNE_SYNC), the scripts and patch that write and check it, and
# the OSV-Scanner config (whose overrides silence advisories) cannot be judged from the diff alone:
# CI's sync --check runs in hash mode only (it proves the tree matches the record, not that the record
# matches tm-weather or rune), and an osv-scanner.toml override hides findings from the scan that is
# meant to catch them. Such a PR needs a tree-mode review: re-run `sync-from-tm-weather.sh --check` /
# `sync-from-rune.sh --check` against a checkout of the recorded commit, and osv-scanner without the
# config. This lists the files in the job summary and as warnings; it does not fail the build.
# The sync scripts are in the set on purpose: --check excludes them from what it hashes.
set -euo pipefail
base=${1:?usage: trust-files.sh <base-ref>}
TRUST=(
  crates/wx-receipt-verify/TM_WEATHER_SYNC
  crates/wx-receipt-verify/scripts/sync-from-tm-weather.sh
  crates/rune-record/RUNE_SYNC
  crates/rune-record/scripts/sync-from-rune.sh
  crates/rune-record/scripts/rune-mirror.patch
  osv-scanner.toml
  .github/workflows/osv-scan.yml
  tools/ci/trust-files.sh
)
changed=$(git diff --name-only "$base"...HEAD)
hits=()
for f in "${TRUST[@]}"; do
  if grep -qxF -- "$f" <<<"$changed"; then hits+=("$f"); fi
done
if [ "${#hits[@]}" -eq 0 ]; then echo "trust-files: none changed"; exit 0; fi
{
  echo "### Tree-mode review needed"
  echo
  echo "This PR edits files that decide what the repo trusts; a diff-only review is not enough."
  echo "Re-run the mirror's sync \`--check\` against a checkout of the recorded commit, and"
  echo "\`osv-scanner scan --recursive .\` without \`--config\`, before merging (tools/ci/trust-files.sh)."
  echo
  for f in "${hits[@]}"; do echo "- \`$f\`"; done
} >> "${GITHUB_STEP_SUMMARY:-/dev/stdout}"
for f in "${hits[@]}"; do echo "::warning file=$f::trust file changed: needs a tree-mode review (tools/ci/trust-files.sh)"; done
