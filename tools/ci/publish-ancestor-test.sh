#!/usr/bin/env bash
# Runs the "Tagged commit is on main" step of each publish workflow, as written in the
# file, against a scratch repo where a tag named `origin/main` points at a branch commit
# (tm-oss#24 Fable L1). The step must refuse the branch commit and pass the main commit.
# It also shows the short name `origin/main` would have passed, so the test exercises
# the hazard it guards against.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

git -C "$tmp" init -q -b main
git -C "$tmp" -c user.name=t -c user.email=t@t commit -q --allow-empty -m main
main_sha=$(git -C "$tmp" rev-parse HEAD)
git -C "$tmp" checkout -q -b branch
git -C "$tmp" -c user.name=t -c user.email=t@t commit -q --allow-empty -m branch
branch_sha=$(git -C "$tmp" rev-parse HEAD)
git -C "$tmp" update-ref refs/remotes/origin/main "$main_sha"
git -C "$tmp" tag origin/main "$branch_sha"

# The hazard: the short name resolves to the tag.
if ! (cd "$tmp" && git merge-base --is-ancestor "$branch_sha" origin/main 2>/dev/null); then
  echo "setup: expected the short name origin/main to resolve to the tag"; exit 1
fi

fail=0
for wf in publish-atap publish-receipt-verify; do
  file="$root/.github/workflows/$wf.yml"
  # The step's script: from the merge-base line to the line that ends the `|| { …; }`.
  step=$(awk '/git merge-base --is-ancestor/{on=1} on{print} on&&/exit 1; }/{exit}' "$file" | sed 's/^ *//')
  if [ -z "$step" ]; then echo "$wf: no ancestor step found"; fail=1; continue; fi
  if (cd "$tmp" && GITHUB_SHA=$branch_sha bash -c "$step") >/dev/null 2>&1; then
    echo "$wf: FAIL, a branch commit tagged origin/main passed"; fail=1
  else
    echo "$wf: ok, branch commit refused"
  fi
  if (cd "$tmp" && GITHUB_SHA=$main_sha bash -c "$step") >/dev/null 2>&1; then
    echo "$wf: ok, main commit passes"
  else
    echo "$wf: FAIL, a main commit was refused"; fail=1
  fi
done
exit $fail
