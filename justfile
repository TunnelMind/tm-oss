# The one root entry for lint, format check and tests (plan §3).
#   just test [all | changed[=<base>] | <project> | <path>...]   (same for lint, fmt-check, ci)
#   just affected [base]      projects a change touches (the same rules CI's `changes` job uses)
#   just projects             project names; their folders are in .github/path-filters.yml
#   just baseline             measure Oxlint/Oxfmt (and cargo fmt) findings per project, never fails
# Each project has recipes `test-<p>`, `lint-<p>`, `fmt-check-<p>`; a missing recipe means
# "nothing enforced yet for that project" (see README: tool adoption is one PR per package, D11).

set shell := ["bash", "-euo", "pipefail", "-c"]

mono := "python3 tools/ci/mono.py"

# List the recipes
default:
    @just --list --unsorted

# Project names (folders: .github/path-filters.yml)
projects:
    @{{mono}} projects

# Projects touched by `git diff <base>...HEAD`
affected base="origin/main":
    @{{mono}} affected {{base}}

# Run each target's tests
test *targets="all":
    @just _each test {{targets}}

# Run each target's linters
lint *targets="all":
    @just _each lint {{targets}}

# Check formatting where a formatter is enforced
fmt-check *targets="all":
    @just _each fmt-check {{targets}}

# lint + fmt-check + test: what each CI project job runs
ci *targets="all":
    @just _each lint {{targets}}
    @just _each fmt-check {{targets}}
    @just _each test {{targets}}

[private]
_each task +targets:
    #!/usr/bin/env bash
    set -euo pipefail
    projects=$({{mono}} resolve {{targets}})   # a bad target fails here, not silently in the loop
    for p in $projects; do
      # --show also finds [private] recipes (--summary does not: that was a false green)
      if just --show "{{task}}-$p" >/dev/null 2>&1; then
        echo "== {{task}} $p"; just "{{task}}-$p"
      else
        echo "== {{task}} $p: nothing enforced"
      fi
    done

# ---- root: workflows, the dispatcher, the gate -------------------------------------------

[private]
lint-root:
    tools/ci/install-actionlint.sh "${HOME}/.local/bin" && PATH="${HOME}/.local/bin:$PATH" actionlint
    bash -n tools/ci/*.sh
    python3 -c 'import ast, sys; [ast.parse(open(f).read(), f) for f in sys.argv[1:]]' tools/ci/mono.py tools/ci/gate.py

# The gate's own tests, and: every project has a test recipe, except those in `no_tests`
[private]
test-root:
    tools/ci/gate-test.sh
    tools/ci/publish-ancestor-test.sh
    @ps=$({{mono}} projects); for p in $ps; do \
      [[ " {{no_tests}} " == *" $p "* ]] || just --show "test-$p" >/dev/null 2>&1 || { echo "project $p has no test-$p recipe"; exit 1; }; \
    done
    @echo "every project has tests (exempt: {{no_tests}})"

# Projects with no code to test; test-root fails if any other project lacks test-<p>.
no_tests := ""

# ---- packages (JS / Python) ------------------------------------------------------------------

# The tests import from dist/, so build first (as the old test.yml did).
[private]
test-receipt-verify:
    cd packages/receipt-verify && npm ci --no-audit --no-fund && npm run build && npm test

# The tests verify every statement with the sibling verifier, so build it first.
[private]
test-otel-exporter:
    cd packages/otel-exporter && npm ci --no-audit --no-fund && npm run build:verifier && npm test

# atap is a small monorepo of its own; this runs every suite it has (the old repo's CI ran
# atap-py, the witness dogfood and profiles-validate; the rest are its packages' own tests).
[private]
test-atap:
    cd packages/atap/packages/atap-js && npm ci --no-audit --no-fund && npm test
    cd packages/atap/packages/atap-cli && npm ci --no-audit --no-fund && npm test
    cd packages/atap/packages/eat-js && npm ci --no-audit --no-fund && npm test
    cd packages/atap/packages/atap-py && python3 -m unittest discover -s tests
    cd packages/atap/profiles && npm install --no-audit --no-fund && npm run validate && npm run verify
    cd packages/atap/viewer && npm test
    cd packages/atap/plugins/claude-code && npm test
    cd packages/atap/actions/witness && npm test

# ---- crates (each its own Cargo workspace; tools/ci/cargo.sh adds the local build guard where present) ----------

# src/ is a generated copy of rune's crate: --check proves it matches RUNE_SYNC (hash mode
# without a rune checkout). Not rustfmt-clean at its source either, so no fmt-check here.
[private]
test-rune-record:
    tools/ci/cargo.sh crates/rune-record 'cargo test --locked && cargo test --locked --no-default-features'
    crates/rune-record/scripts/sync-from-rune.sh --check

# Everything but scripts/sync-from-tm-weather.sh, TM_WEATHER_SYNC and ARCHITECTURE.md is a
# generated copy of tm-weather's crate: --check proves it matches TM_WEATHER_SYNC (hash mode without a tm-weather
# checkout), so a direct edit here (a dependabot bump of Cargo.*) fails instead of being reverted
# by the next sync.
[private]
test-wx-receipt-verify:
    tools/ci/cargo.sh crates/wx-receipt-verify 'cargo test --locked'
    crates/wx-receipt-verify/scripts/sync-from-tm-weather.sh --check

# rustfmt-clean at its source HEAD, so enforced from the start.
[private]
fmt-check-wx-receipt-verify:
    cd crates/wx-receipt-verify && cargo fmt --check

# ---- measurement for D11 (Oxlint + Oxfmt adoption, one PR per package) ---------------------

# Count Oxlint / Oxfmt / rustfmt findings per project; reports, never fails
baseline:
    #!/usr/bin/env bash
    set -uo pipefail
    for d in packages/receipt-verify packages/atap; do
      l=$(npx --yes oxlint@1.97.0 --format=unix "$d" 2>/dev/null | grep -c ': ' || true)
      f=$(npx --yes oxfmt@0.82.0 --list-different "$d" 2>/dev/null | grep -c . || true)
      printf '%-28s oxlint findings %4s   oxfmt files to reformat %4s\n' "$d" "$l" "$f"
    done
    for d in crates/rune-record crates/wx-receipt-verify; do
      f=$(cd "$d" && cargo fmt --check 2>/dev/null | grep -c '^Diff in' || true)
      printf '%-28s rustfmt hunks %4s\n' "$d" "$f"
    done
