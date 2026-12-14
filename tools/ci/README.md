<!-- DRAFT public copy: facts and structure only; Josh rewrites public prose before publish. -->
# tools/ci

The repository's own CI tooling. Python stdlib and bash only. A change to anything in
this folder runs every project's CI job (it matches the `root` path filter). Licensed
under the repository's root [LICENSE](../../LICENSE) (Apache-2.0).

| file | what it does | used by |
|---|---|---|
| `mono.py` | Path-to-project dispatch. Reads `.github/path-filters.yml`, the same file CI's `changes` job reads. `projects`, `resolve <target>...`, `affected [base] [head]`, `match <path>...` | the `justfile` (`just test <path>`, `just affected`) |
| `gate.py` | The one required check. Reads the `needs` context (env `NEEDS_JSON`) and passes only if every job ended `success` or `skipped`; a failure, a cancel, an empty context or bad JSON fails closed | `gate` job in `.github/workflows/ci.yml` |
| `gate-test.sh` | Tests `gate.py` against fixed `needs` contexts | `just test-root` |
| `publish-ancestor-test.sh` | Runs the "tagged commit is on main" step of each publish workflow, as written in the workflow file, against a scratch repo where a tag named `origin/main` points at a branch commit. The step must refuse the branch commit and pass the main commit | `just test-root` |
| `cargo.sh` | `cargo.sh <crate-dir> '<cargo commands>'`. On a machine with the maintainer's build guard it runs the build through it with its own target dir; in CI, or anywhere else, it runs in the crate dir directly | the crate recipes in the `justfile` |
| `install-just.sh` | Installs `just` at a pinned version, checked against a pinned sha256 | every CI job |
| `install-actionlint.sh` | Installs `actionlint` at a pinned version, checked against a pinned sha256 | `just lint-root` |

Run the root checks locally:

    just lint-root     actionlint, bash -n on these scripts, a parse of the two Python files
    just test-root     gate-test.sh, publish-ancestor-test.sh, and a check that every project
                       has a test recipe

Separate from `ci.yml`, `.github/workflows/osv-scan.yml` scans every lockfile against the
OSV database on each push to `main`, on pull requests to `main`, weekly and on demand. Reviewed exceptions live in
`osv-scanner.toml`.

`tools/ci/trust-files.sh` (the `trust-files` job, pull requests only) flags a PR that edits a
mirror record (`TM_WEATHER_SYNC`, `RUNE_SYNC`), a sync script or patch, or `osv-scanner.toml`:
warnings and a job summary asking for a tree-mode review. It does not fail the build.
