<!-- DRAFT public copy: facts and structure only; Josh rewrites public prose before publish. -->
# wx-receipt-verify — architecture

A library and a command-line tool that check TunnelMind's signed weather record offline:
signatures, RFC 3161 timestamps, hash chains, schedules, commit/reveal pairs, settlements
and scores. It makes no network calls and never reads the clock; every time it compares is
one the archive itself states, or the `--as-of` time the caller supplies. README.md lists
every check and how to run it against the published log.

## This folder is a generated mirror

The source of truth is the `wx-receipt-verify` crate in TunnelMind's private tm-weather
repository. `scripts/sync-from-tm-weather.sh sync <commit>` reads that commit with `git archive`,
copies it over this folder, removes files the source no longer has, and records the
commit and each file's sha256 in `TM_WEATHER_SYNC`; `--check` fails if a mirrored file was
edited here. Do not edit mirrored files here (README.md,
`Cargo.*`, `src/`, `tests/`).

The crate is self-contained on purpose: crates.io dependencies only, its own `Cargo.lock`,
no path or workspace keys, so this folder builds on its own.

## Modules

| path | role |
|---|---|
| `src/main.rs`, `src/cli.rs` | the `wx-receipt-verify` binary: `verify <dir> --pubkey … --stations … --tsa-chain …` and `score <dir>`. Exit 0 when no `FAIL` line is left |
| `src/verify.rs` | the checks. Each problem prints one `FAIL <check> <name>: …` line, and every check runs even after an earlier one fails. Signed errata (by the errata key, never the receipt key) turn a covered failure into `KNOWN` |
| `src/receipt.rs` | Receipt v1 verification and the JCS canonicaliser, vendored verify-only from rune-record |
| `src/tsa.rs` | RFC 3161 token checks against the pinned TSA certificate chains |
| `src/score.rs`, `src/market.rs` | the public scoring helper (peak block vs the settled NWS high) and the integer-only Brier and paper P&L arithmetic |
| `src/obs/` | the NWS observation parsing check 9 needs: METAR/SPECI lines, the Daily Climate Report, °C/°F conversion, the running maximum |
| `tests/` | integration tests on fixture archives (`tests/fixtures/`) |
| `scripts/standalone-check.sh` | copies the crate out on its own and builds and tests it `--locked` with no git credentials, as an outsider would |

## Dependencies worth knowing

Runtime: `ring` (SHA-256, Ed25519, the TSA chain's RSA and P-256 checks), `p384` (one
TSA signs with ECDSA P-384 and SHA-512, which ring does not pair), `serde_json_canonicalizer`
(JCS), `serde`, `serde_json`, `base64`, `hex`, `anyhow`. Dev-only: a git
dependency on `TunnelMind/rune-record` at a pinned revision, used by one parity test
(`tests/rune_record_parity.rs`) to prove the vendored verifier agrees with rune-record.
That test is excluded from the published package.

## CI

`just test-wx-receipt-verify` (`cargo test --locked`) and
`just fmt-check-wx-receipt-verify` (`cargo fmt --check`).
