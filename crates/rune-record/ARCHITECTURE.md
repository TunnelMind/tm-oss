<!-- DRAFT public copy: facts and structure only; Josh rewrites public prose before publish. -->
# rune-record — architecture

A Rust library: TunnelMind's one canonicaliser (RFC 8785 JCS) and Ed25519 signer and
verifier for signed records. It has no binary and makes no network calls.

## This folder is a generated mirror

The source of truth is `crates/rune-record` in TunnelMind's private Rune repository.
`scripts/sync-from-rune.sh sync <rune-commit>` reads that commit with `git archive`
(never checking it out), applies `scripts/rune-mirror.patch`, and replaces exactly
`src/`, `vectors/receipt-v1/` and `tests/vectors/crawl_record_v1.json`. `RUNE_SYNC`
records the Rune commit, the patch hash and each mirrored file's sha256;
`sync-from-rune.sh --check` reports drift without writing. Do not edit `src/` here.
`docs/MIRROR.md` lists which paths are mirrored and which are public-only.

## Modules

| module | role |
|---|---|
| `receipt_v1` | builds and verifies Receipt v1.0 envelopes. `verify` checks integrity only (well formed, signed by the key it names); `verify_pinned` also checks the signer against a `TrustBundle` (pinned key, expiry, revocations) and checks the signature against the bundle's key, never the embedded one; a receipt whose embedded key is absent (`missing_public_key`) or differs from the bundle's (`key_mismatch`) is refused |
| `receipt_v1::trust` | the `TrustBundle` |
| `receipt_v1::conformance`, `receipt_v1::vectors` | replay the published test vectors in `vectors/receipt-v1/`; optional interop with the JavaScript verifier |
| `receipt` | ADR-001 receipts and `jcs_bytes`, the JCS canonicaliser (via `serde_json_canonicalizer`) |
| `signing` | Ed25519 keys on `ring`. `RuneSigner::load` never creates a key; `load_or_generate` is the explicit generator |
| `manifest` | ADR-002 Rune node manifests; behind the default `manifest` feature, the only user of `toml` |

Receipt-only users take `default-features = false` and skip `manifest` and `toml`.

## Test vectors

- `vectors/receipt-v1/` — one valid receipt and the failure cases (bad timestamp,
  duplicate key, expired, revoked or unknown key, float payload, missing fields, tier too
  high).
- `tests/vectors/jcs.json` — vendored from `packages/receipt-verify`; `tests/jcs_vectors.rs`
  pins its sha256, so a drifted copy fails before any vector runs.
- The JavaScript interop tests skip with a notice when node or a built receipt-verify is
  missing; `TM_REQUIRE_JS_INTEROP=1` makes them fail instead.

## Records kept here

`docs/REVERIFY.md` (and `docs/reverify/`) records a re-verification of the published
weather log with this tree against the revision tm-weather pins. `docs/DIVERGENCE.md` is
an older comparison, superseded by `docs/MIRROR.md`.

## Who uses it

Consumers pin a git revision of the old `TunnelMind/rune-record` repository (README.md);
`crates/wx-receipt-verify` uses it that way as a dev-dependency for one parity test.
Nothing publishes this crate to crates.io.

## CI

`just test-rune-record`: `cargo test --locked`, again with `--no-default-features`, then
`scripts/sync-from-rune.sh --check` (proves `src/` matches `RUNE_SYNC`). There is no format
check: the mirrored source is not rustfmt-clean at its origin either.
