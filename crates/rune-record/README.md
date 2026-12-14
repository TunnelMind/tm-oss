# rune-record

Reference Rust implementation of TunnelMind's signed records: ADR-001 attestation receipts, Receipt v1 envelopes and
ADR-002 Rune node manifests. It is the one canonicaliser (RFC 8785 JCS) and Ed25519 signer that TunnelMind's Rust tools
share, so a receipt made by any of them verifies the same way everywhere.

- `receipt_v1` builds and verifies Receipt v1 envelopes; `receipt_v1::conformance` replays the published test vectors.
- `signing` wraps Ed25519 (ring) keys; `receipt` holds ADR-001 receipts; `manifest` validates ADR-002 manifests.
- JavaScript verifier for the same formats: [receipt-verify](https://github.com/TunnelMind/tm-oss/tree/main/packages/receipt-verify).

Split out of TunnelMind's private Rune repository (history kept) so anyone can build and check the receipt code.
The Rune OS and its mesh stay closed; the record format is public, like the data it attests.

## Where it sits

TunnelMind is a research house (facts, not verdicts) building an accountability kit for teams whose agents spend money:
what the agent saw, when, which rule fired, why, checkable offline, rejected actions included. The Receipt v1 record this
crate signs is the one dialect every part of that kit shares, so one verifier covers all of it: the Data API's exhibits,
tm-crawl's fetch records and the weather agent's forecast, bet and refusal receipts (spec 027; the public demo at
[tunnelmind.ai/weather](https://tunnelmind.ai/weather)).

This repo is generated from `crates/rune-record` in the private Rune repository, at the commit recorded in
[`RUNE_SYNC`](RUNE_SYNC). To change the code, change it in rune, then run `scripts/sync-from-rune.sh` here
(`--check` reports drift without writing). [docs/MIRROR.md](docs/MIRROR.md) lists which paths are synced and which
are public-only.

## Receipts

rune-record is the estate's one Rust implementation of three things:

- **JCS canonicaliser** (RFC 8785): `receipt::jcs_bytes`, backed by `serde_json_canonicalizer`.
- **Receipt v1.0 signer/verifier**: `receipt_v1::sign`, `receipt_v1::verify` (integrity only) and
  `receipt_v1::verify_pinned` (also checks the signer against a `receipt_v1::TrustBundle`).
- **Node-key loader**: `signing::RuneSigner::load` never generates a key (a missing file is an error);
  `RuneSigner::load_or_generate` is the explicit generator.

Consumers pin a git rev or a tagged release, never a floating branch. Receipt-only consumers take
`default-features = false`, which drops the `manifest` feature (ADR-002 validation, the only user of toml and its tree)
and keeps receipts:

```toml
rune-record = { git = "https://github.com/TunnelMind/rune-record", rev = "<sha>", default-features = false }
```

Test vectors: `tests/vectors/jcs.json` is vendored from [receipt-verify](https://github.com/TunnelMind/tm-oss/tree/main/packages/receipt-verify),
the JavaScript verifier. Change it in receipt-verify first, then re-vendor everywhere. `tests/jcs_vectors.rs` pins the
file's sha256 (`81a79410…8cdd`), so a drifted copy fails before any vector runs. The JS interop tests in
`src/receipt_v1/conformance.rs` skip with a notice when node or a built sibling `~/receipt-verify` (`dist/index.js`) is
missing; `TM_REQUIRE_JS_INTEROP=1` makes them panic instead.

Security: `receipt_v1::verify` proves integrity only (the receipt is well-formed and signed by the key it names). The
caller must resolve the returned `key_id`/`public_key` against a pinned key bundle; a valid signature alone does not
say the signer is trusted. `receipt_v1::verify_pinned` does that resolution: it checks the signature against the
`TrustBundle`'s key, never the one the receipt embeds, and applies the bundle's expiry and revocations.

```
cargo test
```

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)).
