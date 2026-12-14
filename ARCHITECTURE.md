<!-- DRAFT public copy: facts and structure only; Josh rewrites public prose before publish. -->
# tm-oss — how the pieces fit

Every package here is about one thing: a signed record that anyone can check offline,
without trusting TunnelMind. Each folder has its own README.md and ARCHITECTURE.md; this
page shows how they relate.

| folder | language | role |
|---|---|---|
| `packages/receipt-verify/` | TypeScript | the reference verifier for TunnelMind's Receipt v1 and the receipts log (signatures, pinned keys, revocation, log inclusion, COSE statements) |
| `crates/rune-record/` | Rust | the signing side: JCS canonicaliser, Receipt v1 signer and verifier, Ed25519 keys |
| `crates/wx-receipt-verify/` | Rust | the verifier for the weather agent's published record; its receipt check is a vendored, verify-only copy of rune-record's |
| `packages/otel-exporter/` | TypeScript | turns OpenTelemetry GenAI spans into signed receipts in a receipts log; its JCS and CBOR code is copied unchanged from receipt-verify |
| `packages/atap/` | TypeScript, Python, bash | ATAP, the agent attestation protocol: spec text, `@tunnelmindai/atap`, the `atap-witness` CLI, a Python client, a bash reference verifier, a GitHub Action, a browser viewer and profiles |
| `tools/ci/` | Python, bash | this repository's CI tooling |

## Shared formats

- **JCS (RFC 8785)** is the canonical form every signature covers. receipt-verify's
  `test/vectors/jcs.json` is the reference set; rune-record vendors it and pins its sha256.
- **Receipt v1.0** is signed by rune-record (and by otel-exporter, in TypeScript) and
  verified by receipt-verify, rune-record and wx-receipt-verify. Copies are kept
  byte-compatible on purpose and tested against each other where the README says so.

## Mirrors

`crates/rune-record/` and `crates/wx-receipt-verify/` are generated from TunnelMind's
private repositories by their `scripts/sync-from-*.sh`; each records its source commit
(`RUNE_SYNC`, `TM_WEATHER_SYNC`). Change them at the source.

## CI and releases

One workflow, `.github/workflows/ci.yml`: the `changes` job reads
`.github/path-filters.yml` and runs only the jobs for the folders a change touches; `gate`
is the one required check. `osv-scan.yml` scans every lockfile. Publishing is by
`<package>@<version>` tag only, done by the maintainer (RELEASING.md). See
`tools/ci/README.md`.
