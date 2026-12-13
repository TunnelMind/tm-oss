# TunnelMind EAT Profile

> **Part of TunnelMind — a research house. Facts, not verdicts.**
> Four lenses on one signed corpus: **Scry** (*who is attacking?*) · **Sigil** (*who can you trust?*) · **Tracker** (*who is watching?*) · **GhostRoute** (*where does traffic actually go?*). Exhibits return as Ed25519-signed receipts (RFC 8785 JCS) that verify offline without trusting TunnelMind; the same receipt is the foundation of the accountability kit for agents that spend money (public demo: [tunnelmind.ai/weather](https://tunnelmind.ai/weather)).
> This repo serves: **the open protocol layer.** EAT Profile is CC-BY-4.0 (spec) + Apache-2.0 (reference code). See [tunnelmind.ai](https://tunnelmind.ai).

This repo holds the **TunnelMind EAT Profile v0.1** — an IETF RATS-aligned ([RFC 9711]) Entity Attestation Token serialization for TunnelMind [ATAP receipts](../ATAP-v0.1.md) and their cross-lens enrichments.

The profile is a **serialization over ATAP, not a replacement**: ATAP v0.1.2 remains the canonical receipt format on `data.tunnelmind.ai`. This profile exists so that any relying party already speaking EAT — every confidential-computing platform, TEE vendor, and enterprise security stack that adopts the RATS architecture — can consume a TunnelMind attestation natively without learning ATAP first.

## Status

**DRAFT** — published 2026-05-31. Public-comment window closes **2026-08-29**.

Canonical spec: [`EAT-PROFILE-v0.1.md`](./EAT-PROFILE-v0.1.md) in this repo (the site page `tunnelmind.ai/eat/profile/v0.1` was retired on 2026-08-02 and redirects to `/standards`; the URL stays the profile's identifier inside tokens).
Raw markdown:  [EAT-PROFILE-v0.1.md](./EAT-PROFILE-v0.1.md)
Reference verifier: [`packages/atap/packages/eat-js`](https://github.com/TunnelMind/tm-oss/tree/main/packages/atap/packages/eat-js) in `TunnelMind/tm-oss` (npm `@tunnelmindai/eat`, not published yet).

## What's in scope

- **6 TunnelMind-specific EAT claims** (§9 of the spec):
  - `tunnelmind-attestation-strength-tier` — declared trust root (self-asserted / software / tee-tpm / silicon-root)
  - `tunnelmind-oai-entity-ref` — the OAI of the attested entity (resolves at `tunnelmind.ai/id/{OAI}`)
  - `tunnelmind-behavioral-consistency-score` — Scry's cross-lens consistency signal
  - `tunnelmind-observation-depth` — observation history backing the attestation
  - `tunnelmind-deviation-flags` — named behavioral anomalies
  - `tunnelmind-graph-context` — entity's position in the reputation graph
- **Two serializations**: CBOR/CWT (primary) + JSON/JWT (secondary). Verifier MUST emit both; relying parties MAY accept either.
- **Two submodules**: `atap-receipt` (witness-signed) + `sensor-evidence` (Familiar hardware, reserved for v0.2+).
- **Signing**: EdDSA over Ed25519 for both serializations, using the existing ATAP key material at `tunnelmind.ai/atap/keys` — zero new key infrastructure.

## License

| Component | License |
|---|---|
| Specification (`EAT-PROFILE-v0.1.md`) | CC BY 4.0 |
| Reference code (when published in `packages/eat-js` inside the atap monorepo) | Apache-2.0 |

Open protocol layer per [TunnelMind open-protocol policy](https://tunnelmind.ai/standards) — the format is open, the scoring weights stay closed.

## How to engage

- File an issue on this repo for spec discussion.
- File a PR for typo fixes / clarifications.
- For protocol-level changes, open an issue with `[v0.2]` in the title — substantive changes are deferred to v0.2 per the spec's §1 stability statement.
- Implementation discussion lives on [`TunnelMind/atap` Discussions](https://github.com/TunnelMind/atap/discussions); cross-link from issues here as needed.

## Related

- [ATAP v0.1.2](../ATAP-v0.1.md) — the receipt format this profile serializes.
- [TunnelMind Receipt Format v1.0](https://tunnelmind.ai/standards/receipt-format/v1) — the JSON serialization of the same claim set.
- [OAI v1.0](https://tunnelmind.ai/oai/standard) — the identifier standard for the entities EAT tokens describe.
- [RFC 9711](https://www.rfc-editor.org/rfc/rfc9711.html) — IETF RATS EAT.
- [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334.html) — IETF RATS architecture.
