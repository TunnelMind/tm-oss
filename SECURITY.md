<!-- DRAFT public copy: facts and structure only; Josh rewrites public prose before publish. -->
# Security policy

## Reporting a vulnerability

Please report security problems privately, through this repository's
**Security** tab → **Report a vulnerability** (GitHub private vulnerability reporting).
Only the maintainers can read the report. Do not open a public issue for a vulnerability.

Useful things to include: the package and version (or commit), what an attacker can do,
and the smallest input that shows it.

## What is in scope

Everything in this repository:

- the receipt verifiers (`packages/receipt-verify`, `crates/wx-receipt-verify`) and the
  signing library (`crates/rune-record`): a receipt that verifies when it should not, or a
  valid one that fails, is a security bug;
- the ATAP protocol packages, CLI, Python client, witness Action and profiles
  (`packages/atap`);
- the OpenTelemetry exporter (`packages/otel-exporter`);
- the CI and release workflows (`.github/`, `tools/ci/`).

Two folders are generated mirrors of private sources (`crates/rune-record`,
`crates/wx-receipt-verify`); a fix lands at the source first and is then synced here.

## Supported versions

Fixes go to the latest release of each package. Releases are tagged
`<package>@<version>` (RELEASING.md).
