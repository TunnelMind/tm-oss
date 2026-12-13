<!-- DRAFT public copy: facts and structure only; Josh rewrites public prose before push. -->
# tm-oss — TunnelMind open source

TunnelMind's public, Apache-2.0 code in one repository: the verifiers and the protocol
anyone can run to check a TunnelMind receipt without trusting TunnelMind.

| folder | what | license | came from |
|---|---|---|---|
| `packages/receipt-verify/` | `@tunnelmindai/receipt-verify`, reference verifier for the TunnelMind Receipt Format | Apache-2.0 | TunnelMind/receipt-verify |
| `packages/otel-exporter/` | `@tunnelmindai/otel-exporter`, GenAI agent/tool spans → signed COSE receipts in the log | Apache-2.0 | new |
| `packages/atap/` | ATAP protocol, `@tunnelmindai/atap`, CLI, Python client, witness Action, profiles | Apache-2.0 | TunnelMind/atap |
| `crates/rune-record/` | `rune-record` crate (receipt records), a generated mirror of Rune's crate | Apache-2.0 | TunnelMind/rune-record |
| `crates/wx-receipt-verify/` | `wx-receipt-verify`, public verifier for weather receipts | Apache-2.0 | TunnelMind/wx-receipt-verify |
| `tools/ci/` | path dispatch (`mono.py`), the CI gate (`gate.py`), pinned tool installers ([README](tools/ci/README.md)) | Apache-2.0 (root LICENSE) | new |

Each package keeps its own LICENSE; the root [LICENSE](LICENSE) (Apache-2.0)
covers everything else, including `tools/ci/`. Every imported repo keeps its full
history: each commit's files were moved under its folder, its `v*` tags became
`<package>@<version>` (e.g. `receipt-verify@1.0.0`, `rune-record@0.1.0`) and bare `#123`
references in its messages became `TunnelMind/<old-repo>#123`. The old repositories stay
readable, so old links and commit IDs keep working: `receipt-verify` is archived, and
`atap`, `rune-record` and `wx-receipt-verify` are not archived yet.

How the packages fit together: [ARCHITECTURE.md](ARCHITECTURE.md). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
Security reports: [SECURITY.md](SECURITY.md).

## Commands (from the root)

    just                            list recipes
    just test                       every project's tests
    just test crates/rune-record    one project, by path or by name
    just test changed               projects touched since origin/main
    just lint | fmt-check | ci      the same targets; `ci` = lint + fmt-check + test (what each CI job runs;
                                    `root` here widens to every project, the CI root job does not)
    just affected [base]            which projects a change touches

Projects and their folders are listed in `.github/path-filters.yml`, read by both `just`
and CI. CI runs on GitHub-hosted runners only. Releases: push a `<package>@<version>` tag
(`receipt-verify@*`, `atap@*`); each publish workflow checks the tag against the
package's version and publishes with npm provenance.
