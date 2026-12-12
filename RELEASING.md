# Releasing from tm-oss

Process notes. Releases are Josh's act; agents never push a release tag. The publish workflows
stay **disabled** in the Actions tab until he turns them on.

## Tag scheme (decided 2026-12-12)

One tag per package release: **`<package>@<version>`**.

- `<package>` is the folder name under `packages/` or `crates/` (`receipt-verify`, `atap`, `eat`,
  `checks`, `rune-record`, `wx-receipt-verify`), not the npm scope. `<version>` is exactly the
  version in that folder's `package.json` or `Cargo.toml`, semver, with no `v` prefix. Each publish
  workflow refuses a tag that does not match.
- Annotated (`git tag -a receipt-verify@4.0.1 -m "receipt-verify 4.0.1"`). It goes on a commit
  of `main` whose CI `gate` is green, and one tag releases one package.
- **No `v*` tags in this repo.** A bare `v1.2.3` cannot say which package it releases, and no
  workflow here listens for one. Repos that stay separate (Fareseal, ofac-sdn-mirror) keep their
  own `v*` lines.
- Imported history: every old `vX.Y.Z` tag was renamed `<package>@X.Y.Z` by the import
  (`receipt-verify@1.0.0`, `rune-record@0.1.0`). Versions published without a tag in the old repo
  (receipt-verify 2.0.0 and 3.0.0 on npm) are not back-tagged: npm's provenance records their source.
- Crates are tagged the same way. No crate here is published to crates.io, and no workflow
  publishes one.
- The private monorepo `tm` uses the same scheme (`wp-mac@0.3.1`, `checks@0.1.0`).

## Which workflow publishes what

| tag | workflow | npm package | environment |
|---|---|---|---|
| `receipt-verify@*` | `.github/workflows/publish-receipt-verify.yml` | `@tunnelmindai/receipt-verify` | `npm-publish` |
| `atap@*` | `.github/workflows/publish-atap.yml` | `@tunnelmindai/atap` | `npm-publish` |
| `checks@*` | `.github/workflows/publish-checks.yml`, which arrives when `checks` moves here from the private `tm` | `@tunnelmindai/checks` | `npm-publish` |
| `eat@*` | none yet | `@tunnelmindai/eat` (0.1.0-draft, not on npm) | – |

Each workflow builds and tests before `npm publish --access public --provenance`, on a
GitHub-hosted runner only. npm's trusted publishing does not take self-hosted runners, and
provenance needs a public repo.

## `checks` moves here (decided 2026-12-12)

`@tunnelmindai/checks` is an Apache-2.0 public npm package, but its source sits in the private
monorepo `tm` (`packages/checks`). From there it cannot get npm provenance (that needs a public
repo). Its `tm` workflow also runs on `TM_RUNNER` (self-hosted), which npm trusted publishing does
not take. So its next release comes from `tm-oss/packages/checks`, and the `checks` row of setup B
below waits for that move. The move makes the package's private history (8 commits) public, so it
waits on Josh's yes. Until then `tm`'s `publish-checks.yml` stays disabled.

## One-time setup Josh does (npm trusted publishers)

**A. GitHub, once** (TunnelMind/tm-oss → Settings → Environments → New environment):

1. Name: `npm-publish`.
2. Required reviewers: Josh. Leave "Prevent self-review" **off**: Josh pushes the tag, so he
   triggers the run, and with it on he could never approve his own release (it would hang).
3. Deployment branches and tags: "Selected branches and tags". Add tag rules `receipt-verify@*`,
   `atap@*`, `checks@*`. Add no branch rules.
4. Add no secrets. Publishing uses OIDC; there is no `NPM_TOKEN`.

**B. npmjs.com, per package** (signed in as an owner of the `@tunnelmindai` scope → the package →
Settings → Trusted Publisher → GitHub Actions):

| npm package | Organization or user | Repository | Workflow filename | Environment name |
|---|---|---|---|---|
| `@tunnelmindai/receipt-verify` | `TunnelMind` | `tm-oss` | `publish-receipt-verify.yml` | `npm-publish` |
| `@tunnelmindai/atap` | `TunnelMind` | `tm-oss` | `publish-atap.yml` | `npm-publish` |
| `@tunnelmindai/checks` | `TunnelMind` | `tm-oss` | `publish-checks.yml` | `npm-publish` |

- The workflow filename is the file name only, not `.github/workflows/…`.
- All four fields are case-sensitive and must match exactly, or the publish fails with a 404.
- A package has one trusted publisher, so saving this replaces the old repo's
  (TunnelMind/receipt-verify, atap, tunnelmind-checks). From then on only tm-oss can publish it.
- Then, on the same page, set Publishing access to "Require two-factor authentication and
  disallow tokens". With that set, no token anywhere can publish the package.
- `@tunnelmindai/eat` cannot be bound yet, because npm only binds a trusted publisher to a package
  that exists. Its first publish is a manual `npm publish` by Josh when it leaves draft. Bind it
  after that, with an `eat@*` workflow and tag rule.

**C. Turning publishing on** is Josh's step, after A and B: Actions → the workflow → Enable workflow.

## Cutting a release (once A–C are done)

1. Bump the version in the package's manifest in a PR. Merge it under the usual rule (green
   `gate` and the required reviews).
2. On the merged `main` commit, Josh runs:
   `git tag -a <package>@<version> -m "<package> <version>" && git push origin <package>@<version>`.
3. The workflow waits on the `npm-publish` environment. Josh approves it, and the workflow checks
   the tag against the manifest, tests, and publishes with provenance.
   A manual re-run (`workflow_dispatch`) must also be started on the release tag: the tag check
   runs on every trigger, so a run from a branch fails before anything is published.
4. Check that `npm view @tunnelmindai/<package>@<version> dist.attestations` shows a provenance
   attestation naming `TunnelMind/tm-oss`.
