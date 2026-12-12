# Releasing from tm-oss

Process notes. Releases are Josh's act; agents never push a release tag. The publish workflows
stay **disabled** in the Actions tab until he turns them on.

"Agents never push a release tag" is policy, not a control, until the last item of
[Before C](#before-c-joshs-settings-checklist) is done: the agents on BEAST use Josh's own `gh`
login, which is an admin and can push a tag, enable a workflow and approve the environment.

## Tag scheme (decided 2026-12-12)

One tag per package release: **`<package>@<version>`**.

- `<package>` is the folder name under `packages/` or `crates/` (`receipt-verify`, `otel-exporter`,
  `atap`, `eat`, `checks`, `rune-record`, `wx-receipt-verify`), not the npm scope. `<version>` is exactly the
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
| `otel-exporter@*` | none yet | `@tunnelmindai/otel-exporter` (0.1.0, not on npm) | – |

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

### Before C: Josh's settings checklist

Settings steps, all Josh's (agents do not change repo settings). Each one closes a gap a security
review found (tm-oss#23, Fable L1 to L4). Do them in order, after A and B and before C.

- [ ] **Environment exists first.** Settings → Environments shows `npm-publish` with Josh as
  required reviewer and the three tag rules of A3. A workflow that names an environment that does
  not exist creates it on its first run, with no reviewer and no tag rule; so C waits until this
  box is checked.
- [ ] **Admin bypass off.** On the `npm-publish` environment, untick "Allow administrators to
  bypass configured protection rules". It is on by default and skips the reviewer wait.
- [ ] **Tag ruleset `*@*`.** Settings → Rules → Rulesets → New tag ruleset: target tags matching
  `*@*`, enforcement Active, rules "Restrict creations", "Restrict updates", "Restrict deletions",
  bypass list Repository admin only. A tag push runs the workflow file of the tagged commit, so a
  tag on a branch commit would run that branch's copy of the checks; the ruleset is what stops
  anyone but Josh making a release tag at all.
- [ ] **Never tag an old commit of `main`.** Every commit of `main` passes the ancestor check, and a
  tag runs that commit's copy of the workflow. Older commits carry weaker copies: `51d20cc` checks
  the tag only on push; `5440bd3` has no environment, runs `npm install` and `npm@latest`, and
  publishes eat too. A ruleset cannot tell an old commit from a new one, so this is Josh's rule
  when he tags: tag only the merged version-bump commit, never a commit of `main` before `eab8ab7`
  (tm-oss#24) or before the version bump it releases.
- [ ] **Main-ancestor check is in.** Both publish workflows refuse a tagged commit that is not an
  ancestor of `refs/remotes/origin/main` (step "Tagged commit is on main"). The full ref matters: git
  looks in `refs/tags/` before `refs/remotes/`, so with the short name `origin/main` a tag of that
  name on a branch commit would pass (`tools/ci/publish-ancestor-test.sh` checks both files).
  Nothing to set; confirm both files on `main` have the step before enabling.
- [ ] **Agents off the admin login.** Give the agents on BEAST a fine-grained token for
  TunnelMind repos with no write on Actions, Workflows, Deployments, Administration or
  Environments, and no bypass on the tag ruleset. Until then the reviewer gate and the ruleset do
  not separate an agent from Josh, and the line at the top of this file is policy only. Contents
  write still lets a token push to `main`, which has no branch protection, so "a commit on main"
  is only as good as who can push there.

**C. Turning publishing on** is Josh's step, after A, B and the checklist above: Actions → the
workflow → Enable workflow.

## Cutting a release (once A–C are done)

1. Bump the version in the package's manifest in a PR. Merge it under the usual rule (green
   `gate` and the reviews). `main` has no branch protection or ruleset today, so "the reviews"
   is practice, not an enforced rule.
   In the same PR, check that the manifest's `repository.url` is
   `git+https://github.com/TunnelMind/tm-oss.git` with `directory` set to the package's folder:
   `npm publish --provenance` refuses (E422) a package whose `repository` is not the repo the
   provenance names.
2. On the merged version-bump commit of `main` (never an older commit, see "Before C"), Josh runs:
   `git tag -a <package>@<version> -m "<package> <version>" && git push origin <package>@<version>`.
3. The workflow waits on the `npm-publish` environment. Josh approves it, and the workflow checks
   the tag against the manifest, tests, and publishes with provenance.
   A manual re-run (`workflow_dispatch`) must also be started on the release tag: the tag check
   runs on every trigger, so a run from a branch fails before anything is published.
4. Check that `npm view @tunnelmindai/<package>@<version> dist.attestations` shows a provenance
   attestation naming `TunnelMind/tm-oss`.
