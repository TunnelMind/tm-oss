<!-- DRAFT public copy: facts and structure only; Josh rewrites public prose before publish. -->
# Contributing to tm-oss

Thank you for taking the time. This repository holds TunnelMind's public, Apache-2.0
code. Please read the [Code of Conduct](CODE_OF_CONDUCT.md) first.

## Reporting a problem

- Bugs and questions: open a GitHub issue. Name the package and version.
- Security problems: do not open an issue; see [SECURITY.md](SECURITY.md).

## Making a change

1. Fork the repository and work on a branch, never on `main`.
2. Keep one change per pull request, and keep it inside one package where you can.
3. Run the checks for what you changed (needs [just](https://github.com/casey/just)):

       just test changed          every project your branch touches
       just ci <project>          lint + format check + tests for one project (what CI runs)

4. Open a pull request against `main`.

Two folders are generated mirrors and must not be edited here:
`crates/rune-record/src/` (and its vectors) comes from TunnelMind's Rune repository, and
`crates/wx-receipt-verify/` comes from TunnelMind's weather repository. A hand edit is
overwritten by the next sync (and in `crates/rune-record`, CI's sync check fails on it).
Open an issue instead and we will make the change at the source.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

    <type>(<scope>): <subject>

- `type` is one of `feat fix docs style refactor perf test build ci chore revert`.
- `scope` is optional: the package name, in lowercase (`receipt-verify`, `atap`, ...).
- Keep the subject to 72 characters or fewer.

## How a pull request is merged

A pull request merges only when:

1. CI is green: the `gate` check passed.
2. A maintainer review passed it. TunnelMind runs an AI review (Opus) on every change.
3. Changes that touch security, privacy, keys or signing, the signed receipts log, money,
   auth or anything published also get a separate security review (Fable).

Releases are tagged by the maintainer only (RELEASING.md).

## License

By contributing, you agree that your contribution is licensed under the Apache License
2.0, the license of this repository ([LICENSE](LICENSE)).
