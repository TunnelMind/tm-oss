# wx-receipt-verify

An offline verifier and scorer for TunnelMind's signed weather record, the
log published at <https://tunnelmind.ai/weather/log/v1/>.

## What it verifies

Every entry in the record is a Receipt v1: a JSON payload, canonicalised
with JCS (RFC 8785), hashed and signed with Ed25519. Most receipts also carry
an RFC 3161 timestamp token from an outside time-stamping authority (TSA)
over the receipt's payload hash. Receipts form one hash chain per stream
(`seq` and `prev`). The verifier checks all of this from the archive files,
the pinned Ed25519 public key and the pinned TSA certificate chains alone.
It makes no network calls and does not read the clock: every time it compares
is one the archive states (a receipt `timestamp`, a TSA genTime, a payload
field).

Each problem is printed on its own `FAIL <check> <name>: …` line, and every
check runs even when an earlier one fails. Things that cannot be checked
offline print as `NOTE …`. A failure covered by a valid signed erratum in
`<dir>/errata/` prints as `KNOWN …` and does not fail the run. An erratum is
valid only if signed by the errata key (`--errata-pubkey`), never by the
receipt key (`--pubkey`), or if it is one of four grandfathered errata
(`GRANDFATHERED_ERRATA` in `src/verify.rs`, matched by exact receipt_id and
payload hash). Any other erratum signed by the receipt key prints
`NOTE erratum <id>: signed by the receipt key, not accepted` and covers nothing.

## The checks

The full rules are in the doc comments on the `check_*` functions in
`src/verify.rs`.

1. **`signature` / `tsa`**: every receipt verifies under Receipt v1 and is signed by the pinned
   key (a valid signature by any other key fails); every RFC 3161 token verifies under one of
   the pinned TSA chains. A receipt with no token is noted as degraded, not failed, except a
   forecast or bet commit whose decision_time (a bet commit's: its forecast commit's) is at or
   after the timestamp rule's cut-over, `2026-11-09T00:00:00Z`, or that has no decision_time:
   that fails `tsa`. A tokenless commit before the cut-over is
   `NOTE degraded: <id> (commit before the timestamp rule)`.
2. **`chain`**: every stream's `seq` is contiguous from 0 and every `prev` link holds.
3. **`schedule` / `station_map`**: every schedule is valid and comes before the slots it
   covers; every commit is for a scheduled station-day, and a TSA-stamped commit was stamped no
   later than its slot's decision_time + 5 minutes; under a founder-signed station map, every mapped station
   has a schedule for every climate day.
4. **`reveal`**: every forecast and bet commit has exactly one matching reveal, whose
   recomputed commitment is the committed one, made after the commit and after the climate
   day's close.
5. **`settlement`**: bet invariants. Every bet commit resolves to an Accepted forecast reveal,
   has a bet reveal on the Accept's side, and that forecast reveal is listed by exactly one
   settlement; every forecast reveal is listed by exactly one settlement and every Accept has
   at least one bet; a settlement lists only reveals of its own station and day; every
   settlement's net = gross − fee (gross and fee recomputed from the fills of every Buy bet),
   and the nets sum to `ledger.json`.
6. **`nws`**: every settlement's source matches the station's configured source (from
   `--stations`, not the receipt's label); NWS settlements have their hit bracket, outcome and
   day-mean scores recomputed from `observed_high_f`.
7. **`twc`**: TWC settlements without an NWS CLI high are our word; they are noted, never
   failed.
8. **`inputs`**: every reveal input is in the manifest by (source, product_id, sha256) and was
   first seen before its slot's scheduled decision_time.
9. **`peak`** ("peak honest"): the running max a reveal's peak block states is recomputed from
   the listed observations in `products/`, and every observation that was available before the
   decision is listed, so a higher reading cannot be left out.
10. **`market_implied`**: the market-implied block is a coherent set of probabilities (each
    `p_bp` ≤ 10000, brackets sum to 10000 ± 1, gap probabilities non-increasing), a bet's
    `market_implied_ref` is the hash of its reveal's block, and `computed_at` falls in the
    window from 5 minutes before to 4 minutes after the slot's scheduled decision_time. The
    block itself is derived from a market book that is not archived, so it is noted as
    derived, never recomputed.
11. **`gate_hash` / `model_record`** (design provenance): a forecast commit's `gate_hash`, when
    present, is 64 lowercase hex characters (the gate file is not public, so only the form is
    checked). Each `wx_model_sha` a commit names has at most one `wx.model_version` record, made
    before (by TSA genTime, else receipt `timestamp`) and with `effective_from` not after the
    decision_time of the earliest commit naming it. A model with no record fails only from
    `MODEL_RECORD_REQUIRED_FROM` (`src/verify.rs`), which is `None` today, so it prints nothing.

## Running it against the published log

The log has no directory listing. Its `files.txt` lists every published path,
so mirror it like this (about 38,000 small files, most of them `products/`):

```sh
base=https://tunnelmind.ai/weather/log/v1
dir=wx-log
mkdir -p "$dir"
curl -fsS "$base/files.txt" -o "$dir/files.txt"
sed "s#^#$base/#" "$dir/files.txt" | wget -q -x -nH --cut-dirs=3 -P "$dir" -i -
```

The verifier reads `receipts/`, `proofs/`, `manifest.json`, `ledger.json`,
`products/` and, if present, `errata/`. The other published files
(`index.json`, `days/`, `archive/`, …) are ignored. The layout is described
in the module doc of `src/verify.rs`.

Then verify and score:

```sh
wx-receipt-verify verify "$dir" \
  --pubkey <ed25519 public key, hex> \
  --stations "$dir/stations.json" \
  --tsa-chain "$dir/tsa/digicert.pem" "$dir/tsa/freetsa.pem"

wx-receipt-verify score "$dir"
```

The public key is published in the log as well (`key.json`, and
`key.public_key_hex` in `index.json`). A key read from the same mirror only
proves that the log is consistent with itself, so pin the key you got from a
source you trust. The same applies to the TSA chains. The publisher's own run
of the verifier is in `verify.txt`.

Full usage:

```text
wx-receipt-verify verify <dir> --pubkey <ed25519 hex> --stations <json> [--tsa-chain <pem>…] [--founder-pubkey <ed25519 hex>] [--errata-pubkey <ed25519 hex>] [--accept-unproven-schedule] [--as-of <RFC 3339 UTC>]
  <dir>/errata/*.json         optional signed errata; a covered FAIL prints as KNOWN
  --stations <json>           {"<station>": {"nws_settled": bool, "lst_offset_hours"?: int}, …}:
                              nws_settled: which settlements check 6 recomputes;
                              lst_offset_hours: the station's standard-time UTC offset
                              check 9 recomputes the running max with
  --founder-pubkey <hex>      the pinned founder key a station_map rule_change's founder_sig
                              must verify under; without it any station_map fails check 3
  --errata-pubkey <hex>       the errata key (not --pubkey) an erratum must be signed by to count
  --accept-unproven-schedule  a schedule with no TSA token is a NOTE, not a check 3 failure
                              (test / offline dev only, never for the public record)
  --as-of <RFC 3339 UTC>      e.g. 2026-11-04T18:00:00Z, given by you, never read from the archive:
                              a slot with no commit whose decision_time + 300 s is after it is
                              NOTE pending, not a check 3 failure
       wx-receipt-verify score <dir>
```

`--as-of` also makes a commit with 0 reveals whose close + 300 s is after it
`PENDING 4 reveal`, not a check 4 failure; and a missing settlement whose
expiration (wx-run's rule: 12:00Z after the day's final CLI, else the one-week
backstop) + 300 s is after it `PENDING 5 settlement`, not a check 5 failure.
The expiration needs the station's `lst_offset_hours` in `--stations`. A
station given `"settlement_rule": "cli-first-final-by-10am-et/1"` expires at
10:00 AM ET after the final CLI instead (14:00Z EDT, 15:00Z EST); absent, or
`cli-latest-final-by-1200z/1`, keeps 12:00Z; any other id is an error. The
ids are proposed, not decided (their names are the owner's). A
`PENDING` line is not a pass: the OK line counts them, `OK: all checks pass
(<p> pending, not yet due)`.

Exit codes for `verify`:

| Code | Meaning |
|------|---------|
| 0 | No `FAIL` line is left; `NOTE`, `PENDING` and `KNOWN` lines never fail the run |
| 1 | Any check failed: one `FAIL <check> <name>: …` line per failure no erratum covers |
| 2 | The archive or the arguments cannot be read; usage on stderr |

`score` prints the Brier and log score of every peak block against the
settled NWS high, as a table followed by one `JSON …` summary line. It needs no
key because it only does arithmetic over the files and trusts them, so run
`verify` first. It exits 0, or 2 when the archive cannot be read.

## `vs-market`: our Brier against the market's, and paper P&L

```sh
wx-receipt-verify vs-market "$dir"
```

`vs-market` scores each settled decision against the `market_implied`
probabilities the same reveal published, and sums paper P&L from the
reveal's own `Accept`. Like `score` it needs no key, trusts the files (run
`verify` first), signs, fetches and writes nothing, and exits 0, or 2 when the
archive cannot be read. It reads only the receipts and prints only numbers
derived from what they already publish: no ticker, price, ask, bid, size or
book.

- A **decision** is a `wx.forecast.reveal` listed in a `wx.settlement`'s
  `reveal_refs`, where the settlement has `observed_high_f` and is not void.
  Its action is `bet` for an `Accept` and `abstain` for a `Reject` (its
  `reason_code` is shown) or a `NoMarket`.
- An **abstain** is a decision where we did not bet. It scores 0 under both
  P&L rules and is counted in `abstains`, never as a win or a loss.
- A **refusal** is a `wx.bet.refused` receipt. It is not a decision; it is
  summed in `refused`.
- A reveal that cannot be scored (not settled, void day, no
  `observed_high_f`, no bracket holding the high, a `p_bp` above 10000, an
  `Accept` bracket out of range) is skipped with its reason and not scored.
- A decision whose reveal has no `market_implied`, or whose market list is not
  the length of our brackets, is scored for ours only and counted
  `no_reference`; it never enters a difference.

Output: one block per station and one `ALL` block, a blank line, and one
`JSON {…}` line with the same numbers. Integers only. The output is public and
holds aggregates only: no per-decision row (no per-decision `brier_mkt_micro`
or `diff_micro`), no `SKIP` row and no per-station-day refusal count. Those are
private-market and stay inside the library's `market::decisions`.

### Definitions (tm-crawl ADR learn-0001, commit b3e9a53)

The arithmetic is copied from learn-0001 at commit `b3e9a53`, which is still
Proposed; a later change there is a follow-up here.

- **B1.1 Brier, in millionths**: `floor(sum((p_bp - 10000*o)^2) / 100)` over
  every bracket, for our `brackets[].p_bp` and for
  `market_implied.bracket_p_bp[].p_bp` (the market's i-th entry is our i-th
  bracket). `diff = ours - market`; negative is good.
- **B1.3 worked vectors**: 222177, 1290000 and 1458677 micro, run as unit
  tests.
- **B2.1 fee**: `fee(n, c) = ceil(7·n·c·(100−c) / 10000)` cents.
- **B2.2 paper P&L**, cents, `pay` = 100 when the side won, else 0:
  `agent-fill` = `count × (pay − limit_cents) − fee_cents`, with the
  decision's `fee_cents` (the gate's per-level sum). Since spec 043 the bet
  books `fills[].fee_cents`, which can differ by a cent or two on a
  multi-level walk, so this sum can differ from the settlements' net by that
  much;
  `taker-1` = `pay − limit_cents − fee(1, limit_cents)`.
- **B3.2 units and means**: a unit is a station-day, a block is a climate
  date. Per unit, over its decisions with a reference, the mean of ours, of
  the market's and of the difference (floor division); then the mean over
  units.
- **B3.3 bootstrap**: the two-sided 95% interval of the mean difference is a
  date-block bootstrap, 10000 resamples, SHA-256 counter-mode draws, `s[250]`
  and `s[9749]`.

**The seed root differs from the loop's.** learn-0001 seeds its bootstrap
with SHA-256 of `learn-0001/bootstrap/1:` + its store's `made_from.root`.
`vs-market` has no store, so R is the lowercase hex SHA-256 of the
newline-joined, ascending, lowercase `payload_hash`es (no `0x`) of the
decisions that have a market reference in that block, and the seed is SHA-256 of
`learn-0001/bootstrap/1:` + R (printed as `seed`). Same method, different
seed: the interval can differ from the loop's within bootstrap noise.

### The D3 floor and the result line

learn-0001's decision D3 publishes aggregates only over at least 20
station-days. A station block with fewer than 20 units prints only
its counts (`n_units` is the station-day count, then `n_blocks`,
`n_decisions`) and the line `not published: under 20 station-days`. The mean,
interval, win rate and P&L sums print only at 20 or more. When any station is
under 20, `ALL` prints only `ALL` and that line, no counts: else `ALL` minus
the published stations would give the withheld one.

A TWC-settled day has no `observed_high_f`, so it gives no row (it is
skipped). KDEN and KHOU trade TWC series now, so their station blocks stop
growing at the NWS days they had before the switch. While either holds any
row and stays under 20, `ALL` prints `not published` too, indefinitely. That
is the safe side of the floor, not a fault.

Each printed block ends in one result line from this closed list:

- `NO EDGE: the market's Brier was lower (95% interval of ours - market above 0)` when `lo95 > 0`;
- `NO EDGE: no Brier difference shown at 95%` when `lo95 <= 0 <= hi95`;
- `OURS LOWER BRIER AT 95%` when `hi95 < 0`, always followed by the fixed sentence
  `A past score, not the learning-loop verdict (learn-0001 needs 100 station-days over 40 dates) and not advice to bet.`
- `not published: under 20 station-days` (the D3 floor above).

It is a past score over settled days. It is not the learning-loop verdict
(learn-0001 needs 100 station-days over 40 dates) and not advice to bet.
`win_pct` is wins / bets; abstains and refusals are counts beside it.

### Publishing (not wired yet)

The intended publish job is tunnelmind-site `scripts/wx-log/publish.mjs`, the
hourly job that already publishes `verify.txt`. It would run
`wx-receipt vs-market <out>` and write `score-vs-market.txt` (the blocks plus
the `JSON` last line), beside `publish.mjs:203`:

```js
const sm = spawnSync(bin, ['vs-market', out], { encoding: 'utf8' })
put('score-vs-market.txt', sm.stdout)
```

**This is not wired yet.** The change to `publish.mjs` and a link on
`src/pages/Weather.jsx` are owner task T008, a tunnelmind-site run, not done.
Nothing new is deployed: the job already runs `wx-receipt`, which has
`vs-market` once it is rebuilt after this merges.

### Parity with `wx-receipt` (maintainers)

Inside the tm-weather workspace, `wx-receipt` keeps the same CLI by calling
this crate. To check that both binaries agree on the live log:

```sh
wx-receipt        verify "$dir" --pubkey <hex> --stations "$dir/stations.json" --tsa-chain "$dir"/tsa/*.pem > a; echo $? > a.code
wx-receipt-verify verify "$dir" --pubkey <hex> --stations "$dir/stations.json" --tsa-chain "$dir"/tsa/*.pem > b; echo $? > b.code
cmp a b && cmp a.code b.code
wx-receipt score "$dir" > c; wx-receipt-verify score "$dir" > d; cmp c d
```

## Out of scope: outcomes and P&L

This tool checks the record's integrity: who signed it, in what order, when it
was timestamped, and whether its numbers agree with each other. It does
**not** check trading outcomes or P&L. Check 5 only tests that the stated
settlement figures are consistent with each other and with `ledger.json`. It
does not check them against an exchange, and it does not report whether the
forecasts made money. `score` reports forecast accuracy (Brier and log score),
not profit.

## Building

Needs Rust 1.88 or later (`rust-version` in `Cargo.toml`). That is sha2
0.11's floor, which p384 0.14's ecdsa brings in; it was 1.85 before
tm-weather#157.

```sh
cargo build --locked
cargo test --locked
scripts/standalone-check.sh   # builds, tests and packages a copy outside any workspace, with no git credentials
```

Every runtime dependency is on crates.io. Receipt v1 verification and the JCS
canonicaliser are vendored, verify-only, in `src/receipt.rs` from the public
[`TunnelMind/rune-record`](https://github.com/TunnelMind/rune-record)
(Apache-2.0; rev in that file's header). rune-record stays a git
dev-dependency for `tests/rune_record_parity.rs`, which checks the copy gives
the same bytes and verdicts.

The test fixtures in `tests/fixtures` hold only published material: day
records copied from the public log and real RFC 3161 tokens with their public
TSA chains (see `tests/fixtures/README`).

## Licence

Licensed under the [Apache License, Version 2.0](LICENSE-APACHE).
