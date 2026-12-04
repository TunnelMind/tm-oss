// Pinned values for receipts log v2 (ADR-052 D5, D7, D9), one pin set per
// log, keyed by log_id. A v2 head, statement or proof is checked only
// against the pin set of the log it names, so a key pinned for one log never
// counts for another (D5 rule 2: a `log` key is bound to exactly one log_id).
//
// production  `tunnelmind-receipts-log-v2`. EMPTY in this release, on
//             purpose: the production v2 log key is not published and signs
//             nothing before the freeze (ADR-052 G5 check 1). Every v2 check
//             against it is refused with `log_not_pinned` before anything is
//             fetched. The release G5 check 1 counts fills it, each value
//             compared byte for byte with the published key document.
// staging     `tunnelmind-log-v2-staging`, the weather-only staging log that
//             data-api serves at https://data.tunnelmind.ai/v2/log since
//             2026-11-28 (data-api docs/LOG-V2-WRITE.md, "a staging log").
//             Values read 2026-11-29 from the staging key files the log was
//             configured from (LOG_V2_KEYS, log-v2-signing-key.pub) and
//             checked equal to what /v2/log/sth serves. Opt in with
//             `log: 'staging'`; results say `profile: 'staging'`. It is not a
//             production proof and its keys are never pinned for production.
//
// A third pin set comes only from the caller, through `testProfile` (G5
// check 3), and is never mixed with these two (statement.ts refuses a test
// profile that reuses any key pinned here).
//
// Frozen deep so no caller can add a key at run time.

import type { AttestationStrength } from './keys.js';

/** A v2 `log` key: signs that log's heads, and nothing else. */
export interface V2LogKey {
  key_id: string;
  /** Standard base64, raw 32-byte Ed25519. */
  public_key: string;
  /** Absent means Ed25519 (D5 rule 4); any other value is refused. */
  alg?: 'Ed25519';
}

/** A `use: "receipt"` key allowed to sign statements into this log: bound
 *  to exactly one issuer URI and one content type (D5 rule 3). */
export interface V2StatementKey {
  key_id: string;
  public_key: string;
  alg?: 'Ed25519';
  use: 'receipt';
  iss: string;
  cty: string;
  /** Ceiling for the inner Receipt v1.0 check (index.ts step 5). The key
   *  document has no such field; when the receipt bundle in use has the
   *  same key_id and key, its entry (with its window and strength) is used
   *  instead. Absent means self-asserted, the lowest tier. */
  attestation_strength?: AttestationStrength;
}

export interface V2LogPins {
  log_id: string;
  log_keys: readonly V2LogKey[];
  statement_keys: readonly V2StatementKey[];
  /** D9 base: GET <entries_url>/{id} (an entry and its proof) and GET
   *  <entries_url>?iss&receipt_id&payload_sha256 (the Q12 lookup). */
  entries_url: string;
}

export const V2_PRODUCTION_LOG_ID = 'tunnelmind-receipts-log-v2';

/** What ADR-052 asks of a verifier before it may prove against the
 *  production v2 log, and whether this release has it. A PRECONDITION OF
 *  THE G5 CHECK-1 PIN PR: production pins stay empty until every flag is
 *  true, each set by the change that builds it. A production pin added
 *  while one is false is refused at run time (`v2_preconditions_unmet`)
 *  and fails test/v2-cose.test.mjs.
 *    landmarks   D7: pinned landmarks per log, the freeze mark, the ceiling,
 *                `pins_invalid`; D8 rule 1 needs a v1 landmark to accept v2
 *    includedBy  D7 / Q12 condition 3: `includedBy` on the v2 proof
 *    d11Dating   D11 layer 1: date a statement by its earliest covering
 *                head (the lookup checks that head, nothing uses its date)
 *    d8Link      D8 rules 2 and 3: the link statement at leaf 0, its keys
 *                checked equal to the pins, `log_not_pinned` for log n+1
 *    pinsNotSwappable  no in-process way to replace a pin: today
 *                active-pins.ts has a test-only swap, reachable by a path
 *                import (Fable round 2 on #10) */
export const V2_PRODUCTION_PRECONDITIONS: Readonly<Record<'landmarks' | 'includedBy' | 'd11Dating' | 'd8Link' | 'pinsNotSwappable', boolean>> = Object.freeze({
  landmarks: false,
  includedBy: false,
  d11Dating: false,
  d8Link: false,
  pinsNotSwappable: false,
});

/** null when production v2 pins may be used, else why not. */
export function productionV2Refusal(pins: { log_keys: readonly unknown[]; statement_keys: readonly unknown[] }): string | null {
  if (pins.log_keys.length === 0 || pins.statement_keys.length === 0) {
    return `log_not_pinned: ${V2_PRODUCTION_LOG_ID} has no pinned keys in this release (ADR-052 G5 check 1 pins them)`;
  }
  const missing = Object.entries(V2_PRODUCTION_PRECONDITIONS).filter(([, v]) => !v).map(([k]) => k);
  return missing.length > 0 ? `v2_preconditions_unmet: production v2 pins need ${missing.join(', ')} first` : null;
}
export const V2_STAGING_LOG_ID = 'tunnelmind-log-v2-staging';

function deepFreeze<T>(o: T): T {
  if (o && typeof o === 'object') {
    for (const v of Object.values(o)) deepFreeze(v);
    Object.freeze(o);
  }
  return o;
}

export const PINNED_V2_LOGS: Readonly<{ production: V2LogPins; staging: V2LogPins }> = deepFreeze({
  production: {
    log_id: V2_PRODUCTION_LOG_ID,
    log_keys: [],
    statement_keys: [],
    entries_url: 'https://data.tunnelmind.ai/v2/log/entries',
  },
  staging: {
    log_id: V2_STAGING_LOG_ID,
    log_keys: [
      { key_id: 'tm-log-2026-11', public_key: 'DNMiBZRSqx4A0zfbs4S4D0qTVnox1cKca1cJ558xNTM=', alg: 'Ed25519' },
    ],
    statement_keys: [
      {
        key_id: 'rune-e178a040',
        public_key: '74QUQ75XdZ0yXHkFGKKXljtvPZtsW7YzBHGEVyNu0V0=',
        alg: 'Ed25519',
        use: 'receipt',
        iss: 'https://tunnelmind.ai/agents/wx',
        cty: 'application/vnd.tunnelmind.wx-receipt+json',
        // What wx-run's receipts claim (rune-record, `software`).
        attestation_strength: 'software',
      },
    ],
    entries_url: 'https://data.tunnelmind.ai/v2/log/entries',
  },
});
