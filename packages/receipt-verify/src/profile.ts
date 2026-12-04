// testProfile (ADR-052 D7 "Test profile", round 3 R3-2; used by G5 check 3):
// one option that replaces the whole pinned production set with one test
// set and changes nothing else. The caller builds it; no release pins a test
// value, nothing reads it from environment, config, a URL, a receipt or a
// statement, and `valid` is never true under it.
//
// What it carries: the receipt key bundle; v1's test log key document and
// proof URL; v2's test pin set (log_id, log keys, statement keys with the
// iss each is bound to, entries/lookup URL). Not carried yet, because this
// release does not check them: landmarks, the D8 link, the checkpoint
// origin, each key's publication time (D11). They join the profile with the
// code that checks them.
//
// Precondition (Fable review of #10, item 6): this release has no landmarks,
// no `includedBy` on v2, no D11 dating and no D8 link, so a test profile
// exercises only the statement, head, inclusion and lookup paths, and the
// PRODUCTION v2 pins stay empty until those are built
// (pinned-v2.ts V2_PRODUCTION_PRECONDITIONS; the G5 check-1 pin PR sets
// them, and a production pin added before then is refused and fails the
// tests).
//
// Never mixed (checked here): the test logs' ids are
// tunnelmind-receipts-log-test-v<n>, and no key in the profile may equal a
// key pinned for production or staging, in either direction of use.

import type { KeyBundle } from './keys.js';
import type { LogKeyDoc } from './log.js';
import { checkV2Pins, pinKeys } from './log-v2.js';
import { PINNED_V2_LOGS, type V2LogPins } from './pinned-v2.js';
import { PINNED_KEY_BUNDLE, PINNED_LOG_KEYS } from './pinned-keys.js';
import { b64ToBytes } from './bytes.js';
import { bytesEqual } from './merkle.js';

export interface TestProfile {
  /** Printed with every result (`profile_name`). */
  name: string;
  /** Stands in for the pinned receipt key bundle. */
  bundle: KeyBundle;
  /** The frozen test v1 log: its key document and proof URL. */
  v1: { log_keys: LogKeyDoc; proof_url: string };
  /** The test v2 log. */
  v2: V2LogPins;
}

export const TEST_LOG_ID_RE = /^tunnelmind-receipts-log-test-v[1-9][0-9]*$/;

const key = (b64: unknown): Uint8Array | null => {
  try { if (typeof b64 !== 'string') return null; const k = b64ToBytes(b64); return k.length === 32 ? k : null; } catch { return null; }
};

/** Production and staging keys, every role. */
function productionKeys(): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (const k of PINNED_KEY_BUNDLE.keys) { const b = key(k.public_key); if (b) out.push(b); }
  for (const k of PINNED_LOG_KEYS.keys) { const b = key(k.public_key); if (b) out.push(b); }
  out.push(...pinKeys(PINNED_V2_LOGS.production), ...pinKeys(PINNED_V2_LOGS.staging));
  return out;
}

/** null when the profile is usable, else `test_profile_invalid: …` or
 *  `test_profile_mixed: …`. Never throws. */
export function checkTestProfile(p: unknown): string | null {
  try {
    const o = p as TestProfile;
    if (!o || typeof o !== 'object' || typeof o.name !== 'string' || o.name === '') return 'test_profile_invalid: name';
    if (!o.bundle || !Array.isArray(o.bundle.keys) || o.bundle.keys.length === 0) return 'test_profile_invalid: bundle';
    if (!o.v1 || !o.v1.log_keys || !Array.isArray(o.v1.log_keys.keys) || typeof o.v1.proof_url !== 'string') return 'test_profile_invalid: v1';
    if (!TEST_LOG_ID_RE.test(String(o.v1.log_keys.log_id))) return `test_profile_invalid: v1 log_id ${String(o.v1.log_keys.log_id)} is not a test log id`;
    const v2 = checkV2Pins(o.v2);
    if (v2) return `test_profile_invalid: v2 ${v2}`;
    if (!TEST_LOG_ID_RE.test(o.v2.log_id) || o.v2.log_id === o.v1.log_keys.log_id) return `test_profile_invalid: v2 log_id ${o.v2.log_id} is not a test log id of its own`;
    const prod = productionKeys();
    const mine: Uint8Array[] = [];
    for (const k of o.bundle.keys) { const b = key(k?.public_key); if (b) mine.push(b); }
    for (const k of o.v1.log_keys.keys) { const b = key(k?.public_key); if (b) mine.push(b); }
    mine.push(...pinKeys(o.v2));
    if (mine.some((m) => prod.some((q) => bytesEqual(m, q)))) return 'test_profile_mixed: the profile holds a key pinned for production or staging';
    return null;
  } catch (e) {
    return `test_profile_invalid: ${(e as Error).message}`;
  }
}

/** Options a test profile refuses: each would swap or widen a pin, which
 *  voids a G5 check 3 run. */
export const TEST_PROFILE_EXCLUSIVE = [
  'keys', 'keysUrl', 'noFetchKeys', 'inclusion', 'logProofUrl', 'logKeys', 'allowKeyMismatch',
  'unsafeSkipStrengthCeiling', 'unsafeAllowNonIntegers', 'unsafeSkipRevocations', 'log',
] as const;
