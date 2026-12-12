// The trust roots verifyReceipt and verifyStatement use for TunnelMind's
// own receipts: the pinned key bundle, the pinned v1 log-key document and
// the v2 pin sets by role. Deep-frozen: a caller holding this module cannot
// edit a pin. Not exported from the package (package.json "exports" names
// only "."), so `@tunnelmindai/receipt-verify/dist/active-pins.js` fails
// with ERR_PACKAGE_PATH_NOT_EXPORTED. The test suite, which imports dist/
// by path, swaps the whole set with _replaceActivePinsForTests, because
// the real pinned keys have no private half here. That swap is reachable
// in-process by anyone who imports this file by path; closing it is a
// precondition of the production v2 pins (pinned-v2.ts
// V2_PRODUCTION_PRECONDITIONS.pinsNotSwappable).

import type { KeyBundle } from './keys.js';
import type { LogKeyDoc } from './log.js';
import { PINNED_KEY_BUNDLE, PINNED_LOG_KEYS } from './pinned-keys.js';
import { PINNED_V2_LOGS, type V2LogPins } from './pinned-v2.js';

export interface ActivePins {
  readonly bundle: KeyBundle;
  readonly logKeys: LogKeyDoc;
  // The role, not the object, decides which rules apply: production pins
  // always pass productionV2Refusal.
  readonly v2: { readonly production: V2LogPins; readonly staging: V2LogPins };
}

function deepFreeze<T>(o: T): T {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o)) deepFreeze(v);
  }
  return o;
}

let current: ActivePins = deepFreeze({
  bundle: PINNED_KEY_BUNDLE,
  logKeys: PINNED_LOG_KEYS,
  v2: { production: PINNED_V2_LOGS.production, staging: PINNED_V2_LOGS.staging },
});

/** The pins in force. Read once per verification, so one call never sees
 *  two pin sets. */
export function activePins(): ActivePins {
  return current;
}

/** TESTS ONLY. Replace the pins in force (deep-frozen copy of what is
 *  given, missing parts kept). Returns the previous set, for restoring. */
export function _replaceActivePinsForTests(next: Partial<{ bundle: KeyBundle; logKeys: LogKeyDoc; v2: Partial<ActivePins['v2']> }>): ActivePins {
  const prev = current;
  current = deepFreeze({
    bundle: next.bundle ?? prev.bundle,
    logKeys: next.logKeys ?? prev.logKeys,
    v2: { production: next.v2?.production ?? prev.v2.production, staging: next.v2?.staging ?? prev.v2.staging },
  });
  return prev;
}

/** TESTS ONLY. Put back a set _replaceActivePinsForTests returned. */
export function _restoreActivePinsForTests(prev: ActivePins): void {
  current = prev;
}
