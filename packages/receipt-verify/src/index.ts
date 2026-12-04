// @tunnelmindai/receipt-verify — reference verifier for the TunnelMind
// Receipt Format v1.0 (spec §4 + §8; https://tunnelmind.ai/standards/receipt-format/v1).
// Dialect: the v1.0 envelope — Ed25519 (standard base64, never base64url)
// over JCS(receipt minus `payload` minus `signature.value`); JCS refuses a
// lone surrogate (see jcs.ts), so such a receipt fails, never collides.
// Trust: ONLY the key bundle (opts.keys > fetched opts.keysUrl > the pinned
// bundle in pinned-keys.ts) and the revocation feed. Everything inside the
// receipt — its embedded public_key included — is attacker-controlled and is
// compared against the bundle, never verified against. Ceiling rule: the
// claimed attestation_strength must be one of the four tiers and at most the
// signing key's declared strength. Fails closed: every unresolved key,
// failed fetch, malformed field or thrown primitive is an error and
// `valid` is false; only chain sanity without `previous` is a warning.
// Callers: verifyReceipt() is the public API; scripts/verdict-lib wraps it
// for verdict receipts. Zero deps; WebCrypto + fetch (Node ≥20, Workers, Deno, Bun).

import { canonicalize, canonicalizeBytes, parseJsonStrict, type JsonValue } from './jcs.js';
import {
  fetchKeyBundle,
  resolveKey,
  type KeyBundle,
  type SigningKeyEntry,
  keyUsableAt,
  type AttestationStrength,
} from './keys.js';
import { activePins } from './active-pins.js';
import { b64ToBytes, signatureBytes, toAB } from './bytes.js';
import {
  fetchRevocations,
  isKeyRevoked,
  isReceiptRevoked,
  type RevocationFeed,
} from './revocation.js';
import {
  verifyReceiptInclusion,
  fetchInclusionProof,
  LogProofUnavailable,
  type InclusionProof,
  type LogKeyEntry,
  type LogKeyDoc,
  type LogStatus,
  type LogKeyMode,
  type SignedTreeHead,
} from './log.js';
import {
  checkV2Pins,
  fetchV2Entry,
  lookupV2,
  verifyV2Earliest,
  verifyV2Inclusion,
  V2ReadUnavailable,
  type V2SignedTreeHead,
} from './log-v2.js';
import { productionV2Refusal, type V2LogPins, type V2StatementKey } from './pinned-v2.js';
import { checkStatement, statementId, CTY_RECEIPT } from './statement.js';
import { checkTestProfile, TEST_PROFILE_EXCLUSIVE, type TestProfile } from './profile.js';
import { leafHash, bytesEqual } from './merkle.js';

const subtle = globalThis.crypto.subtle;

export const RECEIPT_VERSION = '1.0';

const STRENGTH_RANK: Record<AttestationStrength, number> = {
  'self-asserted': 0,
  software:        1,
  'tee-tpm':       2,
  'silicon-root':  3,
};

// ── Types ─────────────────────────────────────────────────────────────────────

export interface ReceiptSignature {
  algorithm: 'Ed25519';
  key_id: string;
  public_key: string; // base64 raw 32-byte Ed25519
  value: string;      // base64 Ed25519 signature
}

export interface ReceiptChain {
  previous_receipt_hash: string | null;
  sequence: number;
}

export interface ReceiptSource {
  lens: string;
  endpoint: string;
  node_id: string;
}

export interface Receipt {
  receipt_version: string;
  receipt_id: string;
  timestamp: string;
  timestamp_proof?: { method: string; [k: string]: unknown };
  source: ReceiptSource;
  subject?: string;
  /** Required and validated: one of the four tiers, or the receipt is invalid. */
  attestation_strength: AttestationStrength;
  payload_hash: string;
  payload: JsonValue;
  chain: ReceiptChain;
  signature: ReceiptSignature;
  extensions?: Record<string, unknown>;
}

export interface VerifyOptions {
  /** Provide a pre-fetched key bundle. If omitted, the verifier fetches
   *  `keysUrl` when given, else uses the pinned PINNED_KEY_BUNDLE. */
  keys?: KeyBundle;
  /** Never fetch `keysUrl`; fall back to the pinned bundle. The embedded
   *  public_key is never trusted on its own. */
  noFetchKeys?: boolean;
  /** Fetch the key bundle from this URL (e.g., self-hosted issuer). */
  keysUrl?: string;
  /** Provide a pre-fetched revocations feed. If omitted, the verifier fetches
   *  `revocationsUrl` (default https://tunnelmind.ai/.well-known/receipt-revocations.json);
   *  a failed fetch makes the receipt invalid. Offline callers pass this. */
  revocations?: RevocationFeed;
  /** UNSAFE: disables revocation checking, so a receipt signed by a revoked
   *  or compromised key verifies. Offline callers should pass `revocations`
   *  instead. */
  unsafeSkipRevocations?: boolean;
  /** UNSAFE: disables the attestation-strength ceiling (§4 step 5), so a
   *  receipt claiming a strength above its signing key's verifies. The
   *  four-tier validation still runs. Exists for scripts/verdict-lib, whose
   *  verdict receipts carry no ceiling contract. */
  unsafeSkipStrengthCeiling?: boolean;
  /** UNSAFE: disables the rule that every number in the receipt is a
   *  JS-safe integer (rune-record check_numbers, receipt_v1.rs:67-80), so a
   *  float or an integer beyond ±(2^53-1) verifies. Exists for
   *  scripts/verdict-lib, whose verdict receipts carry float weights
   *  (tier.js:38-41). */
  unsafeAllowNonIntegers?: boolean;
  /** Override the well-known revocations URL. */
  revocationsUrl?: string;
  /** When the receipt's embedded public_key differs from the bundle key for
   *  its key_id, accept it (with a warning) only if that public_key is
   *  another key in the same bundle that is active or rotated and whose
   *  [created_at, rotation_after] window covers the receipt timestamp; the
   *  signature is then verified against that bundle key. A key absent from
   *  the bundle is never accepted. Use during rotation-overlap windows. */
  allowKeyMismatch?: boolean;
  /** The receipt this one claims to follow. When given, chain mismatches are
   *  errors: `chain.previous_receipt_hash` must equal the SHA-256 of the
   *  previous receipt's signature.value string (UTF-8), '0x'-prefixed hex;
   *  this matches scry-server receipt_v1.js:203-205 and data-api
   *  receipt-v1.js:135-137. `chain.sequence` must be previous's + 1. */
  previous?: Receipt;
  /** Custom fetch (e.g., for offline tests). */
  fetcher?: typeof fetch;
  /** Transparency-log inclusion from a proof you already hold (offline
   *  callers, other logs): `sth` (else `proof.sth`) must verify under the
   *  pinned `logKeys` (never the receipt bundle), match the proof, and the
   *  audit path must lead from the receipt's recomputed leaf to the signed
   *  root. A failed proof is always an error. `logKeys` may be the log's key
   *  document (e.g. PINNED_LOG_KEYS) instead of a key array. See log.ts.
   *  Without it, see `requireInclusion`. */
  inclusion?: {
    proof: InclusionProof;
    sth?: SignedTreeHead;
    logKeys: LogKeyEntry[] | LogKeyDoc;
    /** Refuse an STH that names no signature.key_id. */
    requireKeyId?: boolean;
    logId?: string;
  };
  /** Inclusion is required by default (4.0.0): a receipt that is not proven
   *  in the transparency log is invalid. With no `inclusion` given and the
   *  pinned key bundle in use, the proof is fetched from `logProofUrl` by
   *  receipt_id and checked under PINNED_LOG_KEYS; a failed fetch (a
   *  receipt not sequenced yet, for one) is an error. With `keys` or
   *  `keysUrl` (another issuer) nothing is fetched: pass `inclusion`.
   *  UNSAFE to set false: the signature is then checked but log membership
   *  is NOT, so a receipt the issuer never logged verifies; `result.log.status`
   *  reports `not_checked`. */
  requireInclusion?: boolean;
  /** Override the proof endpoint used when `inclusion` is not given
   *  (default DEFAULT_LOG_PROOF_URL). Fetched with `fetcher`. */
  logProofUrl?: string;
  /** The log's key document for the default fetch path, in place of
   *  PINNED_LOG_KEYS: e.g. the document served at LOG_KEYS_URL after a
   *  log-key change, so heads under the new key verify without a new release.
   *  Trusted only as far as it chains back to the pins: its first key must be
   *  a pinned receipt key, each later key needs a hand-over signed by the key
   *  before it (checkLogKeyDoc), and its log_id must be the pinned log's.
   *  Anything else fails inclusion; a bare key array (no anchor) is refused
   *  before anything is fetched. */
  logKeys?: LogKeyDoc;
  /** The Q12 v2 lookup (ADR-052 D9, Q12 pick (a)): when the v1 proof fetch
   *  says `pending` or `absent`, ask receipts log v2 for this receipt's
   *  statement by (iss, receipt_id, payload_sha256), check it in full
   *  (verifyStatement's checks, payload byte-equal to JCS of this receipt)
   *  and prove it under a pinned v2 log key. Only for a receipt under the
   *  pinned bundle (the id-privacy rule), with the iss the pinned v2 keys
   *  bind its key to, never one read from the receipt. Off by default in
   *  this release: the route is not deployed (2026-11-29). With production
   *  v2 pins still empty it reports `log_not_pinned`; under `testProfile`
   *  it asks the profile's v2 log. */
  v2Lookup?: boolean;
  /** G5 check 3: swap every pinned trust root (receipt bundle, v1 log keys
   *  and proof URL, v2 pins) for this test set, change nothing else, and
   *  never report `valid: true`. Refused together with keys, keysUrl,
   *  noFetchKeys, inclusion, logProofUrl, logKeys, allowKeyMismatch and the
   *  unsafe* options. See profile.ts. */
  testProfile?: TestProfile;
}

export interface VerifyResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  /** Receipt metadata extracted on best-effort basis (may be undefined if parse fails). */
  receipt_id?: string;
  key_id?: string;
  attestation_strength?: AttestationStrength;
  /** Transparency-log status (log.ts LogStatus): `included` (proven under a
   *  pinned log key), `pending` (logged, not in a signed head yet: verify
   *  again later), `absent` (the log has no record), `failed` (a proof did not
   *  verify), or `not_checked` (no proof). Every status
   *  but `included` is an error unless requireInclusion was false. */
  log: {
    status: LogStatus; tree_size?: number; leaf_index?: number; log_key_id?: string; log_key?: LogKeyMode; sth_timestamp?: string;
    /** Set when the answer came from receipts log v2 (the Q12 lookup). */
    log_id?: string; via?: 'v2_lookup'; earliest_sth_timestamp?: string;
  };
  /** Which trust roots were used: `production` (the pinned set) or `test`
   *  (a testProfile, named in profile_name). Always present, so absence is
   *  never the production signal. */
  profile?: 'production' | 'test';
  profile_name?: string;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function bytesToHex(buf: ArrayBuffer | Uint8Array): string {
  const arr = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(arr).map((x) => x.toString(16).padStart(2, '0')).join('');
}

async function sha256HexPrefixed(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  return '0x' + bytesToHex(await subtle.digest('SHA-256', bytes));
}

/** Spec §3 step 2: the signed bytes are JCS(receipt minus `payload` minus
 *  `signature.value`). Every other field — unknown ones included — stays, so
 *  the issuer and this verifier sign/verify the same bytes; dropping a field
 *  here would let an attacker add it unsigned. */
function buildSigningObject(receipt: Receipt): JsonValue {
  const { payload: _payload, signature, ...rest } = receipt;
  const { value: _value, ...sigNoValue } = signature;
  void _payload; void _value;
  return { ...rest, signature: sigNoValue } as unknown as JsonValue;
}

// ── Main entry point ──────────────────────────────────────────────────────────

/**
 * Verify a TunnelMind Receipt v1.0 against the published spec.
 *
 * `receipt` is untrusted input (any shape; never throws, every defect is an
 * error string). Returns valid=true only when `errors` is empty; every check
 * runs even after an earlier failure so one call reports every defect, except
 * a wrong receipt_version, which returns at once (nothing else is defined).
 *
 * Performs:
 *   1. version check; required fields; every number a JS-safe integer
 *   2. payload_hash recompute
 *   3. key_id resolution against the key bundle (keys > keysUrl > pinned),
 *      plus the key's status + [created_at, rotation_after] window check
 *   4. signature reconstruction + Ed25519 verify against the bundle's public_key
 *   5. attestation-strength ceiling rule
 *   6. optional revocation check (key + receipt)
 *   7. chain sequence sanity (warn-only); with opts.previous, the hash link
 *      and sequence+1 are checked and mismatches are errors
 *   8. transparency-log inclusion under pinned log keys (result.log.status):
 *      opts.inclusion, else a proof fetched by receipt_id (pinned bundle
 *      only); anything but `included` is an error unless requireInclusion:
 *      false; result.log.sth_timestamp is the proving head's signed date
 */
/** Push one error per number anywhere in `v` that fails Number.isSafeInteger
 *  (-0 passes). Mirrors rune-record check_numbers. */
function checkNumbers(v: unknown, errors: string[]): void {
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) errors.push(`number ${String(v)} is not a JS-safe integer`);
  } else if (v && typeof v === 'object') {
    for (const x of Object.values(v)) checkNumbers(x, errors);
  }
}

/** verifyReceipt over raw receipt text. Never throws: a repeated member name
 *  at any depth gives `duplicate key "<name>"` (JSON.parse would silently keep
 *  the last one), any other parse error gives `receipt JSON: <message>`. */
export async function verifyReceiptJson(
  text: string,
  opts: VerifyOptions = {},
): Promise<VerifyResult> {
  let parsed: JsonValue;
  try {
    parsed = parseJsonStrict(text);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    const error = msg.startsWith('duplicate key "') ? msg : `receipt JSON: ${msg}`;
    return { valid: false, errors: [error], warnings: [], log: { status: 'not_checked' }, profile: opts.testProfile !== undefined ? 'test' : 'production' };
  }
  return verifyReceipt(parsed as unknown as Receipt, opts);
}

/** A log key document (`{ log_id, keys: [...] }`), the only form `logKeys`
 *  takes: verifyReceiptInclusion anchors a document on the pinned receipt
 *  keys, but trusts a bare key array as given. */
function isKeyDocument(v: unknown): v is LogKeyDoc {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && Array.isArray((v as { keys?: unknown }).keys);
}

/** Verify one receipt (steps above). Never throws: anything that would
 *  (a receipt nested too deep to walk, a hostile option value) is returned
 *  as an error with valid false. */
export async function verifyReceipt(
  receipt: Receipt,
  opts: VerifyOptions = {},
): Promise<VerifyResult> {
  try {
    return await verifyReceiptUnguarded(receipt, opts);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return { valid: false, errors: [`receipt could not be checked: ${msg}`], warnings: [], log: { status: 'not_checked' }, profile: opts?.testProfile !== undefined ? 'test' : 'production' };
  }
}

async function verifyReceiptUnguarded(
  receipt: Receipt,
  opts: VerifyOptions,
): Promise<VerifyResult> {
  const errors: string[]   = [];
  const warnings: string[] = [];
  const out: VerifyResult = { valid: false, errors, warnings, log: { status: 'not_checked' }, profile: 'production' };

  // testProfile: the test set stands in for every pin; nothing else changes.
  const profile = opts.testProfile;
  if (profile !== undefined) {
    out.profile = 'test';
    if (profile && typeof profile.name === 'string') out.profile_name = profile.name;
    const clash = TEST_PROFILE_EXCLUSIVE.filter((k) => k !== 'log' && (opts as Record<string, unknown>)[k] !== undefined);
    if (opts.requireInclusion === false) clash.push('requireInclusion' as never);
    if (clash.length > 0) {
      errors.push(`test_profile_exclusive: testProfile cannot be combined with ${clash.join(', ')}`);
      return out;
    }
    const why = checkTestProfile(profile);
    if (why) { errors.push(why); return out; }
    warnings.push(`TEST profile ${profile.name}: valid is never true under a test profile`);
  }
  const active = activePins();
  const pinnedBundle: KeyBundle = profile ? profile.bundle : active.bundle;
  const pinnedLogKeys: LogKeyDoc = profile ? profile.v1.log_keys : active.logKeys;
  const logProofUrl = profile ? profile.v1.proof_url : opts.logProofUrl;

  if (!receipt || typeof receipt !== 'object') {
    errors.push('receipt must be a non-null object');
    return out;
  }

  out.receipt_id           = receipt.receipt_id;
  out.key_id               = receipt.signature?.key_id;
  out.attestation_strength = receipt.attestation_strength;

  // 1. Version
  if (receipt.receipt_version !== RECEIPT_VERSION) {
    errors.push(
      `receipt_version: expected ${RECEIPT_VERSION}, got ${String(receipt.receipt_version)}`,
    );
    return out;
  }

  // Both fields are required by the format. A missing public_key used to skip
  // the bundle-mismatch check below, and a missing receipt_id skipped the
  // receipt revocation check, so either let a signed receipt pass short.
  if (typeof receipt.signature?.public_key !== 'string') {
    errors.push('signature.public_key: required string');
  }
  if (typeof receipt.receipt_id !== 'string') {
    errors.push('receipt_id: required string');
  }
  // Numbers: rune-record refuses any number that is not a JS-safe integer,
  // because floats and big integers do not round-trip across languages.
  if (!opts.unsafeAllowNonIntegers) checkNumbers(receipt, errors);

  // 2. payload_hash
  try {
    const computed = await sha256HexPrefixed(toAB(canonicalizeBytes(receipt.payload)));
    if (computed !== receipt.payload_hash) {
      errors.push(`payload_hash mismatch: computed ${computed}, claimed ${receipt.payload_hash}`);
    }
  } catch (e) {
    errors.push(`payload canonicalization failed: ${(e as Error).message}`);
  }

  // 3. Key resolution. The signature is bound to the KEY BUNDLE, never to the
  // receipt's embedded public_key: anyone can embed their own key and sign,
  // so trusting it would accept any self-signed forgery. Bundle precedence:
  // opts.keys > fetched opts.keysUrl > the pinned bundle shipped with the
  // package (so the default path needs no network).
  const keyId = receipt.signature?.key_id;
  let bundle: KeyBundle | null = null;
  let resolvedKey: SigningKeyEntry | null = null;
  if (typeof keyId !== 'string' || keyId === '') {
    errors.push('signature.key_id: required non-empty string');
  } else {
    try {
      bundle = opts.keys
        ?? (opts.keysUrl && !opts.noFetchKeys
          ? await fetchKeyBundle({ url: opts.keysUrl, fetcher: opts.fetcher })
          : pinnedBundle);
      resolvedKey = resolveKey(bundle, keyId);
      // allowKeyMismatch never rescues an unresolved key_id.
      if (!resolvedKey) errors.push(`signature.key_id ${keyId} not present in key bundle`);
    } catch (e) {
      errors.push(`key bundle fetch failed: ${(e as Error).message}`);
    }
  }
  // The key used for steps 4–5: the resolved bundle key, or under
  // allowKeyMismatch another bundle entry matched by public_key; never the
  // embedded key. Errors above don't clear it, so the signature is still
  // checked and reported against the bundle key.
  let signingKey: SigningKeyEntry | null = resolvedKey;
  const tsMs = Date.parse(receipt.timestamp);
  if (resolvedKey && bundle) {
    if (!Number.isFinite(tsMs)) {
      errors.push(`timestamp: not a valid date: ${String(receipt.timestamp)}`);
    } else if (typeof receipt.signature.public_key === 'string'
        && receipt.signature.public_key !== resolvedKey.public_key) {
      // The named key A's status/window is deliberately not checked here: B is the signer.
      const embedded = receipt.signature.public_key;
      const alt = opts.allowKeyMismatch
        ? bundle.keys.find((k) => k.key_id !== keyId && k.public_key === embedded
            && keyUsableAt(k, tsMs) === null)
        : undefined;
      if (alt) {
        signingKey = alt;
        warnings.push(
          `receipt names key_id ${keyId} but its public_key is bundle key ${alt.key_id}; verified against ${alt.key_id}`,
        );
      } else {
        errors.push(
          `key bundle public_key for ${keyId} does not match the receipt's embedded public_key`,
        );
      }
    } else {
      // Window check applies to the key the receipt resolves to, flag or not.
      const why = keyUsableAt(resolvedKey, tsMs);
      if (why) errors.push(why);
    }
  }

  // 4. Signature, verified against the selected bundle key only.
  if (!receipt.signature?.algorithm || receipt.signature.algorithm !== 'Ed25519') {
    errors.push(`unsupported signature algorithm: ${String(receipt.signature?.algorithm)}`);
  } else if (signingKey) {
    try {
      const pubBytes = b64ToBytes(signingKey.public_key);
      if (pubBytes.length !== 32) {
        errors.push(`key bundle public_key: expected 32 raw bytes, got ${pubBytes.length}`);
      } else {
        const pubKey = await subtle.importKey(
          'raw', pubBytes,
          { name: 'Ed25519' },
          false, ['verify'],
        );
        const sig = signatureBytes(receipt.signature.value);
        const ok  = await subtle.verify(
          'Ed25519', pubKey, sig,
          toAB(canonicalizeBytes(buildSigningObject(receipt))),
        );
        if (!ok) errors.push('Ed25519 signature did not verify');
      }
    } catch (e) {
      errors.push(`signature verification failed: ${(e as Error).message}`);
    }
  }

  // 5. Attestation-strength ceiling. The claimed value must be one of the
  // four tiers, checked with Object.hasOwn: a bare STRENGTH_RANK[x] lookup
  // would rank an unknown value -1 (below every ceiling) and a prototype
  // name ("constructor") as a function, which no ceiling exceeds. A key whose
  // own attestation_strength is not a tier ranks -1, so every claim exceeds it.
  // A key with no (or null) attestation_strength ranks as self-asserted, the
  // lowest tier: an issuer that never stated a strength gets no more than
  // that. (It used to skip the ceiling, so any tier passed.)
  const claimedStrength: unknown = receipt.attestation_strength;
  const rankOf = (s: unknown): number =>
    typeof s === 'string' && Object.hasOwn(STRENGTH_RANK, s) ? STRENGTH_RANK[s as AttestationStrength] : -1;
  if (rankOf(claimedStrength) < 0) {
    errors.push(`attestation_strength: unrecognized value ${String(claimedStrength)}`);
  } else if (signingKey && !opts.unsafeSkipStrengthCeiling) {
    const keyStrength = signingKey.attestation_strength;
    const missing     = keyStrength === undefined || keyStrength === null;
    const tokenRank   = rankOf(claimedStrength);
    const keyRank     = rankOf(missing ? 'self-asserted' : keyStrength);
    if (tokenRank > keyRank) {
      errors.push(
        `attestation_strength ceiling violated: receipt=${receipt.attestation_strength} > key=${missing ? '(none, treated as self-asserted)' : keyStrength}`,
      );
    }
  }

  // 6. Revocation
  if (!opts.unsafeSkipRevocations) {
    try {
      const feed = await fetchRevocations({
        feed:    opts.revocations,
        url:     opts.revocationsUrl,
        fetcher: opts.fetcher,
      });
      // Check the named key_id AND the key that actually verified: under
      // allowKeyMismatch they differ, and a feed-revoked signer must not
      // slip through by naming another bundle key.
      const ids = new Set([receipt.signature?.key_id, signingKey?.key_id]);
      for (const id of ids) {
        if (!id) continue;
        const k = isKeyRevoked(feed, id);
        if (k.revoked) {
          // Per spec §8.3 step 3: receipts signed AFTER revoked_at must be rejected;
          // receipts signed before that can survive with a warning. Not for a
          // compromised key: receipt.timestamp is signed by whoever holds the
          // key, so an attacker can backdate it past revoked_at.
          const issued = Date.parse(receipt.timestamp);
          const revoked = Date.parse(k.revoked_at ?? '');
          if (k.reason !== 'compromise' && Number.isFinite(issued) && Number.isFinite(revoked) && issued < revoked) {
            warnings.push(`signing key was rotated out of service at ${k.revoked_at} (receipt predates rotation); reason: ${k.reason}`);
          } else {
            errors.push(`signing key ${id} revoked at ${k.revoked_at}: ${k.reason}`);
          }
        }
      }
      if (receipt.receipt_id) {
        const r = isReceiptRevoked(feed, receipt.receipt_id);
        if (r.revoked) {
          errors.push(`receipt ${receipt.receipt_id} revoked at ${r.revoked_at}: ${r.reason}`);
        }
      }
    } catch (e) {
      // Fail closed: an attacker who can block the feed must not thereby
      // un-revoke a key. The remaining checks still run for diagnostics.
      errors.push(`revocation feed fetch failed: ${(e as Error).message}`);
    }
  }

  // 7. Chain: hard link check against opts.previous, else sanity (warn-only)
  if (opts.previous) {
    if (!receipt.chain) {
      errors.push('previous supplied but receipt has no chain');
    } else {
      // The issuers link on the previous signature string, not the whole
      // receipt: previous_receipt_hash = sha256(utf8(previous.signature.value)).
      const prevSig = opts.previous.signature?.value;
      if (typeof prevSig !== 'string') {
        errors.push('previous receipt has no signature value');
      } else {
        const expected = await sha256HexPrefixed(toAB(new TextEncoder().encode(prevSig)));
        if (receipt.chain.previous_receipt_hash !== expected) {
          errors.push(`chain.previous_receipt_hash mismatch: computed ${expected}, claimed ${String(receipt.chain.previous_receipt_hash)}`);
        }
      }
      const prevSeq = opts.previous.chain?.sequence;
      if (typeof prevSeq !== 'number' || receipt.chain.sequence !== prevSeq + 1) {
        errors.push(`chain.sequence mismatch: expected ${typeof prevSeq === 'number' ? prevSeq + 1 : '(previous has no chain)'}, got ${receipt.chain.sequence}`);
      }
    }
  }
  if (receipt.chain) {
    if (receipt.chain.previous_receipt_hash && receipt.chain.sequence === 0) {
      warnings.push('chain.sequence is 0 but previous_receipt_hash is non-null');
    }
    if (!receipt.chain.previous_receipt_hash && receipt.chain.sequence > 0) {
      warnings.push('chain.sequence > 0 but previous_receipt_hash is null');
    }
  }

  // 8. Transparency-log inclusion (log.ts), required unless the caller opts
  // out. The leaf is the receipt exactly as supplied; the root comes only
  // from an STH under a pinned log key, so a fetched proof is no more
  // trusted than a supplied one.
  let inc = opts.inclusion;
  if (!inc && opts.requireInclusion !== false) {
    // Fetch only for TunnelMind's own receipts: another issuer's receipt
    // is not in this log, and its id would leak to it. Fetch only once every
    // other check has passed: a receipt that is already invalid gains
    // nothing from a proof, and its id is not sent.
    if (bundle !== pinnedBundle) {
      errors.push('log inclusion: required but no inclusion proof was supplied (pass inclusion, or requireInclusion: false)');
    } else if (opts.logKeys !== undefined && !isKeyDocument(opts.logKeys)) {
      // A bare key array would be trusted as given, with no anchor on the
      // pins (array mode is for keys the caller pinned, via inclusion.logKeys).
      errors.push('log inclusion: logKeys must be a key document ({ log_id, keys })');
    } else if (errors.length > 0) {
      errors.push('log inclusion: not checked: the receipt already failed the checks above');
    } else {
      try {
        const proof = await fetchInclusionProof(receipt.receipt_id, { url: logProofUrl, fetcher: opts.fetcher });
        // logId stays the pinned log's, and verifyReceiptInclusion anchors
        // the document's first key on the pinned receipt keys.
        inc = { proof, logKeys: opts.logKeys ?? pinnedLogKeys, logId: pinnedLogKeys.log_id };
      } catch (e) {
        const kind = e instanceof LogProofUnavailable ? e.kind : 'unavailable';
        const msg = (e as Error).message;
        // Pending is never a pass: until a signed head holds the receipt, a
        // key holder could still be withholding it.
        if ((kind === 'pending' || kind === 'absent') && opts.v2Lookup === true) {
          // Q12 condition 5: a v1 `pending` or `absent` moves on to v2, and
          // is never reported as a wait on its own.
          const v2 = await lookupReceiptInV2(receipt, signingKey, profile ? profile.v2 : active.v2.production, !profile, kind, opts.fetcher);
          out.log = v2.log;
          for (const e of v2.errors) errors.push(`log inclusion: ${e}`);
          if (v2.log.status !== 'included' && v2.errors.length === 0) errors.push(`log inclusion: ${kind} in v1 (${msg}) and in v2`);
        } else if (kind === 'pending') {
          out.log = { status: 'pending' };
          errors.push(`log inclusion: pending: ${msg}; verify again after the next head`);
        } else if (kind === 'absent') {
          out.log = { status: 'absent' };
          errors.push(`log inclusion: ${msg}`);
        } else {
          errors.push(`log inclusion: proof fetch failed: ${msg}`);
        }
      }
    }
  }
  if (inc) {
    // Receipt keys = the bundle in use plus the pinned one, so a log key
    // that is also a receipt key is caught whichever bundle signed.
    const receiptKeys = [...(Array.isArray(bundle?.keys) ? bundle.keys : []), ...pinnedBundle.keys];
    const r = await verifyReceiptInclusion(receipt, inc.proof, inc.sth, inc.logKeys, {
      requireKeyId: inc.requireKeyId,
      logId: inc.logId,
      receiptKeys,
    });
    out.log = { status: r.status };
    if (r.tree_size !== undefined) out.log.tree_size = r.tree_size;
    if (r.leaf_index !== undefined) out.log.leaf_index = r.leaf_index;
    if (r.log_key_id !== undefined) out.log.log_key_id = r.log_key_id;
    if (r.log_key !== undefined) out.log.log_key = r.log_key;
    for (const e of r.errors) errors.push(`log inclusion: ${e}`);
    // The head that proved it: inc.sth, else proof.sth (as verifyReceiptInclusion).
    const head = (inc.sth ?? (inc.proof as InclusionProof | undefined)?.sth) as SignedTreeHead | undefined;
    const headTs = typeof head?.timestamp === 'string' ? head.timestamp : undefined;
    if (r.status === 'included' && headTs !== undefined) out.log.sth_timestamp = headTs;
  }

  // Never valid under a test profile (D7, Q22): the mark is in `profile`.
  out.valid = errors.length === 0 && !profile;
  return out;
}

// ── receipts log v2: the Q12 lookup ──────────────────────────────────────────

const toHex = (b: Uint8Array): string => Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');

/** Strict standard base64 (canonical, padded) for statement bytes. */
function statementBytesFromB64(v: unknown): Uint8Array | null {
  try { return typeof v === 'string' && v.length > 0 ? signatureBytes(v) : null; } catch { return null; }
}

/** Q12 (a): find this receipt's statement in v2 and prove it. The receipt
 *  passed checks 1-7 already (the lookup runs only then), so the inner
 *  receipt is not checked again: the statement's payload must be
 *  byte-equal to JCS of it, so it is the same receipt. Statuses (R6-7): v2
 *  has it and it proves → included; v2 404 → v1's status; v2 204 →
 *  pending; v2 unreachable or anything failing → an error. */
async function lookupReceiptInV2(
  receipt: Receipt, signingKey: SigningKeyEntry | null, pins: V2LogPins, isProduction: boolean, v1Kind: 'pending' | 'absent', fetcher?: typeof fetch,
): Promise<{ log: VerifyResult['log']; errors: string[] }> {
  const fail = (status: LogStatus, e: string) => ({ log: { status }, errors: [e] });
  const why = checkV2Pins(pins);
  if (why) return fail(v1Kind, `v2 lookup: ${why}`);
  const refusal = isProduction ? productionV2Refusal(pins) : (pins.log_keys.length === 0 ? `log_not_pinned: ${pins.log_id} has no pinned log key` : null);
  if (refusal) return fail(v1Kind, refusal.replace(/^(\w+): /, '$1: v2 lookup: '));
  if (!signingKey) return fail(v1Kind, 'v2 lookup: no signing key');
  // The iss this key is bound to, from the pins, never from the receipt.
  const key: V2StatementKey | undefined = pins.statement_keys.find((k) => k.key_id === signingKey.key_id && k.cty === CTY_RECEIPT
    && sameB64Key(k.public_key, signingKey.public_key));
  if (!key) return fail(v1Kind, `v2 lookup: no pinned v2 statement key binds ${signingKey.key_id} to an issuer`);
  const payload = canonicalizeBytes(receipt as unknown as JsonValue);
  const payloadSha = toHex(new Uint8Array(await subtle.digest('SHA-256', toAB(payload))));
  let data: Record<string, unknown>;
  try {
    data = await lookupV2({ iss: key.iss, receipt_id: receipt.receipt_id, payload_sha256: payloadSha }, pins, { fetcher });
  } catch (e) {
    const kind = e instanceof V2ReadUnavailable ? e.kind : 'unavailable';
    const msg = (e as Error).message;
    if (kind === 'absent') return { log: { status: v1Kind, log_id: pins.log_id, via: 'v2_lookup' }, errors: [] };
    if (kind === 'pending') return { log: { status: 'pending', log_id: pins.log_id, via: 'v2_lookup' }, errors: [`pending: v2: ${msg}; verify again after the next head`] };
    return fail(v1Kind, `v2 lookup: unavailable: ${msg}`);
  }
  const bytes = statementBytesFromB64(data.statement);
  if (!bytes) return fail('failed', 'v2 lookup: statement is not canonical standard base64');
  const c = await checkStatement({ bytes, pins, payload, expectIss: key.iss });
  if (c.errors.length > 0 || !c.statement) return { log: { status: 'failed', log_id: pins.log_id, via: 'v2_lookup' }, errors: c.errors.map((e) => `v2 statement: ${e}`) };
  const leaf = await leafHash(c.statement);
  const r = await verifyV2Inclusion(leaf, data, data.sth, pins);
  const log: VerifyResult['log'] = { status: r.status, log_id: pins.log_id, via: 'v2_lookup' };
  if (r.tree_size !== undefined) log.tree_size = r.tree_size;
  if (r.leaf_index !== undefined) log.leaf_index = r.leaf_index;
  if (r.log_key_id !== undefined) log.log_key_id = r.log_key_id;
  if (r.sth_timestamp !== undefined) log.sth_timestamp = r.sth_timestamp;
  const errs = r.errors.map((e) => `v2: ${e}`);
  if (r.status === 'included' && data.earliest_sth !== undefined) {
    const ew = await verifyV2Earliest(data.earliest_sth, data.consistency, data.sth as V2SignedTreeHead, r.leaf_index as number, pins);
    if (ew) { errs.push(`v2: ${ew}`); log.status = 'failed'; } else log.earliest_sth_timestamp = (data.earliest_sth as V2SignedTreeHead).timestamp;
  }
  return { log, errors: errs };
}

function sameB64Key(a: string, b: string): boolean {
  try { const x = b64ToBytes(a); const y = b64ToBytes(b); return x.length === 32 && bytesEqual(x, y); } catch { return false; }
}

// ── verifyStatement (ADR-052 D7) ─────────────────────────────────────────────

export interface StatementVerifyOptions {
  /** Which pinned v2 log: `production` (default; EMPTY in this release, so
   *  every check is refused with `log_not_pinned`) or `staging` (the
   *  weather staging log, results marked `profile: 'staging'`). */
  log?: 'production' | 'staging';
  /** G5 check 3: the test v2 log and keys instead of any pinned set. */
  testProfile?: TestProfile;
  /** The receipt the statement was made from. Required for a detached
   *  statement (its JCS bytes are put back in the payload slot); for an
   *  attached one the payload must be byte-equal to JCS of it. */
  receipt?: unknown;
  /** Statements a bet's stream is read from (D4, Q16). */
  subjectStatements?: Uint8Array[];
  /** A proof you already hold: { proof, sth? } in the v2 dialect (log-v2.ts).
   *  Without it, the entry's proof is fetched by statement id (D9). */
  inclusion?: { proof: unknown; sth?: unknown };
  /** Inclusion is required by default (D7). UNSAFE to set false. */
  requireInclusion?: boolean;
  fetcher?: typeof fetch;
  /** For the inner Receipt v1.0 check, as in verifyReceipt. */
  revocations?: RevocationFeed;
  revocationsUrl?: string;
  unsafeSkipRevocations?: boolean;
}

export interface StatementVerifyResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  profile: 'production' | 'staging' | 'test';
  profile_name?: string;
  /** D9 entry id: lowercase hex SHA-256 of the (attached) statement. */
  statement_id?: string;
  /** D2 leaf: 0x hex SHA-256(0x00 || statement). */
  leaf_hash?: string;
  iss?: string;
  sub?: string;
  kid?: string;
  cty?: string;
  receipt_id?: string;
  log: { status: LogStatus; log_id?: string; tree_size?: number; leaf_index?: number; log_key_id?: string; sth_timestamp?: string };
}

/**
 * Verify one receipts-log v2 statement (ADR-052 D7): COSE_Sign1 under a
 * pinned `use: "receipt"` key bound to its iss and cty, strict Ed25519, the
 * header allow-list, the whole statement re-encoding to itself, payload ==
 * JCS(parse(payload)), sub derived from the payload, the inner receipt
 * through verifyReceipt, then inclusion under a pinned v2 log key with size,
 * index and time from the signed head. Never throws; fails closed.
 */
export async function verifyStatement(bytes: Uint8Array, opts: StatementVerifyOptions = {}): Promise<StatementVerifyResult> {
  const out: StatementVerifyResult = { valid: false, errors: [], warnings: [], profile: 'production', log: { status: 'not_checked' } };
  try {
    await verifyStatementUnguarded(bytes, opts, out);
  } catch (e) {
    out.errors.push(`statement could not be checked: ${(e as Error).message}`);
  }
  // Only the production profile can be valid: a staging or test proof
  // reports every check, but a caller reading only `valid` cannot accept it.
  out.valid = out.errors.length === 0 && out.profile === 'production';
  return out;
}

async function verifyStatementUnguarded(bytes: Uint8Array, opts: StatementVerifyOptions, out: StatementVerifyResult): Promise<void> {
  const { errors, warnings } = out;
  let pins: V2LogPins;
  const active = activePins();
  const profile = opts.testProfile;
  if (profile !== undefined) {
    out.profile = 'test';
    if (profile && typeof profile.name === 'string') out.profile_name = profile.name;
    const clash = (['log', 'inclusion', 'unsafeSkipRevocations'] as const).filter((k) => opts[k] !== undefined);
    if (opts.requireInclusion === false) clash.push('requireInclusion' as never);
    if (clash.length > 0) { errors.push(`test_profile_exclusive: testProfile cannot be combined with ${clash.join(', ')}`); return; }
    const why = checkTestProfile(profile);
    if (why) { errors.push(why); return; }
    warnings.push(`TEST profile ${profile.name}: valid is never true under a test profile`);
    pins = profile.v2;
  } else if (opts.log === undefined || opts.log === 'production') {
    pins = active.v2.production;
  } else if (opts.log === 'staging') {
    out.profile = 'staging';
    pins = active.v2.staging;
    warnings.push(`staging log ${pins.log_id}: not a production proof; valid is never true for staging`);
  } else {
    errors.push(`log: unknown value ${String(opts.log)} (production or staging)`);
    return;
  }
  out.log.log_id = pins.log_id;
  const bad = checkV2Pins(pins);
  if (bad) { errors.push(bad); return; }
  const refusal = out.profile === 'production' ? productionV2Refusal(pins)
    : (pins.log_keys.length === 0 || pins.statement_keys.length === 0 ? `log_not_pinned: ${pins.log_id} has no pinned keys` : null);
  if (refusal) { errors.push(`${refusal}; nothing was checked or fetched`); return; }

  let payload: Uint8Array | undefined;
  if (opts.receipt !== undefined) {
    try { payload = canonicalizeBytes(opts.receipt as JsonValue); } catch (e) { errors.push(`receipt: ${(e as Error).message}`); return; }
  }
  const c = await checkStatement({ bytes, pins, payload, subjectStatements: opts.subjectStatements });
  errors.push(...c.errors);
  if (c.header) { out.iss = c.header.iss; out.sub = c.header.sub; out.kid = c.header.kid; out.cty = c.header.cty; }
  if (c.receipt && typeof c.receipt.receipt_id === 'string') out.receipt_id = c.receipt.receipt_id;
  if (!c.statement) return;
  out.statement_id = await statementId(c.statement);
  const leaf = await leafHash(c.statement);
  out.leaf_hash = '0x' + toHex(leaf);

  // The inner receipt, through verifyReceipt, under the one key the
  // statement is pinned to (its bundle entry when the bundle in use has the
  // same key, so its window and ceiling apply). Its own inclusion is v2's,
  // below, so v1 inclusion is off for this call.
  if (c.receipt && c.key) {
    const k = c.key;
    const bundleKeys = (profile ? profile.bundle : active.bundle).keys;
    const known = bundleKeys.find((b) => b && b.key_id === k.key_id && sameB64Key(b.public_key, k.public_key));
    const entry: SigningKeyEntry = known ?? {
      key_id: k.key_id, algorithm: 'Ed25519', public_key: k.public_key, status: 'active',
      ...(k.attestation_strength ? { attestation_strength: k.attestation_strength } : {}),
    };
    const inner = await verifyReceipt(c.receipt as unknown as Receipt, {
      keys: { keys: [entry] },
      requireInclusion: false,
      fetcher: opts.fetcher,
      revocations: opts.revocations,
      revocationsUrl: opts.revocationsUrl,
      unsafeSkipRevocations: opts.unsafeSkipRevocations,
    });
    for (const e of inner.errors) errors.push(`inner_receipt_invalid: ${e}`);
    for (const w of inner.warnings) warnings.push(`inner receipt: ${w}`);
  }

  // Inclusion (D7: required by default; size, index, time from the head).
  if (opts.inclusion !== undefined) {
    if (opts.inclusion === null || typeof opts.inclusion !== 'object') { errors.push('inclusion: not { proof, sth? }'); return; }
    const r = await verifyV2Inclusion(leaf, opts.inclusion.proof, opts.inclusion.sth, pins);
    applyV2(out, r);
  } else if (opts.requireInclusion === false) {
    warnings.push('log inclusion: not checked (requireInclusion: false)');
  } else if (errors.length > 0) {
    // A statement that already failed gains nothing from a proof, and its
    // id is not sent.
    errors.push('log inclusion: not checked: the statement already failed the checks above');
  } else {
    try {
      const data = await fetchV2Entry(out.statement_id, pins, { fetcher: opts.fetcher });
      applyV2(out, await verifyV2Inclusion(leaf, data, data.sth, pins));
    } catch (e) {
      const kind = e instanceof V2ReadUnavailable ? e.kind : 'unavailable';
      const msg = (e as Error).message;
      if (kind === 'pending') { out.log.status = 'pending'; errors.push(`log inclusion: pending: ${msg}; verify again after the next head`); }
      else if (kind === 'absent') { out.log.status = 'absent'; errors.push(`log inclusion: absent: ${msg}`); }
      else errors.push(`log inclusion: proof fetch failed: ${msg}`);
    }
  }
}

function applyV2(out: StatementVerifyResult, r: Awaited<ReturnType<typeof verifyV2Inclusion>>): void {
  out.log = { status: r.status, log_id: r.log_id };
  if (r.tree_size !== undefined) out.log.tree_size = r.tree_size;
  if (r.leaf_index !== undefined) out.log.leaf_index = r.leaf_index;
  if (r.log_key_id !== undefined) out.log.log_key_id = r.log_key_id;
  if (r.sth_timestamp !== undefined) out.log.sth_timestamp = r.sth_timestamp;
  for (const e of r.errors) out.errors.push(`log inclusion: ${e}`);
}

// Re-exports for advanced consumers. bytesToHex / sha256HexPrefixed are also
// the one copy scripts/verdict-lib and the test helpers hash with, so a
// receipt is hashed the same way everywhere in this repo.
export { canonicalize, canonicalizeBytes, parseJsonStrict, bytesToHex, sha256HexPrefixed };
export {
  DEFAULT_KEYS_URL,
  KEY_BUNDLE_CACHE_TTL_MS,
  fetchKeyBundle,
  resolveKey,
  keyUsableAt,
  clearKeyCache,
} from './keys.js';
export {
  PINNED_KEY_BUNDLE,
  PINNED_KEYS_FETCHED_AT,
  PINNED_LOG_KEYS,
  PINNED_LOG_KEYS_FETCHED_AT,
  LOG_KEYS_URL,
} from './pinned-keys.js';
export {
  DEFAULT_REVOCATIONS_URL,
  REVOCATION_CACHE_TTL_MS,
  fetchRevocations,
  isKeyRevoked,
  isReceiptRevoked,
  clearRevocationCache,
} from './revocation.js';
export type {
  KeyBundle,
  SigningKeyEntry,
  AttestationStrength,
} from './keys.js';
export type {
  RevocationFeed,
  RevokedKey,
  RevokedReceipt,
  KeyRevocationCheck,
  ReceiptRevocationCheck,
} from './revocation.js';
export type { JsonValue } from './jcs.js';
export {
  verifySth,
  verifyReceiptInclusion,
  verifySthConsistency,
  receiptLeafHash,
  fetchInclusionProof,
  LogProofUnavailable,
  DEFAULT_LOG_PROOF_URL,
  DEFAULT_LOG_PROOF_TIMEOUT_MS,
  MAX_LOG_PROOF_BYTES,
  LogMonitor,
  MemorySthStore,
  checkLogKeyDoc,
} from './log.js';
export type {
  SignedTreeHead,
  SthSignature,
  InclusionProof,
  ConsistencyProof,
  LogKeyEntry,
  LogKeyDoc,
  LogKeyDocEntry,
  LogKeyHandover,
  SthOptions,
  SthResult,
  LogStatus,
  LogKeyMode,
  InclusionResult,
  FetchProofOptions,
  ConsistencyResult,
  SthStore,
  MonitorStatus,
  MonitorResult,
  LogMonitorOptions,
} from './log.js';
export {
  leafHash,
  nodeHash,
  verifyInclusion,
  verifyConsistency,
  parseHash,
  HASH_LENGTH,
} from './merkle.js';
export type { InclusionInput, ConsistencyInput } from './merkle.js';
export {
  verifyV2Sth,
  verifyV2Inclusion,
  fetchV2Entry,
  lookupV2,
  V2ReadUnavailable,
  MAX_V2_READ_BYTES,
} from './log-v2.js';
export type { V2SignedTreeHead, V2InclusionProof, V2SthResult, V2InclusionResult, V2LookupQuery } from './log-v2.js';
export { PINNED_V2_LOGS, V2_PRODUCTION_LOG_ID, V2_STAGING_LOG_ID, V2_PRODUCTION_PRECONDITIONS } from './pinned-v2.js';
export type { V2LogPins, V2LogKey, V2StatementKey } from './pinned-v2.js';
export {
  parseStatement,
  readHeader,
  sigStructure,
  statementId,
  statementLeafHash,
  COSE_SIGN1_TAG,
  ALG_ED25519,
  CTY_RECEIPT,
  CTY_WX_RECEIPT,
  MAX_STATEMENT_BYTES,
} from './statement.js';
export { decode as cborDecode, encode as cborEncode } from './cbor.js';
export { verifyStrict as verifyEd25519Strict } from './ed25519-strict.js';
export { checkTestProfile, TEST_LOG_ID_RE } from './profile.js';
export type { TestProfile } from './profile.js';
