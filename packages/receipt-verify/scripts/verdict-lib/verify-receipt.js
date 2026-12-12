/**
 * verdict-lib/verify-receipt.js — the offline verdict verifier's kernel.
 * Dialect: a Reconciliation Verdict receipt = a Receipt v1.0 envelope (the
 * package verifies that part) whose payload holds claim/conduct/reconciliation
 * plus a `self_verification` triple (inclusion proof, checkpoint, witness
 * cosignatures), which is outside the signed envelope. Returns a per-check
 * pass/fail report; `ok` only when every check passes. Never throws on any
 * receipt shape — every primitive that can throw is caught into a failed check.
 * Trust: only what the caller pins — the issuer bundle (default: the shipped
 * pinned bundle), `logKey`, `witnessKeys`; with no witness/log key pinned,
 * the bundle's usable entries stand in, matched by key_id. Every key carried
 * inside the receipt, checkpoint or cosig is attacker-controlled and is never
 * verified against. No revocation feed and no strength ceiling here: a verdict
 * receipt has neither contract (the four-tier validation still applies).
 * Pure: globalThis.crypto + the same reconcile()/Merkle code the service runs;
 * no fetch, env or bindings. Callers: scripts/verify-verdict.mjs (argv/IO
 * only) and the tests. Needs the built package (dist/, `npm run build`).
 */

import { reconcile } from './reconcile.js';
import { verifyInclusion, leafHash } from './log.js';
import { canonicalize, canonicalizeBytes } from './jcs.js';
import { sha256HexPrefixed, b64ToBytes } from './hash.js';
import { PINNED_KEY_BUNDLE } from '../../dist/pinned-keys.js';
import { verifyReceipt as verifyEnvelope } from '../../dist/index.js';

const subtle = globalThis.crypto.subtle;

async function ed25519Verify(pubB64, sigB64, messageBytes) {
  try {
    const key = await subtle.importKey('raw', b64ToBytes(pubB64), { name: 'Ed25519' }, false, ['verify']);
    return await subtle.verify('Ed25519', key, b64ToBytes(sigB64), messageBytes);
  } catch { return false; }
}

const sameCanonical = (a, b) => canonicalize(a) === canonicalize(b);

// ── Two number forms of a verdict payload (2026-11-28) ──────────────────────
// Verdict receipts signed before 2026-11-28 carry floats (conduct.trust_score
// 0.8). Since then the issuer (tunnelmind-data-api api/utils/receipt-numbers.js)
// refuses any number that is not a JS-safe integer and signs a decimal as its
// String(n) spelling ("0.8"), so the receipt passes this package's own number
// rule. A payload holding any non-integer is the old form; otherwise it is read
// as the new form (a payload with integers only is the same in both). The forms
// are never mixed: a new-form payload is re-derived from decoded inputs and
// compared encoded.
const hasNonInteger = (v) => (typeof v === 'number' ? !Number.isSafeInteger(v)
  : v !== null && typeof v === 'object' && Object.values(v).some(hasNonInteger));
// The issuer's encoder: a finite non-integer becomes String(n); the rest is copied.
const encodeNumbers = (v) => {
  if (typeof v === 'number') return Number.isSafeInteger(v) || !Number.isFinite(v) ? v : String(v);
  if (Array.isArray(v)) return v.map(encodeNumbers);
  if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v).map((k) => [k, encodeNumbers(v[k])]));
  return v;
};
// Only the exact String(n) spelling of a non-integer decodes, so "0.80",
// " 0.8" or "8e-1" stay strings, and so does "1": the encoder leaves a safe
// integer a number, so it never emits "1". What stays a string fails below.
const decimalToNumber = (v) => {
  if (typeof v !== 'string') return v;
  const n = Number(v);
  return v !== '' && Number.isFinite(n) && String(n) === v && !Number.isSafeInteger(n) ? n : v;
};
// reconcile() reads two numbers from the conduct side; decode just those.
const decodeConduct = (c) => (c && typeof c === 'object'
  ? { ...c, trust_score: decimalToNumber(c.trust_score), confidence: decimalToNumber(c.confidence) }
  : c);
// After the form is chosen (new form: after decoding), the two conduct numbers
// must be a number, null or absent. reconcile() would coerce anything else
// ("0.90" * 0.4, true * 0.4) or read it as no conduct, so a spelling the issuer
// never emits could still re-derive. Returns the failure detail, or null.
const CONDUCT_NUMBERS = ['trust_score', 'confidence'];
const conductNumberError = (c) => {
  if (c === null || typeof c !== 'object') return null;
  const bad = CONDUCT_NUMBERS.find((k) => c[k] !== undefined && c[k] !== null && typeof c[k] !== 'number');
  return bad ? `conduct.${bad} is not a number or a canonical decimal` : null;
};

// Pinned witness keys: base64 raw keys or { key_id, public_key } entries.
const normWitness = (list) => (Array.isArray(list) ? list : [])
  .map((k) => (typeof k === 'string' ? { public_key: k } : k))
  .filter((k) => k && typeof k.public_key === 'string');

/**
 * @param {object} receipt — a reconciliation receipt (with self_verification)
 * @param {object} [opts]
 * @param {object} [opts.keys] — issuer KeyBundle; defaults to the shipped pinned bundle
 * @param {string} [opts.logKey] — base64 raw Ed25519 key; only used when the
 *   checkpoint carries its own `signature` (the witness cosig is the checkpoint proof).
 *   Default: the usable `keys` entries whose key_id equals signature.key_id.
 * @param {Array<string|{key_id?:string,public_key:string}>} [opts.witnessKeys]
 *   Default: the usable `keys` entries, matched by cosig key_id. An explicit
 *   value (even []) replaces the default.
 * @returns {Promise<{ ok: boolean, checks: Array<{check,pass,detail}> }>}
 */
export async function verifyReceipt(receipt, { keys = PINNED_KEY_BUNDLE, logKey, witnessKeys } = {}) {
  const checks = [];
  // Default log/witness trust anchors: the bundle's usable entries (status
  // active or rotated; missing = active, as keyUsableAt). Revoked keys never count.
  const defaultPinned = (keys && Array.isArray(keys.keys) ? keys.keys : [])
    .filter((k) => k && typeof k.public_key === 'string' && ['active', 'rotated'].includes(k.status ?? 'active'))
    .map((k) => ({ key_id: k.key_id, public_key: k.public_key }));
  const add = (check, pass, detail) => checks.push({ check, pass, detail });

  if (!receipt || typeof receipt !== 'object' || !receipt.signature) {
    add('shape', false, 'not a receipt');
    return { ok: false, checks };
  }

  // 1. receipt signature — delegated to the package's verifyReceipt
  //    (src/index.ts), the one verifier of the envelope, so the kernel cannot
  //    drift from it: key_id resolved against the BUNDLE, usable status +
  //    [created_at, rotation_after] window, embedded public_key equal to it,
  //    Ed25519 over canonical(receipt minus payload and signature.value).
  //    self_verification is stripped first: it is not part of the signed
  //    envelope. payload_hash is check 2's: the package reports it as the
  //    only errors that start with "payload", so those are filtered out here.
  //    The number rule is waived only for an old-form receipt (floats in the
  //    payload, signed before 2026-11-28); a new-form one gets the package's
  //    full JS-safe-integer check, envelope included.
  const sig = receipt.signature;
  const { self_verification: _sv, ...envelope } = receipt;
  // A payload too deep to walk has no known form: check 1 then applies the full
  // number rule, and check 5 fails rather than guess the form.
  let legacy = false;
  let walked = true;
  try { legacy = hasNonInteger(receipt.payload); } catch { walked = false; }
  const env = await verifyEnvelope(envelope, { keys, requireInclusion: false, unsafeSkipRevocations: true, unsafeSkipStrengthCeiling: true, unsafeAllowNonIntegers: legacy });
  const sigErrors = env.errors.filter((e) => !e.startsWith('payload'));
  add('receipt_signature', sigErrors.length === 0, sigErrors.length ? sigErrors.join('; ') : `key_id=${sig.key_id}`);

  // 2. payload integrity.
  if (receipt.payload !== undefined && receipt.payload_hash) {
    // canonicalizeBytes throws on a lone surrogate; the kernel reports, never throws.
    let h;
    try { h = await sha256HexPrefixed(canonicalizeBytes(receipt.payload)); } catch (e) { add('payload_hash', false, e.message); h = null; }
    if (h !== null) add('payload_hash', h === receipt.payload_hash, h === receipt.payload_hash ? undefined : `recomputed ${h}`);
  } else {
    add('payload_hash', false, 'payload or payload_hash missing');
  }

  // 3 & 4. self-verification triple.
  const sv = receipt.self_verification;
  if (sv && sv.inclusion_proof && sv.checkpoint) {
    const bare = { ...receipt };
    delete bare.self_verification;
    const { leaf_index, tree_size, audit_path } = sv.inclusion_proof;
    let okIncl = false;
    let inclDetail;
    try { // canonicalizeBytes throws on a lone surrogate; the kernel reports, never throws
      const leaf = await leafHash(canonicalizeBytes(bare));
      okIncl = await verifyInclusion(leaf, leaf_index, tree_size, audit_path || [], sv.checkpoint.root_hash);
      inclDetail = okIncl ? `tree_size=${tree_size}` : 'leaf does not resolve to checkpoint root';
    } catch (e) { inclDetail = e.message; }
    add('log_inclusion', okIncl, inclDetail);

    // The issuer (tunnelmind-data-api api/roots/log.js + verdict.js) puts no
    // signature on the checkpoint itself: the root is signed by the witness
    // cosignatures below, made over canonical(checkpoint) incl. root_hash.
    // That pinned-witness check is the checkpoint proof and always runs. A
    // checkpoint that DOES carry its own signature (the STH scheme of
    // scripts/verify-log.mjs verifySth: Ed25519 over JCS(checkpoint minus
    // `signature`)) must also verify against the pinned --log-key, or by
    // default a usable bundle key with the signature's key_id.
    const cp = sv.checkpoint;
    if (cp.signature !== undefined) {
      const { signature, ...cpBody } = cp;
      const logKeys = logKey !== undefined ? [logKey].filter(Boolean)
        : defaultPinned.filter((k) => !signature?.key_id || k.key_id === signature.key_id).map((k) => k.public_key);
      if (logKeys.length === 0) {
        add('checkpoint_signature', false, 'checkpoint is signed but no pinned log key');
      } else if (!signature || signature.algorithm !== 'Ed25519' || !signature.value) {
        add('checkpoint_signature', false, 'checkpoint signature malformed');
      } else {
        let okCp = false;
        for (const k of logKeys) {
          if (await ed25519Verify(k, signature.value, canonicalizeBytes(cpBody))) { okCp = true; break; }
        }
        add('checkpoint_signature', okCp, okCp ? undefined : 'does not verify against pinned log key');
      }
    }

    // Witness cosignatures: each must verify under a PINNED witness key (by
    // key_id when the cosig names one; a pinned key without key_id matches any).
    const pinned = witnessKeys === undefined ? defaultPinned : normWitness(witnessKeys);
    // A cosig entry that is not an object (null, a string) is not a cosig:
    // reading .key_id off it would throw, and the kernel reports, never throws.
    const cosigs = (Array.isArray(sv.witness_cosignatures) ? sv.witness_cosignatures : [])
      .filter((c) => c && typeof c === 'object');
    const cpBytes = canonicalizeBytes(cp);
    if (pinned.length === 0) {
      add('witness_cosignatures', false, 'no pinned witness keys');
    } else if (cosigs.length === 0) {
      add('witness_cosignatures', false, 'none present');
    } else {
      let allOk = true;
      for (const c of cosigs) {
        const cands = pinned.filter((k) => !c.key_id || !k.key_id || k.key_id === c.key_id);
        let okc = false;
        for (const k of cands) {
          if (c.value && await ed25519Verify(k.public_key, c.value, cpBytes)) { okc = true; break; }
        }
        if (!okc) allOk = false;
      }
      add('witness_cosignatures', allOk, `${cosigs.length} cosig(s)${allOk ? '' : '; not all verify against pinned witness keys'}`);
    }
  } else {
    add('self_verification', false, 'inclusion_proof / checkpoint missing');
  }

  // 5. verdict re-derivation — same reconcile() the service ran.
  const payload = receipt.payload;
  if (payload && payload.claim && payload.reconciliation) {
    const claimSide = {
      roots: payload.claim.roots || [],
      best_verified_tier: payload.claim.best_verified_tier,
      key_control_proven: payload.claim.key_control_proven,
    };
    const conductRaw = payload.conduct && payload.conduct.available !== false ? payload.conduct : null;
    // reconcile() iterates claim.roots and canonicalize() refuses a lone
    // surrogate: a payload shaped to throw is a failed check, not a crash. A
    // payload too deep for the form switch is not re-derived in either form:
    // reading it as the new form would let a float conduct beside a string
    // reconciliation (a mix of forms) re-derive.
    let okRd = false;
    let rdDetail = 'payload too deep to read';
    if (walked) {
      try {
        const conduct = legacy ? conductRaw : decodeConduct(conductRaw);
        rdDetail = conductNumberError(conduct);
        if (rdDetail === null) {
          const rederived = reconcile(claimSide, conduct);
          okRd = sameCanonical(legacy ? rederived : encodeNumbers(rederived), payload.reconciliation);
          rdDetail = okRd ? `verdict.tier=${rederived.verdict.tier}` : 'reconcile() differs from published';
        }
      } catch (e) { rdDetail = e.message; }
    }
    add('verdict_rederivation', okRd, rdDetail);
  } else {
    add('verdict_rederivation', false, 'payload.claim / payload.reconciliation missing');
  }

  return { ok: checks.every((c) => c.pass), checks };
}
