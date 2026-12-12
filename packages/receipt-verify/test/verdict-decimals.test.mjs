// Verdict receipts in two number forms (2026-11-28). The issuer
// (tunnelmind-data-api, PR #133) now signs decimals as their String(n) spelling
// ("0.8") because a Receipt v1.0 carries only JS-safe integers; receipts signed
// before carry floats. The verdict kernel must re-derive both, never a mix, and
// apply the package's number rule to the new form. Ephemeral keys, offline.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { canonicalizeBytes } from '../dist/jcs.js';
import { verifyReceipt } from '../scripts/verdict-lib/verify-receipt.js';
import { reconcile } from '../scripts/verdict-lib/reconcile.js';
import { leafHash } from '../scripts/verdict-lib/log.js';
import { makeReceipt, makeEphemeralKey, makeKeyBundle } from './_helpers.mjs';

const sign = async (kp, bytes) => Buffer.from(await webcrypto.subtle.sign('Ed25519', kp.privateKey, bytes)).toString('base64');
const check = (r, name) => r.checks.find((c) => c.check === name);
// The issuer's encoder (tunnelmind-data-api api/utils/receipt-numbers.js).
const enc = (v) => (typeof v === 'number' ? (Number.isSafeInteger(v) ? v : String(v))
  : Array.isArray(v) ? v.map(enc)
  : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).map((k) => [k, enc(v[k])])) : v);

const roots = [{ root: 'ed25519-self', tier: 'self-asserted', verified: true, props: { key_control: true } }];
const claim = { roots, best_verified_tier: 'self-asserted', key_control_proven: true };
const conduct = { available: true, trust_score: 0.8, confidence: 0.9, observed: true };
const floatPayload = { claim, conduct, reconciliation: reconcile(claim, conduct), issued_by: 'OAI-test' };
const stringPayload = enc(floatPayload);

// A complete verdict receipt in the issuer's shape, self-cosigned by the issuer.
async function makeVerdict(payload, { chain } = {}) {
  const issuer = await makeEphemeralKey();
  const { receipt, keyId } = await makeReceipt({ payload, kp: issuer.kp, publicKeyB64: issuer.publicKeyB64, lens: 'reconciliation', endpoint: '/v1/verdict', ...(chain ? { chain } : {}) });
  const checkpoint = { tree_id: 'test-log', tree_size: 1, root_hash: await leafHash(canonicalizeBytes(receipt)), signed_at: new Date().toISOString() };
  receipt.self_verification = {
    inclusion_proof: { leaf_index: 0, tree_size: 1, audit_path: [] },
    checkpoint,
    witness_cosignatures: [{ key_id: keyId, value: await sign(issuer.kp, canonicalizeBytes(checkpoint)) }],
  };
  return { receipt, keys: makeKeyBundle([{ key_id: keyId, algorithm: 'Ed25519', public_key: issuer.publicKeyB64 }]) };
}

test('the fixtures are the two forms', () => {
  assert.equal(floatPayload.conduct.trust_score, 0.8);
  assert.equal(stringPayload.conduct.trust_score, '0.8');
  assert.equal(stringPayload.reconciliation.verdict.reputation, '0.8');
  assert.equal(typeof stringPayload.reconciliation.verdict.confidence, 'string');
});

test('an old float verdict receipt still verifies (number rule waived for the old form only)', async () => {
  const { receipt, keys } = await makeVerdict(floatPayload);
  const r = await verifyReceipt(receipt, { keys });
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  assert.equal(check(r, 'verdict_rederivation').pass, true);
});

test('a new decimal-string verdict receipt verifies and re-derives', async () => {
  const { receipt, keys } = await makeVerdict(stringPayload);
  const r = await verifyReceipt(receipt, { keys });
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  assert.equal(check(r, 'verdict_rederivation').pass, true);
});

test('a new-form receipt gets the full number rule: a float in its envelope fails', async () => {
  const { receipt, keys } = await makeVerdict(stringPayload, { chain: { previous_receipt_hash: null, sequence: 1.5 } });
  const r = await verifyReceipt(receipt, { keys });
  assert.equal(check(r, 'receipt_signature').pass, false);
  assert.match(check(r, 'receipt_signature').detail, /number 1\.5 is not a JS-safe integer/);
});

test('validly signed but inconsistent verdicts fail re-derivation in either form', async () => {
  const cases = {
    'new form, other conduct score': { ...stringPayload, conduct: { ...stringPayload.conduct, trust_score: '0.3' } },
    'new form, non-canonical spelling': { ...stringPayload, conduct: { ...stringPayload.conduct, trust_score: '0.80' } },
    'mixed: float conduct, string reconciliation': { ...floatPayload, reconciliation: stringPayload.reconciliation },
    'mixed: string conduct, float reconciliation': { ...stringPayload, reconciliation: floatPayload.reconciliation },
    'old form, tampered float': { ...floatPayload, conduct: { ...conduct, trust_score: 0.3 } },
  };
  for (const [name, payload] of Object.entries(cases)) {
    const { receipt, keys } = await makeVerdict(payload);
    const r = await verifyReceipt(receipt, { keys });
    assert.equal(check(r, 'receipt_signature').pass, true, `${name}: signature is genuine`);
    assert.equal(check(r, 'verdict_rederivation').pass, false, name);
  }
});

// ── Fable review 2026-11-28, L1 + L2: a conduct number must be a number ─────
// Once the form is chosen, conduct.trust_score and conduct.confidence must be a
// number, null or absent (new form: after decoding). Before, a spelling the
// issuer's encoder never emits ("0.90", true, ["0.9"], or the integer string
// "1", since the encoder leaves 1 a number) stayed a string, reconcile()
// coerced it, and the verdict re-derived. Each case below is issuer-signed and
// carries the reconciliation the spelling would give if read as its number,
// the case most favourable to the spelling.
const asNumber = (v) => (v === undefined || v === null ? v : Number(Array.isArray(v) ? v[0] : v));
const reconAsNumber = (c) => enc(reconcile(claim, { ...c, trust_score: asNumber(c.trust_score), confidence: asNumber(c.confidence) }));
const rederive = async (payload) => {
  const { receipt, keys } = await makeVerdict(payload);
  const r = await verifyReceipt(receipt, { keys });
  assert.equal(check(r, 'receipt_signature').pass, true, `signature is genuine: ${JSON.stringify(r.checks)}`);
  return check(r, 'verdict_rederivation');
};

test('new form: a confidence that is not an exact String(n) decimal fails re-derivation', async () => {
  for (const v of ['0.90', '9e-1', ' 0.9', '0.9 ', '+0.9', '.9', '0x1', '', true, ['0.9'], { v: '0.9' }]) {
    const c = { ...stringPayload.conduct, confidence: v };
    const rd = await rederive({ ...stringPayload, conduct: c, reconciliation: reconAsNumber(c) });
    assert.equal(rd.pass, false, `confidence=${JSON.stringify(v)}`);
    assert.match(rd.detail, /conduct\.confidence is not a number/);
  }
});

test('new form: an integer string the encoder never emits ("1", "0", "-1") does not decode', async () => {
  for (const field of ['trust_score', 'confidence']) {
    for (const v of ['1', '0', '-1']) {
      const c = { ...stringPayload.conduct, [field]: v };
      const rd = await rederive({ ...stringPayload, conduct: c, reconciliation: reconAsNumber(c) });
      assert.equal(rd.pass, false, `${field}=${JSON.stringify(v)}`);
    }
  }
});

test('new form: a non-canonical trust_score fails even beside the no-conduct reconciliation', async () => {
  // reconcile() reads a string trust_score as "no conduct"; the type check runs first.
  for (const v of ['0.80', '8e-1', ' 0.8', 'junk']) {
    const c = { ...stringPayload.conduct, trust_score: v };
    const rd = await rederive({ ...stringPayload, conduct: c, reconciliation: enc(reconcile(claim, c)) });
    assert.equal(rd.pass, false, `trust_score=${JSON.stringify(v)}`);
  }
});

test('old form: a string confidence beside a float trust_score (a mix of forms) fails', async () => {
  for (const v of ['0.9', ' 9e-1 ']) {
    const rd = await rederive({ ...floatPayload, conduct: { ...conduct, confidence: v } });
    assert.equal(rd.pass, false, `confidence=${JSON.stringify(v)}`);
  }
});

test('a null or absent conduct number still verifies in either form', async () => {
  const { confidence: _c, ...noConfidence } = conduct;
  for (const c of [noConfidence, { ...conduct, confidence: null }, { ...conduct, trust_score: null }]) {
    const old = { claim, conduct: c, reconciliation: reconcile(claim, c), issued_by: 'OAI-test' };
    assert.equal((await rederive(enc(old))).pass, true, `new form ${JSON.stringify(c)}`);
    // Old form needs a float somewhere to be read as old; a no-float payload is the new form.
    if (Object.values(c).some((x) => typeof x === 'number' && !Number.isInteger(x))) {
      assert.equal((await rederive(old)).pass, true, `old form ${JSON.stringify(c)}`);
    }
  }
});

// Fable second review 2026-12-04, N-a: when the form switch cannot walk the
// payload (too deep), the verdict is not re-derived in either form. Before, the
// payload was read as the new form, so a float conduct beside a string-form
// reconciliation (a mix of forms, refused at any readable depth) re-derived.
test('a payload too deep to walk fails re-derivation, never read as new form', async () => {
  const { receipt, keys } = await makeVerdict(stringPayload);
  // Control: the same mix at a readable depth fails as a mix.
  const mix = { ...stringPayload, conduct: floatPayload.conduct };
  assert.equal(check(await verifyReceipt({ ...receipt, payload: mix }, { keys }), 'verdict_rederivation').pass, false);
  let deep = 1;
  for (let i = 0; i < 20000; i++) deep = [deep];
  // `deep` first: the walk stops at the first float it meets, so it must reach
  // the deep part before the float conduct to overflow.
  const r = await verifyReceipt({ ...receipt, payload: { deep, ...mix } }, { keys });
  const rd = check(r, 'verdict_rederivation');
  assert.equal(r.ok, false);
  assert.equal(rd.pass, false, JSON.stringify(rd));
  assert.equal(rd.detail, 'payload too deep to read');
});
