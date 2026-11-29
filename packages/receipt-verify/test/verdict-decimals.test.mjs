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
