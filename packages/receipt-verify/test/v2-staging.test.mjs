// Receipts log v2, against answers captured from the live staging log
// (test/vectors/v2/staging/, capture commands in its README). Public data
// only: the statements are payload-detached, so these check heads, proofs,
// consistency and headers under the pinned staging key, and that a staging
// key never counts for the production log.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  verifyV2Sth, verifyV2Inclusion, verifyStatement, parseStatement, readHeader, verifyConsistency, parseHash,
  PINNED_V2_LOGS, V2_PRODUCTION_LOG_ID,
} from '../dist/index.js';

const load = (f) => JSON.parse(readFileSync(new URL(`./vectors/v2/staging/${f}`, import.meta.url))).data;
const STG = PINNED_V2_LOGS.staging;
const PROD = PINNED_V2_LOGS.production;
const sth1301 = load('sth-1301.json');
const sth10 = load('sth-10.json');
const entries = [load('entry-1300.json'), load('entry-1299.json')];
const flip = (b64, i = 3) => { const b = Buffer.from(b64, 'base64'); b[i] ^= 0x01; return b.toString('base64'); };

test('staging heads verify under the pinned staging key', async () => {
  for (const s of [sth1301, sth10, ...entries.map((e) => e.sth)]) {
    const r = await verifyV2Sth(s, STG);
    assert.deepEqual(r.errors, [], JSON.stringify(s).slice(0, 80));
    assert.equal(r.key_id, 'tm-log-2026-11');
  }
});

test('tamper: a flipped bit in a staging head\'s signature, size or root', async () => {
  const sig = { ...sth1301, signature: { ...sth1301.signature, value: flip(sth1301.signature.value) } };
  assert.match((await verifyV2Sth(sig, STG)).errors[0], /^sth_signature_invalid/);
  assert.match((await verifyV2Sth({ ...sth1301, tree_size: 1302 }, STG)).errors[0], /^sth_signature_invalid/);
  const root = sth1301.root_hash.slice(0, -1) + (sth1301.root_hash.endsWith('3') ? '4' : '3');
  assert.match((await verifyV2Sth({ ...sth1301, root_hash: root }, STG)).errors[0], /^sth_signature_invalid/);
  assert.match((await verifyV2Sth({ ...sth1301, extra: 1 }, STG)).errors[0], /^sth_malformed: unexpected field/);
  assert.match((await verifyV2Sth({ ...sth1301, root_hash: sth1301.root_hash.toUpperCase().replace('0X', '0x') }, STG)).errors[0], /^sth_malformed/);
  // The head's carried public_key is only compared, never trusted.
  const carried = { ...sth1301, signature: { ...sth1301.signature, public_key: PINNED_V2_LOGS.staging.statement_keys[0].public_key } };
  assert.match((await verifyV2Sth(carried, STG)).errors[0], /^public_key_mismatch/);
});

test('staging pin used for a production claim is refused', async () => {
  // A staging head checked as production: wrong log, refused before keys.
  assert.match((await verifyV2Sth(sth1301, PROD)).errors[0], /^log_id_mismatch: head names tunnelmind-log-v2-staging/);
  // A head relabelled as production: the staging pins refuse the log_id,
  // and the production pins hold no key (so the staging key never counts).
  const relabelled = { ...sth1301, log_id: V2_PRODUCTION_LOG_ID };
  assert.match((await verifyV2Sth(relabelled, STG)).errors[0], /^log_id_mismatch/);
  assert.match((await verifyV2Sth(relabelled, PROD)).errors[0], /^unknown_log_key/);
  // And a pin set that names the production log with the staging key
  // (a mis-pin) still fails: the relabel broke the signature.
  const misPin = { ...STG, log_id: V2_PRODUCTION_LOG_ID };
  assert.match((await verifyV2Sth(relabelled, misPin)).errors[0], /^sth_signature_invalid/);
});

test('staging inclusion proofs verify, and a flipped path bit fails', async () => {
  for (const e of entries) {
    const leaf = parseHash(e.leaf_hash); // from the capture: a math check of the live proof
    const r = await verifyV2Inclusion(leaf, e, e.sth, STG);
    assert.deepEqual(r.errors, []);
    assert.equal(r.status, 'included');
    assert.equal(r.leaf_index, e.leaf_index);
    const path = [...e.inclusion_path];
    path[1] = path[1].slice(0, -1) + (path[1].endsWith('0') ? '1' : '0');
    assert.match((await verifyV2Inclusion(leaf, { ...e, inclusion_path: path }, e.sth, STG)).errors[0], /^inclusion_invalid/);
    const other = parseHash(entries.find((x) => x !== e).leaf_hash);
    assert.match((await verifyV2Inclusion(other, e, e.sth, STG)).errors[0], /^leaf_mismatch/);
  }
  const inc = load('inclusion-5-10.json');
  assert.equal((await verifyV2Inclusion(parseHash(inc.leaf_hash), inc, inc.sth, STG)).status, 'included');
});

test('staging consistency 10 -> 1301 between two signed heads', async () => {
  const c = load('consistency-10-1301.json');
  const ok = await verifyConsistency({
    first: sth10.tree_size, second: sth1301.tree_size,
    firstRoot: parseHash(sth10.root_hash), secondRoot: parseHash(sth1301.root_hash), proof: c.proof.map(parseHash),
  });
  assert.equal(ok, true);
});

test('staging detached statements: D4 header, and no signature check without the payload', async () => {
  for (const e of entries) {
    const b = new Uint8Array(Buffer.from(e.statement, 'base64'));
    const p = parseStatement(b);
    assert.equal(p.ok, true);
    assert.equal(p.st.payload, null);
    const h = readHeader(p.st.header);
    assert.deepEqual({ iss: h.h.iss, kid: h.h.kid, sub: h.h.sub }, { iss: e.iss, kid: e.kid, sub: e.sub });
    assert.equal(h.h.cty, 'application/vnd.tunnelmind.wx-receipt+json');
    const r = await verifyStatement(b, { log: 'staging', fetcher: () => { throw new Error('no fetch'); } });
    assert.match(r.errors[0], /^payload_detached/);
    assert.equal(r.profile, 'staging');
    assert.equal(r.valid, false);
  }
});
