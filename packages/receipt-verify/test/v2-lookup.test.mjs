// The Q12 lookup (ADR-052 D9, Q12 pick (a)) inside verifyReceipt, the
// testProfile option that G5 check 3 runs, and verify-log.mjs --statement
// (G5 check 2's two kept runs), all against the RECORDED answers in
// test/vectors/v2/test-profile/ (the lookup route is not deployed yet).

import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { verifyReceipt, canonicalizeBytes, PINNED_KEY_BUNDLE, PINNED_LOG_KEYS } from '../dist/index.js';
import { _replaceActivePinsForTests, _restoreActivePinsForTests } from '../dist/active-pins.js';
import { build, ISS, V2_LOG_KEY, RECEIPT_KEY, signSth, MTH, CONSISTENCY } from '../scripts/gen-v2-vectors.mjs';

const DIR = new URL('./vectors/v2/test-profile/', import.meta.url);
const load = (f) => JSON.parse(readFileSync(new URL(f, DIR)));
const PROFILE = load('profile.json');
const RECEIPT = load('receipt.json');
const LOOKUP = load('lookup-200.json');
const V1_404 = load('v1-proof-404-not-sequenced.json');
const FEED = { feed_version: 1, updated_at: '2026-11-29T00:00:00Z', revoked_keys: [], revoked_receipts: [] };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const json = (status, body) => new Response(body === null ? null : JSON.stringify(body), { status });

/** The test logs' routes: v1 proof (not sequenced, or absent), v2 lookup. */
function testLogs({ v1 = 'pending', v2 = () => json(200, LOOKUP) } = {}, calls = []) {
  return async (url) => {
    calls.push(url);
    const u = new URL(url);
    if (u.pathname === '/v1/receipts/log/proof') {
      const id = u.searchParams.get('receipt_id');
      return json(404, v1 === 'pending' ? V1_404 : { ok: false, error: `no receipt ${id}` });
    }
    if (u.pathname === '/v2/log/entries') return v2(u);
    return json(500, { ok: false });
  };
}
const run = (receipt, logs, extra = {}) => verifyReceipt(receipt, { testProfile: PROFILE, v2Lookup: true, revocations: FEED, fetcher: logs, ...extra });

test('vectors: regenerating test-profile/ gives the committed bytes', () => {
  for (const [name, v] of Object.entries(build())) {
    assert.equal(readFileSync(new URL(name, DIR), 'utf8'), JSON.stringify(v, null, 2) + '\n', name);
  }
});

test('G5 check 3 shape: a post-freeze receipt, v1 pending, v2 lookup -> included', async () => {
  const calls = [];
  const r = await run(RECEIPT, testLogs({}, calls));
  assert.deepEqual(r.errors, []);
  assert.equal(r.log.status, 'included');
  assert.equal(r.log.via, 'v2_lookup');
  assert.equal(r.log.log_id, 'tunnelmind-receipts-log-test-v2');
  assert.equal(r.log.leaf_index, 4);
  assert.equal(r.log.tree_size, 7);
  assert.equal(r.log.sth_timestamp, LOOKUP.data.sth.timestamp);
  assert.equal(r.log.earliest_sth_timestamp, LOOKUP.data.earliest_sth.timestamp);
  assert.equal(r.profile, 'test');
  assert.equal(r.valid, false, 'never valid under a test profile');
  // The lookup sends the pinned iss and the hash of the receipt held.
  const q = new URL(calls.find((c) => c.includes('/v2/log/entries')));
  assert.equal(q.searchParams.get('iss'), ISS);
  assert.equal(q.searchParams.get('receipt_id'), RECEIPT.receipt_id);
  assert.equal(q.searchParams.get('payload_sha256'), sha(canonicalizeBytes(RECEIPT)));
});

test('v1 absent moves on to v2 too (Q23); v2 404 keeps v1\'s status', async () => {
  assert.equal((await run(RECEIPT, testLogs({ v1: 'absent' }))).log.status, 'included');
  const p = await run(RECEIPT, testLogs({ v2: () => json(404, { ok: false }) }));
  assert.equal(p.log.status, 'pending');
  assert.match(p.errors.join(), /pending in v1 .* and in v2/);
  const a = await run(RECEIPT, testLogs({ v1: 'absent', v2: () => json(404, { ok: false }) }));
  assert.equal(a.log.status, 'absent');
  const w = await run(RECEIPT, testLogs({ v2: () => json(204, null) }));
  assert.equal(w.log.status, 'pending');
});

test('v2 unreachable is an error, never a pass', async () => {
  const r = await run(RECEIPT, testLogs({ v2: () => { throw new Error('connection reset'); } }));
  assert.match(r.errors.join(), /v2 lookup: unavailable: connection reset/);
  assert.notEqual(r.log.status, 'included');
});

test('the lookup is off unless asked (this release), so v1 pending stays pending', async () => {
  const calls = [];
  const r = await verifyReceipt(RECEIPT, { testProfile: PROFILE, revocations: FEED, fetcher: testLogs({}, calls) });
  assert.equal(r.log.status, 'pending');
  assert.ok(!calls.some((c) => c.includes('/v2/')));
});

test('tamper: lookup answers that must fail', async () => {
  const d = LOOKUP.data;
  const variant = (data) => testLogs({ v2: () => json(200, { ok: true, data: { ...d, ...data } }) });
  // Another statement's bytes (a flipped signature bit).
  const s = Buffer.from(d.statement, 'base64'); s[s.length - 5] ^= 0x01;
  const r1 = await run(RECEIPT, variant({ statement: s.toString('base64') }));
  assert.match(r1.errors.join(), /v2 statement: signature_invalid/);
  assert.equal(r1.log.status, 'failed');
  // A flipped bit in the proof.
  const path = [...d.inclusion_path]; path[0] = path[0].slice(0, -1) + (path[0].endsWith('0') ? '1' : '0');
  assert.match((await run(RECEIPT, variant({ inclusion_path: path }))).errors.join(), /inclusion_invalid/);
  // A flipped bit in the head signature.
  const v = Buffer.from(d.sth.signature.value, 'base64'); v[0] ^= 0x01;
  assert.match((await run(RECEIPT, variant({ sth: { ...d.sth, signature: { ...d.sth.signature, value: v.toString('base64') } } }))).errors.join(), /sth_signature_invalid/);
  // A head of another log.
  assert.match((await run(RECEIPT, variant({ sth: { ...d.sth, log_id: 'tunnelmind-receipts-log-v2' } }))).errors.join(), /log_id_mismatch/);
  // A vdp-style edit: the answer's tree size or index changed.
  assert.match((await run(RECEIPT, variant({ tree_size: 8 }))).errors.join(), /proof_head_mismatch/);
  assert.equal((await run(RECEIPT, variant({ leaf_index: 5 }))).log.status, 'failed');
  // A broken earliest head or consistency proof.
  const cp = { ...d.consistency, proof: [...d.consistency.proof].reverse() };
  assert.match((await run(RECEIPT, variant({ consistency: cp }))).errors.join(), /earliest head: consistency/);
  // An earliest head that does not cover the entry (size 4 <= index 4),
  // and one dated after the newest head, each correctly signed.
  const stmt = Buffer.from(load('statement.json').statement, 'base64');
  const lh = (x) => createHash('sha256').update(Buffer.concat([Buffer.from([0]), x])).digest();
  const D = [0, 1, 2, 3].map((i) => lh(Buffer.from(`test v2 leaf ${i}`)));
  D.push(lh(stmt), lh(Buffer.from('test v2 leaf 5')), lh(Buffer.from('test v2 leaf 6')));
  const e4 = signSth({ tree_size: 4, root: MTH(D.slice(0, 4)), timestamp: '2026-11-29T00:00:01.000Z' });
  const c4 = { first: 4, second: 7, proof: CONSISTENCY(4, D).map((h) => '0x' + h.toString('hex')) };
  assert.match((await run(RECEIPT, variant({ earliest_sth: e4, consistency: c4 }))).errors.join(), /earliest head: its size does not cover the entry/);
  const eLate = signSth({ tree_size: 5, root: MTH(D.slice(0, 5)), timestamp: '2026-11-30T00:00:00.000Z' });
  assert.match((await run(RECEIPT, variant({ earliest_sth: eLate }))).errors.join(), /earliest head: it is dated after the newest head/);
  // A statement field that is not canonical base64.
  assert.match((await run(RECEIPT, variant({ statement: 'not base64!' }))).errors.join(), /canonical standard base64/);
});

test('tamper: the receipt held is not the statement\'s payload', async () => {
  // Same id and key, another payload (re-signed so checks 1-7 pass).
  const { signReceipt } = await import('../scripts/gen-v2-vectors.mjs');
  const other = signReceipt({ ...RECEIPT, payload: { verdict: 'ok', checked: 4 }, payload_hash: '0x' + sha(canonicalizeBytes({ verdict: 'ok', checked: 4 })) });
  const r = await run(other, testLogs());
  assert.equal(r.log.status, 'failed');
  assert.match(r.errors.join(), /v2 statement: signature_invalid/);
});

test('testProfile refuses trust options and broken profiles', async () => {
  for (const extra of [{ keys: PROFILE.bundle }, { keysUrl: 'https://x.test/k' }, { logProofUrl: 'https://x.test/p' }, { logKeys: PROFILE.v1.log_keys }, { requireInclusion: false }, { unsafeSkipRevocations: true }]) {
    const r = await run(RECEIPT, testLogs(), extra);
    assert.match(r.errors[0], /^test_profile_exclusive/, JSON.stringify(Object.keys(extra)));
    assert.equal(r.valid, false);
  }
  const prodV1 = { ...PROFILE, v1: { ...PROFILE.v1, log_keys: { ...PROFILE.v1.log_keys, log_id: PINNED_LOG_KEYS.log_id } } };
  assert.match((await run(RECEIPT, testLogs(), { testProfile: prodV1 })).errors[0], /^test_profile_invalid: v1 log_id/);
  const mixed = { ...PROFILE, bundle: { keys: [...PROFILE.bundle.keys, PINNED_KEY_BUNDLE.keys[0]] } };
  assert.match((await run(RECEIPT, testLogs(), { testProfile: mixed })).errors[0], /^test_profile_mixed/);
});

// ── production path: the lookup is refused while v2 is unpinned ─────────────

let issuerKey;
before(() => {
  issuerKey = RECEIPT_KEY;
  _replaceActivePinsForTests({
    bundle: { ...PINNED_KEY_BUNDLE, keys: [{ ...PROFILE.bundle.keys[0], key_id: RECEIPT.signature.key_id }] },
    logKeys: { log_id: PINNED_LOG_KEYS.log_id, keys: [{ key_id: RECEIPT.signature.key_id, public_key: issuerKey.b64, from_tree_size: 0, until_tree_size: null, shared_with_receipts: true }] },
  });
});

test('production: v1 pending + v2Lookup -> log_not_pinned, nothing sent to v2', async () => {
  const calls = [];
  const logs = async (url) => {
    calls.push(url);
    return json(404, { ok: false, error: `receipt ${RECEIPT.receipt_id} is not yet sequenced into the log` });
  };
  const r = await verifyReceipt(RECEIPT, { v2Lookup: true, revocations: FEED, fetcher: logs });
  assert.equal(r.profile, 'production');
  assert.match(r.errors.join(), /log_not_pinned: v2 lookup: tunnelmind-receipts-log-v2/);
  assert.ok(!calls.some((c) => c.includes('/v2/')));
  assert.equal(r.valid, false);
});

test('production: filled v2 pins + v2Lookup -> v2_preconditions_unmet, nothing sent to v2', async () => {
  // The test v2 pins in the production role, keyed to the pinned bundle's
  // key: everything a lookup needs, so only the precondition gate stops it.
  const prev = _replaceActivePinsForTests({ v2: { production: {
    ...PROFILE.v2, log_id: 'tunnelmind-receipts-log-v2',
    statement_keys: [{ ...PROFILE.v2.statement_keys[0], key_id: RECEIPT.signature.key_id }],
  } } });
  try {
    const calls = [];
    const r = await verifyReceipt(RECEIPT, { v2Lookup: true, revocations: FEED, fetcher: testLogs({}, calls) });
    assert.match(r.errors.join(), /v2_preconditions_unmet: v2 lookup: production v2 pins need landmarks, includedBy, d11Dating, d8Link, pinsNotSwappable first/);
    assert.ok(calls.some((c) => c.includes('/v1/')), 'v1 was asked');
    assert.deepEqual(calls.filter((c) => c.includes('/v2/')), [], 'no request to /v2/');
    assert.notEqual(r.log.status, 'included');
  } finally { _restoreActivePinsForTests(prev); }
});

// ── verify-log.mjs --statement (G5 check 2's two kept runs) ──────────────────

const CLI = new URL('../scripts/verify-log.mjs', import.meta.url).pathname;
const cli = (...args) => {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
  return { status: r.status, out: r.stdout.trim() ? JSON.parse(r.stdout) : null };
};
const f = (n) => new URL(n, DIR).pathname;

test('cli: statement + receipt + v2 log key -> exit 0, inclusion and sth_signature true', () => {
  const r = cli('inclusion', f('lookup-200.json'), '--key', V2_LOG_KEY.b64, '--receipt', f('receipt.json'),
    '--statement', f('statement.json'), '--log-id', 'tunnelmind-receipts-log-test-v2', `--statement-key=${RECEIPT_KEY.b64}`);
  assert.deepEqual(r, { status: 0, out: { inclusion: true, sth_signature: true, payload_match: true, statement_header: true, statement_signature: true, log_id: true } });
  // The detached statement from the lookup answer works the same way.
  const d = cli('inclusion', f('lookup-200.json'), '--key', V2_LOG_KEY.b64, '--receipt', f('receipt.json'), '--statement', f('lookup-200.json'));
  assert.deepEqual(d, { status: 0, out: { inclusion: true, sth_signature: true, payload_detached: true } });
});

test('cli: a receipt that is not the statement\'s payload -> exit 1, inclusion false', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'rv-v2-'));
  const other = join(tmp, 'other.json');
  writeFileSync(other, JSON.stringify({ ...RECEIPT, receipt_id: '019a0000-0000-7000-8000-00000000c3a2' }));
  const r = cli('inclusion', f('lookup-200.json'), '--key', V2_LOG_KEY.b64, '--receipt', other, '--statement', f('statement.json'));
  assert.deepEqual(r, { status: 1, out: { inclusion: false, sth_signature: true, payload_match: false } });
  const d = cli('inclusion', f('lookup-200.json'), '--key', V2_LOG_KEY.b64, '--receipt', other, '--statement', f('lookup-200.json'));
  assert.equal(d.status, 1);
  assert.equal(d.out.inclusion, false);
});

test('cli: wrong log key, wrong log id, wrong statement key -> exit 1', () => {
  const base = [f('lookup-200.json'), '--receipt', f('receipt.json'), '--statement', f('statement.json')];
  assert.equal(cli('inclusion', ...base, '--key', RECEIPT_KEY.b64).out.sth_signature, false);
  const l = cli('inclusion', ...base, '--key', V2_LOG_KEY.b64, '--log-id', 'tunnelmind-receipts-log-v2');
  assert.deepEqual([l.status, l.out.log_id], [1, false]);
  const s = cli('inclusion', ...base, '--key', V2_LOG_KEY.b64, `--statement-key=${V2_LOG_KEY.b64}`);
  assert.deepEqual([s.status, s.out.statement_signature], [1, false]);
  // A forgery node:crypto alone accepts (small-order key, sig = B || 1) is
  // refused by the CLI's strict verifier.
  const tmp = mkdtempSync(join(tmpdir(), 'rv-v2-'));
  const st = Buffer.from(load('statement.json').statement, 'base64');
  const forged = Buffer.concat([st.subarray(0, st.length - 64), Buffer.from('5866666666666666666666666666666666666666666666666666666666666666', 'hex'), Buffer.from([1]), Buffer.alloc(31)]);
  writeFileSync(join(tmp, 'forged.cose'), forged);
  const identity = Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]).toString('base64');
  const fz = cli('inclusion', f('lookup-200.json'), '--key', V2_LOG_KEY.b64, '--receipt', f('receipt.json'), '--statement', join(tmp, 'forged.cose'), `--statement-key=${identity}`);
  assert.deepEqual([fz.status, fz.out.statement_header, fz.out.statement_signature], [1, true, false]);
  // A header outside D4's allow-list (alg -8) fails statement_header.
  const algBad = Buffer.from(st); algBad[algBad.indexOf(Buffer.from([0xa4, 0x01, 0x32])) + 2] = 0x27;
  writeFileSync(join(tmp, 'alg.cose'), algBad);
  const ab = cli('inclusion', f('lookup-200.json'), '--key', V2_LOG_KEY.b64, '--receipt', f('receipt.json'), '--statement', join(tmp, 'alg.cose'), `--statement-key=${RECEIPT_KEY.b64}`);
  assert.deepEqual([ab.status, ab.out.statement_header, ab.out.statement_signature], [1, false, false]);
  // Not a statement at all.
  const j = cli('inclusion', f('lookup-200.json'), '--key', V2_LOG_KEY.b64, '--receipt', f('receipt.json'), '--statement', f('receipt.json'));
  assert.deepEqual([j.status, j.out.statement, j.out.inclusion], [1, false, false]);
});
