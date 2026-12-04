// Receipts log v2 statements (ADR-052 D1-D4, D7): the CBOR decoder, strict
// Ed25519, the ADR's own worked examples (vector.py), and verifyStatement
// end to end under a test profile with every tamper case the gate lists.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  verifyStatement, parseStatement, readHeader, cborDecode, cborEncode, verifyEd25519Strict,
  PINNED_V2_LOGS, canonicalizeBytes,
} from '../dist/index.js';
import { checkStatement } from '../dist/statement.js';
import { acceptablePublicKey, canonicalPoint, smallOrder, scalarBelowL } from '../dist/ed25519-strict.js';
import { V2_PRODUCTION_PRECONDITIONS } from '../dist/index.js';
import { productionV2Refusal } from '../dist/pinned-v2.js';
import { decode as strictDecode } from '../dist/cbor.js';
import { activePins, _replaceActivePinsForTests, _restoreActivePinsForTests } from '../dist/active-pins.js';
import { parseStatementWith } from '../dist/statement.js';
import {
  build, makeStatement, signReceipt, signSth, testKey, MTH, PATH,
  RECEIPT_KEY, V2_LOG_KEY, ISS, CTY,
} from '../scripts/gen-v2-vectors.mjs';
import { createHash } from 'node:crypto';

const V = build();
const PROFILE = V['profile.json'];
const RECEIPT = V['receipt.json'];
const STATEMENT = Buffer.from(V['statement.json'].statement, 'base64');
const FEED = { feed_version: 1, updated_at: '2026-11-29T00:00:00Z', revoked_keys: [], revoked_receipts: [] };
const sha = (...p) => { const h = createHash('sha256'); for (const x of p) h.update(x); return h.digest(); };
const leafH = (d) => sha(Buffer.from([0]), d);
const hex0x = (b) => '0x' + Buffer.from(b).toString('hex');
const u8 = (b) => new Uint8Array(b);

/** A one-statement test v2 tree with `statement` at index 2 of 4, and its proof. */
function proofFor(statement, { log_id, key } = {}) {
  const D = [leafH(Buffer.from('a')), leafH(Buffer.from('b')), leafH(statement), leafH(Buffer.from('d'))];
  const sth = signSth({ tree_size: 4, root: MTH(D), timestamp: '2026-11-29T00:00:05.000Z', ...(log_id && { log_id }), ...(key && { key }) });
  return { proof: { leaf_index: 2, tree_size: 4, inclusion_path: PATH(2, D).map(hex0x), root_hash: sth.root_hash }, sth };
}
/** A fetcher that serves GET entries/{id} for the statements given. */
function entryFetcher(statements, calls = []) {
  return async (url) => {
    calls.push(url);
    for (const s of statements) {
      const id = sha(s).toString('hex');
      if (url === `${PROFILE.v2.entries_url}/${id}`) {
        const { proof, sth } = proofFor(s);
        return new Response(JSON.stringify({ ok: true, data: { entry_id: id, ...proof, sth } }), { status: 200 });
      }
    }
    return new Response('{"ok":false}', { status: 404 });
  };
}
const verifyT = (bytes, extra = {}) => verifyStatement(u8(bytes), { testProfile: PROFILE, revocations: FEED, fetcher: entryFetcher([STATEMENT]), ...extra });

// ── CBOR ─────────────────────────────────────────────────────────────────────

test('cbor: round trip and the deterministic refusals', () => {
  const v = new Map([[1, -19], [3, 'x'], [4, new Uint8Array([1, 2])], [15, new Map([[1, 'a'], [2, 'b']])]]);
  const b = cborEncode(v);
  assert.deepEqual(cborEncode(cborDecode(b).value), b);
  const refuse = (h, why) => { const r = cborDecode(Buffer.from(h, 'hex')); assert.equal(r.ok, false, h); assert.match(r.reason, why); };
  refuse('1817', /non-minimal/);            // 23 written with a 1-byte head
  refuse('5f4001ff', /indefinite/);         // indefinite byte string
  refuse('a201010101', /duplicate/);        // {1:1, 1:1}
  refuse('a202010101', /out of order/);     // {2:1, 1:1}
  refuse('0101', /trailing/);
  refuse('f93c00', /float/);                // half float 1.0
  refuse('f5', /simple/);                   // true
  refuse('5a7fffffff', /truncated/);        // a 2 GiB length claim
  refuse('9a7fffffff', /truncated/);        // a huge array claim
  refuse('81'.repeat(40) + '00', /too deep/);
});

// ── strict Ed25519 (D7) ──────────────────────────────────────────────────────

const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const P = (1n << 255n) - 19n;
const le = (n) => { const b = new Uint8Array(32); for (let i = 0; i < 32; i++) { b[i] = Number(n & 0xffn); n >>= 8n; } return b; };
const leInt = (b) => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };

const B = new Uint8Array(Buffer.from('5866666666666666666666666666666666666666666666666666666666666666', 'hex'));
const cat = (...a) => new Uint8Array(Buffer.concat(a.map((x) => Buffer.from(x))));
const platform = async (pub, sig, msg) => {
  try {
    const k = await crypto.subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify('Ed25519', k, sig, msg);
  } catch { return false; }
};
/** A real key's clamped scalar a (from its seed) and public key A. */
function scalarOf(label) {
  const seed = createHash('sha256').update(`receipt-verify test key: ${label}`).digest();
  const h = createHash('sha512').update(seed).digest();
  const a = Buffer.from(h.subarray(0, 32)); a[0] &= 248; a[31] &= 127; a[31] |= 64;
  return leInt(a);
}
const kOf = (R, A, M) => leInt(createHash('sha512').update(Buffer.concat([Buffer.from(R), Buffer.from(A), Buffer.from(M)])).digest()) % L;

test('strict Ed25519: the helpers, directly', () => {
  assert.equal(scalarBelowL(le(L - 1n)), true);
  assert.equal(scalarBelowL(le(L)), false);
  assert.equal(canonicalPoint(le(P - 1n)), true);
  assert.equal(canonicalPoint(le(P)), false);
  assert.equal(canonicalPoint(le(P + 1n)), false);
  assert.equal(canonicalPoint(B), true);
  for (const h of ['0100000000000000000000000000000000000000000000000000000000000000', 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    '0000000000000000000000000000000000000000000000000000000000000000', '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', '0100000000000000000000000000000000000000000000000000000000000080']) {
    const b = u8(Buffer.from(h, 'hex'));
    assert.equal(smallOrder(b), true, h);
    assert.equal(acceptablePublicKey(b), false, h);
  }
  assert.equal(smallOrder(B), false);
  assert.equal(acceptablePublicKey(B), true);
  assert.equal(acceptablePublicKey(u8(RECEIPT_KEY.pub)), true);
  assert.equal(acceptablePublicKey(le(P + 1n)), false);
});

test('strict Ed25519: forgeries a platform may accept are refused', async () => {
  const msg = new TextEncoder().encode('any message at all');
  const ID = le(1n);
  // Each vector passes the platform's own verify, so each refusal below is
  // the strict check's, not WebCrypto's: removing it fails this test.
  const cases = [
    // A = identity (small order): [S]B = R + [k]A holds for R = B, S = 1.
    ['small-order A', ID, cat(B, le(1n))],
    // A = R = identity, S = 0: [0]B = identity.
    ['small-order A and R', ID, cat(ID, le(0n))],
    // A = identity written with y = p + 1 (not canonical, and not in the
    // small-order list, so only canonicalPoint catches it).
    ['non-canonical A', le(P + 1n), cat(B, le(1n))],
  ];
  // A real key with R = identity: S = k * a mod L satisfies the equation.
  const A = u8(RECEIPT_KEY.pub);
  cases.push(['small-order R, real A', A, cat(ID, le((kOf(ID, A, msg) * scalarOf('test receipt key')) % L))]);
  // Node 20/22 (OpenSSL 3.0) accept all four; newer OpenSSL refuses some.
  // Where the platform accepts one, strict must refuse it; and under a
  // platform verify that accepts everything, strict must refuse all four,
  // so the refusal never depends on which OpenSSL is underneath.
  let accepted = 0;
  for (const [name, pub, sig] of cases) {
    if (await platform(pub, sig, msg)) accepted += 1;
    assert.equal(await verifyEd25519Strict(pub, sig, msg), false, `${name}: strict refuses it`);
  }
  const subtle = globalThis.crypto.subtle;
  const real = subtle.verify;
  subtle.verify = async () => true;
  try {
    for (const [name, pub, sig] of cases) assert.equal(await verifyEd25519Strict(pub, sig, msg), false, `${name}: strict refuses it on a lax platform`);
  } finally { subtle.verify = real; }
  if (Number(process.versions.node.split('.')[0]) <= 22) assert.equal(accepted, cases.length, 'OpenSSL 3.0 accepts every one of these forgeries');
  // S + L and a non-canonical R: the platform (OpenSSL / BoringSSL) refuses
  // these itself; the helper tests above pin the strict checks for a
  // platform that would not.
  const sig = u8(RECEIPT_KEY.sign(Buffer.from(msg)));
  assert.equal(await verifyEd25519Strict(A, sig, msg), true);
  const sPlusL = Uint8Array.from(sig); sPlusL.set(le(leInt(sig.subarray(32)) + L), 32);
  assert.equal(await verifyEd25519Strict(A, sPlusL, msg), false);
});

test('strict Ed25519: S + L and non-canonical R are refused even on a lax platform', async () => {
  // OpenSSL refuses these two itself, so stand in a platform verify that
  // accepts everything: the strict checks must still refuse.
  const msg = new TextEncoder().encode('m');
  const A = u8(RECEIPT_KEY.pub);
  const sig = u8(RECEIPT_KEY.sign(Buffer.from(msg)));
  const sPlusL = Uint8Array.from(sig); sPlusL.set(le(leInt(sig.subarray(32)) + L), 32);
  const rBad = Uint8Array.from(sig); rBad.set(le(P + 1n), 0);
  const subtle = globalThis.crypto.subtle;
  const real = subtle.verify;
  subtle.verify = async () => true;
  try {
    assert.equal(await verifyEd25519Strict(A, sig, msg), true, 'the stub is in use');
    assert.equal(await verifyEd25519Strict(A, sPlusL, msg), false, 'S + L');
    assert.equal(await verifyEd25519Strict(A, rBad, msg), false, 'non-canonical R');
  } finally { subtle.verify = real; }
});

// ── the ADR's worked examples (vector.py) ────────────────────────────────────

const VP = JSON.parse(readFileSync(new URL('./vectors/v2/adr052-vector-py.json', import.meta.url)));
test('vector.py: both dialects parse, carry D4 headers and give the ADR\'s leaves', async () => {
  const ADR = { wx: '0x225b95d9463506055f363bd5e2850ef6aeb76dcc6fd0f63ea3b170bbb77d78a8', lens: '0x4eb05c14d761b8b847be174767f635c72586ef4d2cc0c43f344a900fb99cd733' };
  for (const [name, d] of Object.entries(VP)) {
    const b = Buffer.from(d.statement_hex, 'hex');
    const p = parseStatement(u8(b));
    assert.equal(p.ok, true, name);
    const h = readHeader(p.st.header);
    assert.equal(h.ok, true);
    assert.deepEqual({ cty: h.h.cty, iss: h.h.iss, sub: h.h.sub, kid: h.h.kid }, { cty: d.cty, iss: d.iss, sub: d.sub, kid: d.kid });
    assert.equal(hex0x(leafH(b)), ADR[name]);
    assert.equal(d.leaf, ADR[name]);
    // The placeholder signature must fail under any real key bound to it.
    const pins = { ...PROFILE.v2, statement_keys: [{ key_id: d.kid, public_key: RECEIPT_KEY.b64, use: 'receipt', iss: d.iss, cty: d.cty }] };
    const c = await checkStatement({ bytes: u8(b), pins });
    assert.match(c.errors[0], /^signature_invalid/);
    // D3: the same content with a non-minimal payload length is refused.
    const alt = parseStatement(u8(Buffer.from(d.non_minimal_payload_length_hex, 'hex')));
    assert.equal(alt.ok, false);
    assert.match(alt.reason, /^malformed_cose/);
  }
});

// ── verifyStatement under the test profile ───────────────────────────────────

test('test profile: the post-freeze statement verifies and proves; valid stays false', async () => {
  const r = await verifyT(STATEMENT);
  assert.deepEqual(r.errors, []);
  assert.equal(r.valid, false);
  assert.equal(r.profile, 'test');
  assert.equal(r.profile_name, PROFILE.name);
  assert.equal(r.log.status, 'included');
  assert.equal(r.log.log_id, 'tunnelmind-receipts-log-test-v2');
  assert.equal(r.sub, 'lens:scry:example.test');
  assert.equal(r.receipt_id, RECEIPT.receipt_id);
  assert.match(r.warnings.join(), /TEST profile/);
});

test('detached statement: needs the receipt, and verifies with it', async () => {
  const p = parseStatement(u8(STATEMENT));
  const detached = cborEncode({ tag: 18, value: [p.st.protectedBytes, new Map(), null, p.st.signature] });
  const r1 = await verifyT(detached);
  assert.match(r1.errors[0], /^payload_detached/);
  const r2 = await verifyT(detached, { receipt: RECEIPT });
  assert.deepEqual(r2.errors, []);
  assert.equal(r2.log.status, 'included');
});

test('tamper: wrong key (same kid, another signer)', async () => {
  const s = makeStatement(RECEIPT, { sub: 'lens:scry:example.test', key: testKey('intruder') });
  const r = await verifyT(s);
  assert.match(r.errors[0], /^signature_invalid/);
  assert.equal(r.valid, false);
});

test('tamper: a flipped bit in the payload', async () => {
  const s = Buffer.from(STATEMENT);
  const at = s.indexOf(Buffer.from('"checked":3')) + 10;
  s[at] ^= 0x01; // '3' -> '2'
  const r = await verifyT(s);
  assert.match(r.errors[0], /^signature_invalid/);
});

test('tamper: a flipped bit in the proof and in the head signature', async () => {
  const { proof, sth } = proofFor(STATEMENT);
  const path = [...proof.inclusion_path];
  path[0] = path[0].slice(0, -1) + (path[0].endsWith('0') ? '1' : '0');
  const r1 = await verifyT(STATEMENT, { testProfile: undefined, log: undefined });
  assert.match(r1.errors[0], /^log_not_pinned/, 'without the profile, production is not pinned');
  // inclusion cannot be passed with a profile, so check the v2 math directly.
  const { verifyV2Inclusion } = await import('../dist/index.js');
  const leaf = u8(leafH(STATEMENT));
  assert.equal((await verifyV2Inclusion(leaf, proof, sth, PROFILE.v2)).status, 'included');
  const bad = await verifyV2Inclusion(leaf, { ...proof, inclusion_path: path }, sth, PROFILE.v2);
  assert.match(bad.errors[0], /^inclusion_invalid/);
  const v = Buffer.from(sth.signature.value, 'base64'); v[5] ^= 0x10;
  const badSig = await verifyV2Inclusion(leaf, proof, { ...sth, signature: { ...sth.signature, value: v.toString('base64') } }, PROFILE.v2);
  assert.match(badSig.errors[0], /^sth_signature_invalid/);
  // The size and index come from the signed head, never from the proof.
  const edited = await verifyV2Inclusion(leaf, { ...proof, tree_size: 5 }, sth, PROFILE.v2);
  assert.match(edited.errors[0], /^proof_head_mismatch/);
  const otherIdx = await verifyV2Inclusion(leaf, { ...proof, leaf_index: 3 }, sth, PROFILE.v2);
  assert.equal(otherIdx.status, 'failed');
});

test('tamper: wrong log_id (a head of another log)', async () => {
  const { verifyV2Inclusion } = await import('../dist/index.js');
  const { proof, sth } = proofFor(STATEMENT, { log_id: 'tunnelmind-receipts-log-test-v3' });
  const r = await verifyV2Inclusion(u8(leafH(STATEMENT)), proof, sth, PROFILE.v2);
  assert.match(r.errors[0], /^log_id_mismatch/);
  // The fetched path too: a log serving another log's head is refused.
  const fetcher = async () => new Response(JSON.stringify({ ok: true, data: { ...proof, sth } }), { status: 200 });
  const r2 = await verifyT(STATEMENT, { fetcher });
  assert.match(r2.errors.join('\n'), /log_id_mismatch/);
  assert.equal(r2.log.status, 'failed');
});

test('tamper: an unknown header label (crit) is refused even when signed', async () => {
  const s = makeStatement(RECEIPT, { sub: 'lens:scry:example.test', extraHeader: [[2, [1]]] });
  const r = await verifyT(s);
  assert.match(r.errors[0], /^header_not_allowed: label 2 \(crit\)/);
  const s2 = makeStatement(RECEIPT, { sub: 'lens:scry:example.test', extraHeader: [[999, 'x']] });
  assert.match((await verifyT(s2)).errors[0], /^header_not_allowed/);
});

test('header and key binding: alg, iss, cty, kid, sub', async () => {
  const alg = Buffer.from(STATEMENT); // alg -19 is 0x32 right after the protected map's 0x01 key
  const at = alg.indexOf(Buffer.from([0xa4, 0x01, 0x32]));
  alg[at + 2] = 0x27; // -8 (EdDSA, deprecated)
  assert.match((await verifyT(alg)).errors[0], /^alg_mismatch/);
  assert.match((await verifyT(makeStatement(RECEIPT, { sub: 'lens:scry:example.test', iss: 'https://tunnelmind.ai' }))).errors[0], /^iss_mismatch/);
  assert.match((await verifyT(makeStatement(RECEIPT, { sub: 'lens:scry:example.test', cty: 'application/vnd.tunnelmind.wx-receipt+json' }))).errors[0], /^cty_mismatch/);
  assert.match((await verifyT(makeStatement(RECEIPT, { sub: 'lens:scry:example.test', kid: 'tm-log-2026-11' }))).errors[0], /^key_not_receipt/);
  assert.match((await verifyT(makeStatement(RECEIPT, { sub: 'lens:scry:example.test', kid: 'nobody' }))).errors[0], /^unknown_kid/);
  assert.match((await verifyT(makeStatement(RECEIPT, { sub: 'lens:scry:other.test' }))).errors[0], /^sub_mismatch/);
});

test('payload must be JCS and the inner receipt must verify', async () => {
  // Valid COSE signature over a payload that is not JCS (a space added).
  const jcs = Buffer.from(canonicalizeBytes(RECEIPT)).toString('utf8');
  const payload = Buffer.from(jcs.replace('{', '{ '));
  assert.notEqual(payload.length, jcs.length);
  JSON.parse(payload.toString('utf8')); // still one valid JSON document
  const h = new Map([[1, -19], [3, CTY], [4, u8(Buffer.from('test-receipt-2026-11'))], [15, new Map([[1, ISS], [2, 'lens:scry:example.test']])]]);
  const prot = cborEncode(h);
  const sig = RECEIPT_KEY.sign(Buffer.from(cborEncode(['Signature1', prot, new Uint8Array(0), u8(payload)])));
  const s = cborEncode({ tag: 18, value: [prot, new Map(), u8(payload), u8(sig)] });
  const nj = await verifyT(s);
  assert.match(nj.errors[0], /^payload_not_jcs/);
  assert.deepEqual(nj.errors.filter((e) => !e.startsWith('log inclusion')).length, 1, 'only the JCS check fails');
  // A correctly signed statement over a receipt whose own signature is bad.
  const broken = { ...RECEIPT, signature: { ...RECEIPT.signature, value: Buffer.alloc(64, 7).toString('base64') } };
  const r = await verifyT(makeStatement(broken, { sub: 'lens:scry:example.test' }));
  assert.match(r.errors[0], /^inner_receipt_invalid/);
  // ... and one signed with another embedded key than the pinned one.
  const k2 = testKey('second');
  const other = signReceipt({ ...RECEIPT, signature: { ...RECEIPT.signature, public_key: k2.b64 } }, k2);
  assert.match((await verifyT(makeStatement(other, { sub: 'lens:scry:example.test' }))).errors[0], /^inner_key_mismatch/);
});

test('encoding: unprotected header, payload length and tag must be exact', async () => {
  const p = parseStatement(u8(STATEMENT)).st;
  const withUnprot = cborEncode({ tag: 18, value: [p.protectedBytes, new Map([[394, 'x']]), p.payload, p.signature] });
  assert.match((await verifyT(withUnprot)).errors[0], /^malformed_cose: unprotected/);
  const notTagged = cborEncode([p.protectedBytes, new Map(), p.payload, p.signature]);
  assert.match((await verifyT(notTagged)).errors[0], /^malformed_cose/);
  const tag98 = cborEncode({ tag: 98, value: [p.protectedBytes, new Map(), p.payload, p.signature] });
  assert.match((await verifyT(tag98)).errors[0], /^malformed_cose/);
  // Non-minimal protected-header length head: same Sig_structure, other bytes.
  const b = Buffer.from(STATEMENT);
  const alt = Buffer.concat([b.subarray(0, 2), Buffer.from([0x59, 0x00, b[3]]), b.subarray(4)]);
  assert.match((await verifyT(alt)).errors[0], /^malformed_cose/);
});

test('inclusion is required by default: absent, pending, or opted out', async () => {
  const k = await verifyT(STATEMENT, { fetcher: async () => new Response('', { status: 404 }) });
  assert.equal(k.log.status, 'absent');
  assert.match(k.errors[0], /absent/);
  const p = await verifyT(STATEMENT, { fetcher: async () => new Response(null, { status: 204 }) });
  assert.equal(p.log.status, 'pending');
  const off = await verifyStatement(u8(STATEMENT), { log: 'staging', requireInclusion: false, revocations: FEED });
  assert.match(off.errors[0], /^unknown_kid/, 'a test key is not a staging key');
});

test('staging and production pins: separate, and production refuses', async () => {
  const prod = await verifyStatement(u8(STATEMENT), { revocations: FEED, fetcher: () => { throw new Error('must not fetch'); } });
  assert.match(prod.errors[0], /^log_not_pinned: tunnelmind-receipts-log-v2/);
  assert.equal(prod.errors.length, 1);
  assert.equal(prod.profile, 'production');
  assert.equal(PINNED_V2_LOGS.production.log_keys.length, 0);
  assert.ok(Object.isFrozen(PINNED_V2_LOGS.staging.log_keys));
  const stg = await verifyStatement(u8(STATEMENT), { log: 'staging', revocations: FEED });
  assert.equal(stg.profile, 'staging');
  assert.match(stg.errors[0], /^unknown_kid: test-receipt-2026-11 is not a pinned statement key of tunnelmind-log-v2-staging/);
});

test('test profile: exclusive, never mixed with production or staging pins', async () => {
  assert.match((await verifyT(STATEMENT, { log: 'staging' })).errors[0], /^test_profile_exclusive/);
  assert.match((await verifyT(STATEMENT, { inclusion: proofFor(STATEMENT) })).errors[0], /^test_profile_exclusive/);
  assert.match((await verifyT(STATEMENT, { requireInclusion: false })).errors[0], /^test_profile_exclusive/);
  const mixed = { ...PROFILE, v2: { ...PROFILE.v2, log_keys: [{ key_id: 'tm-log-2026-11', public_key: PINNED_V2_LOGS.staging.log_keys[0].public_key }] } };
  assert.match((await verifyT(STATEMENT, { testProfile: mixed })).errors[0], /^test_profile_mixed/);
  const prodId = { ...PROFILE, v2: { ...PROFILE.v2, log_id: 'tunnelmind-receipts-log-v2' } };
  assert.match((await verifyT(STATEMENT, { testProfile: prodId })).errors[0], /^test_profile_invalid/);
  const shared = { ...PROFILE, v2: { ...PROFILE.v2, log_keys: [{ key_id: 'tm-log-2026-11', public_key: RECEIPT_KEY.b64 }] } };
  assert.match((await verifyT(STATEMENT, { testProfile: shared })).errors[0], /reuses a key/);
});

test('weather sub: a station stream, _global, and a bet read through its commit', async () => {
  const wxPins = { ...PROFILE, v2: { ...PROFILE.v2, statement_keys: [{ ...PROFILE.v2.statement_keys[0], iss: 'https://test.tunnelmind.invalid/agents/wx', cty: 'application/vnd.tunnelmind.wx-receipt+json' }] } };
  const wx = (payload) => signReceipt({ ...RECEIPT, receipt_id: `019a0000-0000-7000-8000-${String(payload.seq).padStart(12, '0')}`, source: { lens: 'tm-weather', endpoint: 'wx-run', node_id: 'wx-run' }, subject: undefined, payload, payload_hash: hex0x(sha(canonicalizeBytes(payload))) });
  const st = (r, sub) => u8(makeStatement(JSON.parse(JSON.stringify(r)), { sub, iss: 'https://test.tunnelmind.invalid/agents/wx', cty: 'application/vnd.tunnelmind.wx-receipt+json' }));
  const commit = wx({ type: 'wx.forecast.commit', seq: 1, prev: null, station: 'KHOU' });
  const bet = wx({ type: 'wx.bet.commit', seq: 2, prev: null, reveal_commit_ref: JSON.parse(JSON.stringify(commit)).payload_hash });
  const refill = wx({ type: 'wx.refill', seq: 3, prev: null });
  const c = await checkStatement({ bytes: st(commit, 'wx:stream:KHOU'), pins: wxPins.v2 });
  assert.deepEqual(c.errors, []);
  assert.deepEqual((await checkStatement({ bytes: st(refill, 'wx:stream:_global'), pins: wxPins.v2 })).errors, []);
  assert.match((await checkStatement({ bytes: st(refill, 'wx:stream:KHOU'), pins: wxPins.v2 })).errors[0], /^sub_mismatch/);
  assert.match((await checkStatement({ bytes: st(bet, 'wx:stream:KHOU'), pins: wxPins.v2 })).errors[0], /^sub_unchecked/);
  assert.deepEqual((await checkStatement({ bytes: st(bet, 'wx:stream:KHOU'), pins: wxPins.v2, subjectStatements: [st(commit, 'wx:stream:KHOU')] })).errors, []);
  assert.match((await checkStatement({ bytes: st(bet, 'wx:stream:KDEN'), pins: wxPins.v2, subjectStatements: [st(commit, 'wx:stream:KHOU')] })).errors[0], /^sub_mismatch/);
});

test('never throws on junk', async () => {
  for (const junk of [new Uint8Array(0), u8(Buffer.from('d284', 'hex')), u8(Buffer.alloc(300 * 1024, 0xd2)), null, 'x']) {
    const r = await verifyT(junk);
    assert.equal(r.valid, false);
    assert.ok(r.errors.length > 0);
  }
});

// ── review fixes (Fable on #10) ──────────────────────────────────────────────

test('staging: every check runs and passes, but valid is never true', async () => {
  // The real staging payloads are private, so stand the test v2 pins in for
  // the staging role (internal hook, this process only) and verify a
  // statement that passes every check under them.
  const saved = _replaceActivePinsForTests({ v2: { staging: PROFILE.v2 } });
  try {
    const r = await verifyStatement(u8(STATEMENT), { log: 'staging', revocations: FEED, fetcher: entryFetcher([STATEMENT]) });
    assert.deepEqual(r.errors, []);
    assert.equal(r.log.status, 'included');
    assert.equal(r.profile, 'staging');
    assert.equal(r.valid, false, 'a caller reading only .valid cannot accept a staging proof');
    assert.match(r.warnings.join(), /valid is never true for staging/);
  } finally { _restoreActivePinsForTests(saved); }
});

test('production: a filled pin set is refused while the preconditions are unmet', async () => {
  const saved = _replaceActivePinsForTests({ v2: { production: { ...PROFILE.v2, log_id: 'tunnelmind-receipts-log-v2' } } });
  try {
    const r = await verifyStatement(u8(STATEMENT), { revocations: FEED, fetcher: () => { throw new Error('must not fetch'); } });
    assert.match(r.errors[0], /^v2_preconditions_unmet: production v2 pins need landmarks, includedBy, d11Dating, d8Link, pinsNotSwappable first/);
    assert.equal(r.valid, false);
  } finally { _restoreActivePinsForTests(saved); }
});

test('attached payload that is not JCS of the receipt given', async () => {
  const other = { ...RECEIPT, receipt_id: '019a0000-0000-7000-8000-00000000ffff' };
  const r = await verifyT(STATEMENT, { receipt: other });
  assert.match(r.errors[0], /^payload_mismatch/);
});

test('inner key_id differs from kid (same key)', async () => {
  const renamed = signReceipt({ ...RECEIPT, signature: { ...RECEIPT.signature, key_id: 'test-receipt-renamed' } });
  const s = makeStatement(renamed, { sub: 'lens:scry:example.test', kid: 'test-receipt-2026-11' });
  assert.match((await verifyT(s)).errors[0], /^inner_key_mismatch: kid test-receipt-2026-11, inner signature.key_id test-receipt-renamed/);
});

test('re-encode checks catch what a laxer decoder lets through', () => {
  const p = parseStatement(u8(STATEMENT)).st;
  // Whole statement: payload length written with a 4-byte head.
  const b = Buffer.from(STATEMENT);
  const at = b.indexOf(Buffer.from([0xa0])) + 1; // payload head follows the empty map
  assert.equal(b[at], 0x59);
  const n = b.readUInt16BE(at + 1);
  const alt = Buffer.concat([b.subarray(0, at), Buffer.from([0x5a, 0, 0, n >> 8, n & 0xff]), b.subarray(at + 3)]);
  assert.match(parseStatement(u8(alt)).reason, /non-minimal/); // the strict decoder refuses it itself
  const laxOuter = (x) => strictDecode(Buffer.from(x).equals(alt) ? u8(STATEMENT) : x);
  assert.equal(parseStatementWith(u8(alt), laxOuter).reason, 'malformed_cose: statement does not re-encode to itself');
  // Protected header: a non-minimal alg inside an otherwise canonical statement.
  const prot = Buffer.from(p.protectedBytes);
  const altProt = Buffer.concat([prot.subarray(0, 2), Buffer.from([0x38, 0x12]), prot.subarray(3)]); // -19 as 1-byte head
  const st2 = cborEncode({ tag: 18, value: [u8(altProt), new Map(), p.payload, p.signature] });
  assert.match(parseStatement(st2).reason, /protected header is not a map/);
  const laxInner = (x) => strictDecode(Buffer.from(x).equals(altProt) ? p.protectedBytes : x);
  assert.equal(parseStatementWith(st2, laxInner).reason, 'malformed_cose: protected header does not re-encode to itself');
});

test('cbor keeps a leading BOM in text (63 EF BB BF -> "﻿")', () => {
  const r = cborDecode(u8(Buffer.from('63efbbbf', 'hex')));
  assert.equal(r.ok, true);
  assert.equal(r.value, '﻿');
  assert.deepEqual(Buffer.from(cborEncode(r.value)), Buffer.from('63efbbbf', 'hex'));
});

test('a detached statement over the size cap once the payload is attached', async () => {
  const p = parseStatement(u8(STATEMENT)).st;
  const detached = cborEncode({ tag: 18, value: [p.protectedBytes, new Map(), null, p.signature] });
  const big = { ...RECEIPT, payload: { blob: 'x'.repeat(300 * 1024) } };
  assert.match((await verifyT(detached, { receipt: big })).errors[0], /^malformed_cose: over 262144 bytes with the payload attached/);
});

test('v2 head: key_id in the body must equal signature.key_id; strict RFC 3339 time', async () => {
  const { verifyV2Sth } = await import('../dist/index.js');
  const sign = (body) => ({ ...body, signature: { algorithm: 'Ed25519', key_id: 'tm-log-2026-11', value: V2_LOG_KEY.sign(Buffer.from(canonicalizeBytes(body))).toString('base64') } });
  const base = { log_id: 'tunnelmind-receipts-log-test-v2', root_hash: '0x' + '11'.repeat(32), timestamp: '2026-11-29T00:00:00.000Z', tree_size: 3 };
  assert.deepEqual((await verifyV2Sth(sign({ ...base, key_id: 'tm-log-2026-11' }), PROFILE.v2)).errors, []);
  assert.match((await verifyV2Sth(sign({ ...base, key_id: 'tm-log-2026-12' }), PROFILE.v2)).errors[0], /^sth_malformed: key_id must be in the signed body/);
  assert.match((await verifyV2Sth(sign(base), PROFILE.v2)).errors[0], /^sth_malformed: key_id must be in the signed body/);
  for (const t of ['2026-11-29 00:00:00Z', '2026-02-30T00:00:00Z', '2026-11-29T24:00:00Z', 'Sun, 29 Nov 2026 00:00:00 GMT', '2026-11-29T00:00:00', '2026-11-29t00:00:00z', '2026-11-29T00:00:00+24:00']) {
    assert.match((await verifyV2Sth(sign({ ...base, key_id: 'tm-log-2026-11', timestamp: t }), PROFILE.v2)).errors[0], /^sth_malformed: timestamp/, t);
  }
  assert.deepEqual((await verifyV2Sth(sign({ ...base, key_id: 'tm-log-2026-11', timestamp: '2028-02-29T23:59:59+05:30' }), PROFILE.v2)).errors, []);
});

test('production v2 pins stay empty until ADR-052\'s missing verifier features exist', () => {
  // PRECONDITION of the G5 check-1 pin PR: landmarks, includedBy, D11 dating
  // and the D8 link. This fails if a production pin lands first.
  const prod = PINNED_V2_LOGS.production;
  const pinned = prod.log_keys.length > 0 || prod.statement_keys.length > 0;
  const ready = Object.values(V2_PRODUCTION_PRECONDITIONS).every((v) => v === true);
  assert.ok(!pinned || ready, 'a production v2 pin was added before the preconditions were met');
  assert.deepEqual(Object.keys(V2_PRODUCTION_PRECONDITIONS).sort(), ['d11Dating', 'd8Link', 'includedBy', 'landmarks', 'pinsNotSwappable']);
  // And at run time: a filled pin set is still refused while any flag is false.
  const filled = { log_keys: [{}], statement_keys: [{}] };
  if (!ready) assert.match(productionV2Refusal(filled), /^v2_preconditions_unmet: production v2 pins need /);
  assert.match(productionV2Refusal(prod), /^log_not_pinned/);
});

test('parseStatement takes one argument: a second (map index, a function) is ignored', () => {
  const lax = () => ({ ok: true, value: new Map() });
  for (const extra of [0, 1, lax]) {
    const r = parseStatement(u8(STATEMENT), extra);
    assert.equal(r.ok, true, String(extra));
  }
  const alt = Buffer.from(STATEMENT); alt[alt.length - 1] ^= 1; // still well formed
  assert.deepEqual([u8(STATEMENT), u8(alt)].map(parseStatement).map((r) => r.ok), [true, true]);
  assert.equal(parseStatement(u8(Buffer.from('d284', 'hex')), lax).ok, false);
  assert.equal(parseStatement.length, 1);
});

test('active pins are deep-frozen and not reachable through the package exports', async () => {
  const a = activePins();
  for (const o of [a, a.bundle, a.bundle.keys, a.logKeys, a.v2, a.v2.production, a.v2.production.log_keys, a.v2.staging.log_keys[0]]) {
    assert.ok(Object.isFrozen(o));
  }
  assert.throws(() => { a.v2.production = PROFILE.v2; }, TypeError);
  assert.throws(() => { a.v2.staging.log_keys.push({}); }, TypeError);
  // Self-reference by package name goes through "exports": only "." is.
  await assert.rejects(import('@tunnelmindai/receipt-verify/dist/active-pins.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
  await assert.rejects(import('@tunnelmindai/receipt-verify/dist/statement.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
  const pkg = await import('@tunnelmindai/receipt-verify');
  assert.equal(pkg.parseStatementWith, undefined);
  assert.equal(pkg._replaceActivePinsForTests, undefined);
});
