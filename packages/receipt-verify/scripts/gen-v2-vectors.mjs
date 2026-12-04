#!/usr/bin/env node
// Generates test/vectors/v2/test-profile/: a test v1 log, a test v2 log and
// one post-freeze Receipt v1.0 with its statement, as G5 check 3 describes
// them, plus the RECORDED answers of the routes a verifier calls (the v1
// proof route's "not yet sequenced" 404 and the Q12 lookup, which is not
// deployed yet). TEST KEYS ONLY: each private key is SHA-256 of a public
// label, so anyone can re-derive it; nothing here is, or may become, a
// production or staging key (profile.ts refuses a profile that holds one).
// Deterministic: same bytes on every run (Ed25519 signatures are
// deterministic; times and ids are fixed). Run after `npm run build`:
//   node scripts/gen-v2-vectors.mjs
// and commit the result; test/v2-lookup.test.mjs checks it is unchanged.

import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeBytes, cborEncode } from '../dist/index.js';

const OUT = join(dirname(fileURLToPath(import.meta.url)), '..', 'test', 'vectors', 'v2', 'test-profile');
const sha = (...p) => { const h = createHash('sha256'); for (const x of p) h.update(x); return h.digest(); };
const hex0x = (b) => '0x' + Buffer.from(b).toString('hex');

/** A test key from a public label: private = SHA-256(label). */
export function testKey(label) {
  const seed = sha(Buffer.from(`receipt-verify test key: ${label}`));
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const pub = createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(12);
  return { priv, pub, b64: Buffer.from(pub).toString('base64'), sign: (m) => sign(null, m, priv) };
}

export const RECEIPT_KEY = testKey('test receipt key');
export const V1_LOG = 'tunnelmind-receipts-log-test-v1';
export const V2_LOG = 'tunnelmind-receipts-log-test-v2';
export const V2_LOG_KEY = testKey('test v2 log key');
export const ISS = 'https://test.tunnelmind.invalid/receipts';
export const CTY = 'application/vnd.tunnelmind.receipt+json';
export const BASE = 'https://data.tunnelmind.invalid';

export function signReceipt(r, key = RECEIPT_KEY) {
  const { payload: _p, ...rest } = r;
  const signing = { ...rest, signature: { algorithm: 'Ed25519', key_id: r.signature.key_id, public_key: r.signature.public_key } };
  return { ...r, signature: { ...signing.signature, value: key.sign(Buffer.from(canonicalizeBytes(signing))).toString('base64') } };
}

export function makeStatement(receipt, { kid, iss = ISS, sub, cty = CTY, key = RECEIPT_KEY, extraHeader } = {}) {
  const payload = Buffer.from(canonicalizeBytes(receipt));
  const h = new Map([[1, -19], [3, cty], [4, new Uint8Array(Buffer.from(kid ?? receipt.signature.key_id))], [15, new Map([[1, iss], [2, sub]])]]);
  if (extraHeader) for (const [k, v] of extraHeader) h.set(k, v);
  const prot = cborEncode(h);
  const sig = key.sign(Buffer.from(cborEncode(['Signature1', prot, new Uint8Array(0), new Uint8Array(payload)])));
  return Buffer.from(cborEncode({ tag: 18, value: [prot, new Map(), new Uint8Array(payload), new Uint8Array(sig)] }));
}

// RFC 9162 reference tree (recursive), for proofs.
const leafH = (d) => sha(Buffer.from([0]), d);
const nodeH = (l, r) => sha(Buffer.from([1]), l, r);
const splitK = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
export function MTH(D) { if (D.length === 1) return D[0]; const k = splitK(D.length); return nodeH(MTH(D.slice(0, k)), MTH(D.slice(k))); }
export function PATH(m, D) {
  if (D.length <= 1) return [];
  const k = splitK(D.length);
  return m < k ? [...PATH(m, D.slice(0, k)), MTH(D.slice(k))] : [...PATH(m - k, D.slice(k)), MTH(D.slice(0, k))];
}
function SUBPROOF(m, D, b) {
  const n = D.length;
  if (m === n) return b ? [] : [MTH(D)];
  const k = splitK(n);
  return m <= k ? [...SUBPROOF(m, D.slice(0, k), b), MTH(D.slice(k))] : [...SUBPROOF(m - k, D.slice(k), false), MTH(D.slice(0, k))];
}
export const CONSISTENCY = (m, D) => SUBPROOF(m, D, true);

export function signSth({ log_id = V2_LOG, tree_size, root, timestamp, key = V2_LOG_KEY, key_id = 'tm-log-2026-11' }) {
  const body = { key_id, log_id, root_hash: hex0x(root), timestamp, tree_size };
  const value = key.sign(Buffer.from(canonicalizeBytes(body))).toString('base64');
  return { ...body, signature: { algorithm: 'Ed25519', key_id, public_key: key.b64, value } };
}

export function build() {
  const receipt = signReceipt({
    receipt_version: '1.0',
    receipt_id: '019a0000-0000-7000-8000-00000000c3a1',
    timestamp: '2026-11-29T00:00:00.000Z',
    timestamp_proof: { method: 'none' },
    source: { lens: 'scry', endpoint: '/v1/scry/test', node_id: 'OAI-TEST-0000001' },
    subject: 'example.test',
    attestation_strength: 'software',
    payload_hash: hex0x(sha(canonicalizeBytes({ verdict: 'ok', checked: 3 }))),
    payload: { verdict: 'ok', checked: 3 },
    chain: { previous_receipt_hash: null, sequence: 0 },
    signature: { algorithm: 'Ed25519', key_id: 'test-receipt-2026-11', public_key: RECEIPT_KEY.b64 },
  });
  const statement = makeStatement(receipt, { sub: 'lens:scry:example.test' });
  // Test v2 tree: leaf 0 stands in for the D8 link (not checked in this
  // release), leaves 1..3 are other entries, leaf 4 is our statement.
  const others = [0, 1, 2, 3].map((i) => leafH(Buffer.from(`test v2 leaf ${i}`)));
  const D = [...others, leafH(statement)];
  const earliest = signSth({ tree_size: 5, root: MTH(D), timestamp: '2026-11-29T00:00:02.000Z' });
  D.push(leafH(Buffer.from('test v2 leaf 5')), leafH(Buffer.from('test v2 leaf 6')));
  const sth = signSth({ tree_size: 7, root: MTH(D), timestamp: '2026-11-29T00:00:09.000Z' });
  const detached = Buffer.from(cborEncode({ tag: 18, value: [...decodeArr(statement).slice(0, 2), null, decodeArr(statement)[3]] }));
  const lookup200 = {
    ok: true,
    data: {
      entry_id: sha(statement).toString('hex'),
      iss: ISS, kid: 'test-receipt-2026-11', sub: 'lens:scry:example.test',
      statement: detached.toString('base64'), payload_detached: true,
      leaf_index: 4, tree_size: 7, leaf_hash: hex0x(leafH(statement)),
      inclusion_path: PATH(4, D).map(hex0x), root_hash: sth.root_hash, sth,
      earliest_sth: earliest,
      consistency: { first: 5, second: 7, proof: CONSISTENCY(5, D.slice(0, 7)).map(hex0x) },
    },
  };
  const profile = {
    name: 'g5-check-3 (receipt-verify vectors)',
    bundle: {
      keys: [{
        key_id: 'test-receipt-2026-11', algorithm: 'Ed25519', public_key: RECEIPT_KEY.b64, status: 'active',
        created_at: '2026-11-01T00:00:00Z', rotation_after: '2099-01-01T00:00:00Z', attestation_strength: 'software',
      }],
    },
    v1: {
      log_keys: { log_id: V1_LOG, keys: [{ key_id: 'test-receipt-2026-11', public_key: RECEIPT_KEY.b64, from_tree_size: 0, until_tree_size: null, shared_with_receipts: true }] },
      proof_url: `${BASE}/v1/receipts/log/proof`,
    },
    v2: {
      log_id: V2_LOG,
      log_keys: [{ key_id: 'tm-log-2026-11', public_key: V2_LOG_KEY.b64, alg: 'Ed25519' }],
      statement_keys: [{ key_id: 'test-receipt-2026-11', public_key: RECEIPT_KEY.b64, alg: 'Ed25519', use: 'receipt', iss: ISS, cty: CTY, attestation_strength: 'software' }],
      entries_url: `${BASE}/v2/log/entries`,
    },
  };
  return {
    'profile.json': profile,
    'receipt.json': receipt,
    'statement.json': { statement: statement.toString('base64') },
    'lookup-200.json': lookup200,
    'v1-proof-404-not-sequenced.json': { ok: false, error: `receipt ${receipt.receipt_id} is not yet sequenced into the log` },
  };
}

// Minimal: the statement's four array items (we built it, so it is well formed).
function decodeArr(b) {
  let i = 2; const items = [];
  const rd = () => { const ai = b[i] & 0x1f; let n, o; if (ai < 24) { n = ai; o = i + 1; } else if (ai === 24) { n = b[i + 1]; o = i + 2; } else { n = b.readUInt16BE(i + 1); o = i + 3; } const v = new Uint8Array(b.subarray(o, o + n)); i = o + n; return v; };
  items.push(rd()); items.push(new Map()); i += 1; items.push(rd()); items.push(rd());
  return items;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  mkdirSync(OUT, { recursive: true });
  for (const [name, v] of Object.entries(build())) writeFileSync(join(OUT, name), JSON.stringify(v, null, 2) + '\n');
  console.log(`wrote ${OUT}`);
}
