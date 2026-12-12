// The offline CLIs (scripts/verify-verdict.mjs, scripts/verify-log.mjs)
// trust only pinned keys, never keys carried in the receipt, STH or proof.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { canonicalizeBytes } from '../dist/jcs.js';
import { verifyReceipt } from '../scripts/verdict-lib/verify-receipt.js';
import { reconcile } from '../scripts/verdict-lib/reconcile.js';
import { leafHash as libLeafHash } from '../scripts/verdict-lib/log.js';
import { b64ToBytes } from '../scripts/verdict-lib/hash.js';
import { verifySth, verifyInclusion, leafHash, jcs, checkLogKeys, checkSthKey } from '../scripts/verify-log.mjs';
import { verifySth as verifySthLib, checkLogKeyDoc as libCheckLogKeyDoc } from '../dist/index.js';
import { makeReceipt, makeEphemeralKey, makeKeyBundle } from './_helpers.mjs';

const subtle = webcrypto.subtle;
const sign = async (kp, bytes) => Buffer.from(await subtle.sign('Ed25519', kp.privateKey, bytes)).toString('base64');

// A complete verdict receipt in the issuer's real shape (tunnelmind-data-api
// api/roots/log.js + verdict.js): the checkpoint carries NO signature; its root
// is signed only by the witness cosignature over canonical(checkpoint). The
// cosig ALSO embeds its public_key, the way an attacker would, so the tests
// prove embedded keys are ignored.
async function makeVerdict({ issuer, witness } = {}) {
  issuer ??= await makeEphemeralKey();
  witness ??= await makeEphemeralKey();
  const claim = { roots: [], best_verified_tier: 'self-asserted', key_control_proven: false };
  const payload = { claim, conduct: null, reconciliation: reconcile(claim, null) };
  const { receipt, keyId } = await makeReceipt({ payload, kp: issuer.kp, publicKeyB64: issuer.publicKeyB64 });
  const leaf = await libLeafHash(canonicalizeBytes(receipt));
  const checkpoint = { tree_id: 'test-log', tree_size: 1, root_hash: leaf, signed_at: new Date().toISOString() };
  receipt.self_verification = {
    inclusion_proof: { leaf_index: 0, tree_size: 1, audit_path: [] },
    checkpoint,
    witness_cosignatures: [{
      key_id: 'w1', public_key: witness.publicKeyB64, value: await sign(witness.kp, canonicalizeBytes(checkpoint)),
    }],
  };
  const keys = makeKeyBundle([{ key_id: keyId, algorithm: 'Ed25519', public_key: issuer.publicKeyB64 }]);
  return { receipt, keys, issuer, witness };
}

const check = (r, name) => r.checks.find((c) => c.check === name);

test('(a) self-signed verdict fails against the default pinned bundle', async () => {
  const v = await makeVerdict();
  const r = await verifyReceipt(v.receipt, { witnessKeys: [v.witness.publicKeyB64] });
  assert.equal(r.ok, false);
  assert.equal(check(r, 'receipt_signature').pass, false);
});

test('(a) self-signed verdict fails when its key_id is pinned with a different key', async () => {
  const v = await makeVerdict();
  const other = await makeEphemeralKey();
  const keys = makeKeyBundle([{ ...v.keys.keys[0], public_key: other.publicKeyB64 }]);
  const r = await verifyReceipt(v.receipt, { keys, witnessKeys: [v.witness.publicKeyB64] });
  assert.equal(check(r, 'receipt_signature').pass, false);
});

test('(b) positive control: same receipt passes with its keys pinned', async () => {
  const v = await makeVerdict();
  const r = await verifyReceipt(v.receipt, {
    keys: v.keys, witnessKeys: [{ key_id: 'w1', public_key: v.witness.publicKeyB64 }],
  });
  assert.equal(r.ok, true, JSON.stringify(r.checks));
});

test('checkpoint: real-shape receipt passes on the pinned witness cosig alone, with no log key', async () => {
  const v = await makeVerdict();
  const r = await verifyReceipt(v.receipt, { keys: v.keys, witnessKeys: [v.witness.publicKeyB64] });
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  assert.equal(check(r, 'checkpoint_signature'), undefined);
});

test('checkpoint: unpinned cosigner, no witness keys, or a tampered root_hash all fail', async () => {
  const v = await makeVerdict();
  const attacker = await makeEphemeralKey();
  let r = await verifyReceipt(v.receipt, { keys: v.keys, witnessKeys: [attacker.publicKeyB64] });
  assert.equal(check(r, 'witness_cosignatures').pass, false);
  assert.equal(r.ok, false);
  r = await verifyReceipt(v.receipt, { keys: v.keys });
  assert.equal(check(r, 'witness_cosignatures').pass, false);
  assert.equal(r.ok, false);
  v.receipt.self_verification.checkpoint.root_hash = 'ab'.repeat(32);
  r = await verifyReceipt(v.receipt, { keys: v.keys, witnessKeys: [v.witness.publicKeyB64] });
  assert.equal(check(r, 'witness_cosignatures').pass, false);
  assert.equal(r.ok, false);
});

test('checkpoint: a checkpoint that carries its own signature must verify against the pinned log key', async () => {
  const log = await makeEphemeralKey();
  const v = await makeVerdict();
  const sv = v.receipt.self_verification;
  const cpBody = sv.checkpoint;
  sv.checkpoint = {
    ...cpBody,
    signature: { algorithm: 'Ed25519', public_key: log.publicKeyB64, value: await sign(log.kp, canonicalizeBytes(cpBody)) },
  };
  // The cosig is over the checkpoint as published, signature included.
  sv.witness_cosignatures[0].value = await sign(v.witness.kp, canonicalizeBytes(sv.checkpoint));
  const base = { keys: v.keys, witnessKeys: [v.witness.publicKeyB64] };
  let r = await verifyReceipt(v.receipt, { ...base, logKey: log.publicKeyB64 });
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  const attacker = await makeEphemeralKey();
  r = await verifyReceipt(v.receipt, { ...base, logKey: attacker.publicKeyB64 });
  assert.equal(check(r, 'checkpoint_signature').pass, false);
  assert.equal(r.ok, false);
  r = await verifyReceipt(v.receipt, base);
  assert.equal(check(r, 'checkpoint_signature').pass, false);
  assert.equal(r.ok, false);
});

test('(e) cosigs that verify only against their embedded public_key fail', async () => {
  const v = await makeVerdict();
  const pinnedWitness = await makeEphemeralKey();
  const opts = { keys: v.keys };
  let r = await verifyReceipt(v.receipt, { ...opts, witnessKeys: [pinnedWitness.publicKeyB64] });
  assert.equal(check(r, 'witness_cosignatures').pass, false);
  // No witnessKeys: defaults to the bundle, which holds only the issuer key.
  r = await verifyReceipt(v.receipt, opts);
  assert.equal(check(r, 'witness_cosignatures').pass, false);
  r = await verifyReceipt(v.receipt, { ...opts, witnessKeys: [] });
  assert.equal(check(r, 'witness_cosignatures').pass, false);
  assert.equal(check(r, 'witness_cosignatures').detail, 'no pinned witness keys');
});

// With no witnessKeys / logKey, the usable `keys` entries are the default
// pins, matched by key_id. Keys carried in the receipt still count for nothing.
const withWitness = (v, entry) => makeKeyBundle([...v.keys.keys,
  { key_id: 'w1', algorithm: 'Ed25519', public_key: v.witness.publicKeyB64, ...entry }]);

test('R005: witness key defaults to a usable bundle entry with the cosig key_id', async () => {
  const v = await makeVerdict();
  const r = await verifyReceipt(v.receipt, { keys: withWitness(v) });
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  // An explicit pin still wins over the default.
  const attacker = await makeEphemeralKey();
  const r2 = await verifyReceipt(v.receipt, { keys: withWitness(v), witnessKeys: [attacker.publicKeyB64] });
  assert.equal(check(r2, 'witness_cosignatures').pass, false);
});

test('R005: a cosigner not in the bundle, or under a bundle key_id it does not own, fails by default', async () => {
  const v = await makeVerdict();
  const attacker = await makeEphemeralKey();
  // Forged cosig: attacker signs, names key_id w1, embeds their own key.
  const cosig = v.receipt.self_verification.witness_cosignatures[0];
  cosig.public_key = attacker.publicKeyB64;
  cosig.value = await sign(attacker.kp, canonicalizeBytes(v.receipt.self_verification.checkpoint));
  let r = await verifyReceipt(v.receipt, { keys: withWitness(v) });
  assert.equal(check(r, 'witness_cosignatures').pass, false);
  // Bundle without the witness: the real cosig fails too.
  r = await verifyReceipt((await makeVerdict()).receipt, { keys: v.keys });
  assert.equal(check(r, 'witness_cosignatures').pass, false);
});

test('R005: revoked / expired-status bundle entries are not default pins', async () => {
  for (const status of ['revoked', 'expired']) {
    const v = await makeVerdict();
    const r = await verifyReceipt(v.receipt, { keys: withWitness(v, { status }) });
    assert.equal(check(r, 'witness_cosignatures').pass, false, status);
  }
  const v = await makeVerdict();
  const r = await verifyReceipt(v.receipt, { keys: withWitness(v, { status: 'rotated' }) });
  assert.equal(check(r, 'witness_cosignatures').pass, true);
});

test('R005: checkpoint signature defaults to the bundle key with its key_id', async () => {
  const signCp = async (v, signer, key_id, status) => {
    const sv = v.receipt.self_verification;
    const cpBody = sv.checkpoint;
    sv.checkpoint = { ...cpBody, signature: { algorithm: 'Ed25519', key_id, value: await sign(signer.kp, canonicalizeBytes(cpBody)) } };
    sv.witness_cosignatures[0].value = await sign(v.witness.kp, canonicalizeBytes(sv.checkpoint));
    return makeKeyBundle([...withWitness(v).keys,
      { key_id: 'log1', algorithm: 'Ed25519', public_key: log.publicKeyB64, ...(status && { status }) }]);
  };
  const log = await makeEphemeralKey();
  const attacker = await makeEphemeralKey();
  let v = await makeVerdict();
  let keys = await signCp(v, log, 'log1');
  let r = await verifyReceipt(v.receipt, { keys });
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  // An explicit logKey overrides the default.
  r = await verifyReceipt(v.receipt, { keys, logKey: attacker.publicKeyB64 });
  assert.equal(check(r, 'checkpoint_signature').pass, false);
  // Signer outside the bundle, claiming the bundle's key_id or an unknown one.
  for (const kid of ['log1', 'nope', undefined]) {
    v = await makeVerdict();
    keys = await signCp(v, attacker, kid);
    r = await verifyReceipt(v.receipt, { keys });
    assert.equal(check(r, 'checkpoint_signature').pass, false, String(kid));
    assert.equal(r.ok, false);
  }
  // A revoked log key is not a default pin.
  v = await makeVerdict();
  keys = await signCp(v, log, 'log1', 'revoked');
  r = await verifyReceipt(v.receipt, { keys });
  assert.equal(check(r, 'checkpoint_signature').pass, false);
  assert.equal(check(r, 'checkpoint_signature').detail, 'checkpoint is signed but no pinned log key');
});

// ── verify-log.mjs ───────────────────────────────────────────────────────────

async function makeSth(signer, { root_hash, tree_size }) {
  const body = { tree_size, root_hash, timestamp: new Date().toISOString() };
  return {
    ...body,
    signature: { algorithm: 'Ed25519', public_key: signer.publicKeyB64, value: await sign(signer.kp, Buffer.from(jcs(body))) },
  };
}

test('(c) forged STH carrying the attacker key fails against the pinned log key', async () => {
  const pinned = await makeEphemeralKey();
  const attacker = await makeEphemeralKey();
  const forged = await makeSth(attacker, { root_hash: 'ab'.repeat(32), tree_size: 1 });
  assert.equal(verifySth(forged, pinned.publicKeyB64), false);
  const genuine = await makeSth(pinned, { root_hash: 'ab'.repeat(32), tree_size: 1 });
  assert.equal(verifySth(genuine, pinned.publicKeyB64), true);
});

// Buffer.from(s, 'base64') also takes base64url, so without the guard a
// signature the package refuses would verify here. Standard base64 only.
test('(c) an STH signature or key in base64url does not verify', async () => {
  const toUrl = (s) => s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  // A string with no + or / is the same in both alphabets: pick a key and a
  // signature that carry one.
  let pinned = await makeEphemeralKey();
  while (!/[+/]/.test(pinned.publicKeyB64)) pinned = await makeEphemeralKey();
  let sth = await makeSth(pinned, { root_hash: 'ab'.repeat(32), tree_size: 1 });
  while (!/[+/]/.test(sth.signature.value)) sth = await makeSth(pinned, { root_hash: 'ab'.repeat(32), tree_size: 1 });
  assert.equal(verifySth(sth, pinned.publicKeyB64), true);
  assert.equal(verifySth({ ...sth, signature: { ...sth.signature, value: toUrl(sth.signature.value) } }, pinned.publicKeyB64), false);
  assert.equal(verifySth(sth, toUrl(pinned.publicKeyB64)), false);
  assert.equal(verifySth({ ...sth, signature: { ...sth.signature, value: 42 } }, pinned.publicKeyB64), false);
  assert.equal(verifySth(null, pinned.publicKeyB64), false);
});

test('(d) a lying proof leaf_hash does not help: the leaf comes from receipt bytes', async () => {
  const { receipt } = await makeVerdict();
  const { self_verification, ...bare } = receipt;
  const real = leafHash(Buffer.from(jcs(bare)));
  const liar = leafHash(Buffer.from('some other receipt'));
  // Proof root is the liar's leaf (1-leaf tree); it must not verify the real receipt.
  const root = liar;
  assert.equal(verifyInclusion({ leafIndex: 0, treeSize: 1, leaf: real, path: [], root }), false);
  assert.equal(verifyInclusion({ leafIndex: 0, treeSize: 1, leaf: liar, path: [], root }), true);
});

// ── CLI end to end ───────────────────────────────────────────────────────────

const run = (script, args) => {
  try { execFileSync(process.execPath, [script, ...args], { stdio: 'pipe' }); return 0; }
  catch (e) { return e.status; }
};
const runCapture = (script, args) => {
  try {
    return { status: 0, stdout: execFileSync(process.execPath, [script, ...args], { stdio: 'pipe' }).toString(), stderr: '' };
  } catch (e) {
    return { status: e.status, stdout: e.stdout?.toString() ?? '', stderr: e.stderr?.toString() ?? '' };
  }
};

test('CLIs: self-signed verdict exits 1; inclusion needs a pinned key; forged STH and lying leaf_hash exit 1', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cli-test-'));
  const f = (name, obj) => { const p = join(dir, name); writeFileSync(p, JSON.stringify(obj)); return p; };
  const v = await makeVerdict();
  const rPath = f('receipt.json', v.receipt);
  const flags = ['--witness-keys', v.witness.publicKeyB64];

  assert.equal(run('scripts/verify-verdict.mjs', [...flags, rPath]), 1);
  assert.equal(run('scripts/verify-verdict.mjs', ['--keys', f('keys.json', v.keys), ...flags, rPath]), 0);
  assert.equal(run('scripts/verify-verdict.mjs', ['--bogus', rPath]), 2);
  assert.equal(run('scripts/verify-verdict.mjs', []), 2);

  const root = leafHash(Buffer.from(jcs(v.receipt))).toString('hex');
  const proof = { leaf_index: 0, tree_size: 1, audit_path: [], root_hash: root, leaf_hash: root };
  const pinned = await makeEphemeralKey();
  const attacker = await makeEphemeralKey();
  const good = f('proof.json', { ...proof, sth: await makeSth(pinned, proof) });
  const forged = f('forged.json', { ...proof, sth: await makeSth(attacker, proof) });

  assert.equal(run('scripts/verify-log.mjs', ['inclusion', good, '--key', pinned.publicKeyB64, '--receipt', rPath]), 0);
  assert.equal(run('scripts/verify-log.mjs', ['inclusion', good, '--receipt', rPath]), 2);
  assert.equal(run('scripts/verify-log.mjs', ['inclusion', good, '--key', pinned.publicKeyB64]), 2);
  assert.equal(run('scripts/verify-log.mjs', ['inclusion', good, '--bogus', '--key', pinned.publicKeyB64, '--receipt', rPath]), 2);
  assert.equal(run('scripts/verify-log.mjs', ['inclusion', forged, '--key', pinned.publicKeyB64, '--receipt', rPath]), 1);

  // A proof whose leaf_hash/root describe some other receipt: honest STH, wrong leaf.
  const other = leafHash(Buffer.from('other')).toString('hex');
  const lying = { leaf_index: 0, tree_size: 1, audit_path: [], root_hash: other, leaf_hash: other };
  const lyingPath = f('lying.json', { ...lying, sth: await makeSth(pinned, lying) });
  assert.equal(run('scripts/verify-log.mjs', ['inclusion', lyingPath, '--key', pinned.publicKeyB64, '--receipt', rPath]), 1);
});

// R004 — the ledger leaf is JCS of the exact logged document, and verdict
// receipts are logged carrying self_verification. Nothing may be stripped.
test('CLI inclusion hashes the receipt as supplied, self_verification included', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cli-test-'));
  const f = (name, obj) => { const p = join(dir, name); writeFileSync(p, JSON.stringify(obj)); return p; };
  const { receipt } = await makeVerdict();
  assert.ok(receipt.self_verification);
  const root = leafHash(Buffer.from(jcs(receipt))).toString('hex');
  const proof = { leaf_index: 0, tree_size: 1, audit_path: [], root_hash: root, leaf_hash: root };
  const pinned = await makeEphemeralKey();
  const proofPath = f('proof.json', { ...proof, sth: await makeSth(pinned, proof) });
  const { self_verification, ...bare } = receipt;
  const incl = (r) => run('scripts/verify-log.mjs', ['inclusion', proofPath, '--key', pinned.publicKeyB64, '--receipt', r]);
  assert.equal(incl(f('full.json', receipt)), 0);
  assert.equal(incl(f('bare.json', bare)), 1);
});

// A receipt whose `null` is edited to `1e999` must not hash to the honest
// leaf: JSON.parse reads it as Infinity and JSON.stringify(Infinity) is null.
test('CLI inclusion refuses a receipt whose null was edited to a non-finite number', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cli-test-'));
  const receiptText = '{"payload":{"score":null},"receipt_id":"nf-1"}';
  const root = leafHash(Buffer.from(jcs(JSON.parse(receiptText)))).toString('hex');
  const proof = { leaf_index: 0, tree_size: 1, audit_path: [], root_hash: root, leaf_hash: root };
  const pinned = await makeEphemeralKey();
  const proofPath = join(dir, 'proof.json');
  writeFileSync(proofPath, JSON.stringify({ ...proof, sth: await makeSth(pinned, proof) }));
  const rPath = join(dir, 'receipt.json');
  const incl = () => run('scripts/verify-log.mjs', ['inclusion', proofPath, '--key', pinned.publicKeyB64, '--receipt', rPath]);
  writeFileSync(rPath, receiptText);
  assert.equal(incl(), 0);
  for (const lit of ['1e999', '1e400', '-1e999']) {
    writeFileSync(rPath, receiptText.replace('null', lit));
    assert.notEqual(incl(), 0, lit);
  }
});

test('CLI verify-log refuses duplicate members and non-finite literals in input files', () => {
  const dir = mkdtempSync(join(tmpdir(), 'cli-strict-json-'));
  const proof = join(dir, 'proof.json');
  const receipt = join(dir, 'receipt.json');
  writeFileSync(receipt, '{"receipt_id":"r1"}');
  const key = Buffer.alloc(32, 7).toString('base64');
  const base = '{"leaf_index":0,"tree_size":1,"audit_path":[],"root_hash":"00","sth":{}}';
  const incl = () => runCapture('scripts/verify-log.mjs', ['inclusion', proof, '--key', key, '--receipt', receipt]);
  writeFileSync(proof, base.replace('"leaf_index":0', '"leaf_index":0,"leaf_index":0'));
  const dup = incl();
  assert.notEqual(dup.status, 0);
  assert.match(dup.stderr, /duplicate member name "leaf_index"/);
  writeFileSync(proof, base.replace('"tree_size":1', '"tree_size":1e999'));
  const nf = incl();
  assert.notEqual(nf.status, 0);
  assert.match(nf.stderr, /is not finite/);
});

test('CLI verify-log prints a JSON reason line when jcs refuses the receipt', () => {
  const dir = mkdtempSync(join(tmpdir(), 'cli-jcs-reason-'));
  const proof = join(dir, 'proof.json');
  const receipt = join(dir, 'receipt.json');
  writeFileSync(proof, JSON.stringify({ leaf_index: 0, tree_size: 1, audit_path: [], root_hash: '00', sth: {} }));
  // A lone surrogate is valid JSON grammar but has no JCS bytes.
  writeFileSync(receipt, '{"x":"\\ud800"}');
  const key = Buffer.alloc(32, 7).toString('base64');
  const r = runCapture('scripts/verify-log.mjs', ['inclusion', proof, '--key', key, '--receipt', receipt]);
  assert.equal(r.status, 1, r.stderr);
  const out = JSON.parse(r.stdout);
  assert.equal(out.inclusion, false);
  assert.match(out.reason, /lone surrogate/);
});

// The kernel decodes standard base64 only, as the package
// does, so one receipt cannot pass here and fail verifyReceipt().
test('a base64url cosig fails against the pinned witness key', async () => {
  const toUrl = (s) => s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  let v = await makeVerdict();
  // A signature with no + or / is the same string in both alphabets.
  while (!/[+/]/.test(v.receipt.self_verification.witness_cosignatures[0].value)) v = await makeVerdict();
  const sv = v.receipt.self_verification;
  const cosig = { ...sv.witness_cosignatures[0], value: toUrl(sv.witness_cosignatures[0].value) };
  const r = await verifyReceipt({ ...v.receipt, self_verification: { ...sv, witness_cosignatures: [cosig] } }, {
    keys: v.keys, witnessKeys: [v.witness.publicKeyB64],
  });
  assert.equal(check(r, 'witness_cosignatures').pass, false);
  assert.throws(() => b64ToBytes('AbC-_w'));
});

// Check 1 is the package's verifyReceipt; the kernel itself applies no
// strength ceiling and reads no revocation feed.
test('receipt_signature passes with no ceiling, and names the package error when it fails', async () => {
  const v = await makeVerdict();
  const keys = makeKeyBundle([{ ...v.keys.keys[0], attestation_strength: 'self-asserted' }]);
  const r = await verifyReceipt({ ...v.receipt, attestation_strength: 'silicon-root' }, { keys, witnessKeys: [v.witness.publicKeyB64] });
  // The strength is signed, so re-labelling it breaks the signature, not the ceiling.
  assert.equal(check(r, 'receipt_signature').pass, false);
  assert.equal(check(r, 'receipt_signature').detail, 'Ed25519 signature did not verify');
  const ok = await verifyReceipt(v.receipt, { keys, witnessKeys: [v.witness.publicKeyB64] });
  assert.equal(check(ok, 'receipt_signature').pass, true, JSON.stringify(ok.checks));
  assert.equal(check(ok, 'receipt_signature').detail, `key_id=${v.receipt.signature.key_id}`);
});

// ── verify-log.mjs key document (ADR-047 key-per-tree-size rules) ────────────
// Every key is made in the test run. The builders below are plain top-level
// functions so later tests can reuse the same vectors.

const KD_LOG_ID = 'test-log';
const KD_RECEIPT_KID = 'test-receipt-2026-05';
const KD_LOG_KID = 'tm-log-2026-11';
const KD_M = 5; // cut-over tree size
const KD_ROOT_M = 'cd'.repeat(32); // the root the receipt key hands over at KD_M
const KD_ROOT = 'ab'.repeat(32);
const toB64Url = (s) => s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// A key whose standard base64 carries + or /, so its base64url spelling differs.
async function makeKeyWithB64OnlyChars() {
  let k = await makeEphemeralKey();
  while (!/[+/]/.test(k.publicKeyB64)) k = await makeEphemeralKey();
  return k;
}

// Hand-over at KD_M to `to`, signed by `signer` over jcs(hand-over minus signature).
async function makeHandover(signer, to, over = {}) {
  const body = {
    type: 'tunnelmind.log-key-handover/v1', log_id: KD_LOG_ID,
    from_key_id: KD_RECEIPT_KID, to_key_id: KD_LOG_KID, to_public_key: to.publicKeyB64,
    tree_size: KD_M, root_hash: KD_ROOT_M, ...over,
  };
  return { ...body, signature: { algorithm: 'Ed25519', value: await sign(signer.kp, Buffer.from(jcs(body))) } };
}

// Today's document: the receipt key alone, open-ended.
function makeOneEntryDoc(receipt) {
  return { log_id: KD_LOG_ID, keys: [{ key_id: KD_RECEIPT_KID, public_key: receipt.publicKeyB64, from_tree_size: 0, until_tree_size: null }] };
}

// After a cut-over: receipt key [0, KD_M], log key [KD_M, open) with its hand-over.
async function makeTwoEntryDoc(receipt, log, handover) {
  return {
    log_id: KD_LOG_ID,
    keys: [
      { key_id: KD_RECEIPT_KID, public_key: receipt.publicKeyB64, from_tree_size: 0, until_tree_size: KD_M },
      { key_id: KD_LOG_KID, public_key: log.publicKeyB64, from_tree_size: KD_M, until_tree_size: null,
        handover: handover ?? await makeHandover(receipt, log) },
    ],
  };
}

// Live dialect: log_id + signature.key_id. A shared (receipt-key) head has no
// top-level key_id; an own-key head carries it inside the signed body.
async function makeKeyedSth(signer, { key_id, tree_size, root_hash = KD_ROOT, own = false, log_id = KD_LOG_ID, body: extra = {} }) {
  const body = { log_id, tree_size, root_hash, timestamp: new Date().toISOString(), ...(own && { key_id }), ...extra };
  return { ...body, signature: { algorithm: 'Ed25519', key_id, value: await sign(signer.kp, Buffer.from(jcs(body))) } };
}
const sharedHead = (receipt, tree_size, o = {}) => makeKeyedSth(receipt, { key_id: KD_RECEIPT_KID, tree_size, ...o });
const ownHead = (log, tree_size, o = {}) => makeKeyedSth(log, { key_id: KD_LOG_KID, tree_size, own: true, ...o });

async function makeKeyDocKeys() {
  return { receipt: await makeEphemeralKey(), log: await makeEphemeralKey(), attacker: await makeEphemeralKey() };
}

test('key document: valid shared head (one entry), shared head <= m and own-key head >= m (two entries)', async () => {
  const { receipt, log } = await makeKeyDocKeys();
  const pin = receipt.publicKeyB64;
  const one = makeOneEntryDoc(receipt);
  const two = await makeTwoEntryDoc(receipt, log);
  assert.equal(checkLogKeys(one), null);
  assert.equal(checkLogKeys(two), null);
  assert.equal(checkSthKey(await sharedHead(receipt, 3), one, pin), null);
  assert.equal(checkSthKey(await sharedHead(receipt, 1000), one, pin), null);
  assert.equal(checkSthKey(await sharedHead(receipt, 3), two, pin), null);
  assert.equal(checkSthKey(await sharedHead(receipt, KD_M, { root_hash: KD_ROOT_M }), two, pin), null);
  assert.equal(checkSthKey(await ownHead(log, KD_M, { root_hash: KD_ROOT_M }), two, pin), null);
  assert.equal(checkSthKey(await ownHead(log, KD_M + 4), two, pin), null);
});

// The spellings the Data API emits: padded standard base64 keys and
// signatures, 0x + lower-case hex roots, the signer's key in the signature.
test('key document: a Data-API-shaped document and heads are valid', async () => {
  const { receipt, log } = await makeKeyDocKeys();
  const rootM = `0x${KD_ROOT_M}`;
  const hBody = {
    type: 'tunnelmind.log-key-handover/v1', log_id: KD_LOG_ID, tree_size: KD_M, root_hash: rootM,
    sth_timestamp: new Date().toISOString(), from_key_id: KD_RECEIPT_KID, to_key_id: KD_LOG_KID, to_public_key: log.publicKeyB64,
  };
  const handover = { ...hBody, signature: {
    algorithm: 'Ed25519', key_id: KD_RECEIPT_KID, public_key: receipt.publicKeyB64, value: await sign(receipt.kp, Buffer.from(jcs(hBody))),
  } };
  const doc = await makeTwoEntryDoc(receipt, log, handover);
  const head = async (signer, key_id, tree_size, root_hash, own) => {
    const body = { log_id: KD_LOG_ID, tree_size, root_hash, timestamp: new Date().toISOString(), ...(own && { key_id }) };
    return { ...body, signature: { algorithm: 'Ed25519', key_id, public_key: signer.publicKeyB64, value: await sign(signer.kp, Buffer.from(jcs(body))) } };
  };
  const shared = await head(receipt, KD_RECEIPT_KID, KD_M, rootM, false);
  const own = await head(log, KD_LOG_KID, KD_M, rootM, true);
  assert.match(receipt.publicKeyB64, /^[A-Za-z0-9+/]{43}=$/);
  assert.match(shared.signature.value, /^[A-Za-z0-9+/]{86}==$/);
  assert.match(shared.root_hash, /^0x[0-9a-f]{64}$/);
  assert.equal(checkLogKeys(doc), null);
  assert.equal(checkSthKey(shared, doc, receipt.publicKeyB64), null);
  assert.equal(checkSthKey(own, doc, receipt.publicKeyB64), null);
  assert.equal(checkSthKey(await head(log, KD_LOG_KID, KD_M + 1, `0x${KD_ROOT}`, true), doc, receipt.publicKeyB64), null);
  // The key a signature carries must be the document's key for that id.
  const lying = { ...own, signature: { ...own.signature, public_key: receipt.publicKeyB64 } };
  assert.equal(checkSthKey(lying, doc, receipt.publicKeyB64), 'public_key_mismatch');
});

test('checkLogKeys: hand-over reasons', async () => {
  const { receipt, log, attacker } = await makeKeyDocKeys();
  const two = await makeTwoEntryDoc(receipt, log);
  const { handover, ...noHandover } = two.keys[1];

  assert.equal(checkLogKeys({ ...two, keys: [two.keys[0], noHandover] }), 'handover_missing');
  // Signed by a key that is not the previous entry's.
  assert.equal(checkLogKeys(await makeTwoEntryDoc(receipt, log, await makeHandover(attacker, log))), 'handover_signature');
  // Tampered after signing.
  assert.equal(checkLogKeys(await makeTwoEntryDoc(receipt, log, { ...handover, root_hash: KD_ROOT })), 'handover_signature');
  // The same hand-over offered again for a third entry.
  const third = await makeEphemeralKey();
  assert.equal(checkLogKeys({ ...two, keys: [
    two.keys[0],
    { ...two.keys[1], until_tree_size: 9 },
    { key_id: 'tm-log-2026-12', public_key: third.publicKeyB64, from_tree_size: 9, until_tree_size: null, handover },
  ] }), 'handover_replay');
  const one = makeOneEntryDoc(receipt);
  assert.equal(checkLogKeys({ ...one, keys: [{ ...one.keys[0], handover }] }), 'handover_on_first_entry');
  assert.equal(checkLogKeys(await makeTwoEntryDoc(receipt, log, { ...handover, type: 'other' })), 'bad_handover');
  assert.equal(checkLogKeys(await makeTwoEntryDoc(receipt, log, await makeHandover(receipt, log, { log_id: 'other-log' }))), 'handover_log_id');
  assert.equal(checkLogKeys(await makeTwoEntryDoc(receipt, log, await makeHandover(receipt, log, { from_key_id: 'other' }))), 'handover_from_key');
  assert.equal(checkLogKeys(await makeTwoEntryDoc(receipt, log, await makeHandover(receipt, attacker))), 'handover_to_key');
  assert.equal(checkLogKeys(await makeTwoEntryDoc(receipt, log, await makeHandover(receipt, log, { tree_size: KD_M - 1 }))), 'handover_tree_size');
});

test('checkLogKeys: bad_range (gap, zero width), bad_key_id, bad_entry (base64url key), bad_doc', async () => {
  const { receipt, log } = await makeKeyDocKeys();
  const two = await makeTwoEntryDoc(receipt, log);
  const withKeys = (k0, k1) => ({ ...two, keys: [{ ...two.keys[0], ...k0 }, { ...two.keys[1], ...k1 }] });

  assert.equal(checkLogKeys(withKeys({}, { from_tree_size: KD_M + 1 })), 'bad_range'); // gap
  assert.equal(checkLogKeys(withKeys({ from_tree_size: 1 }, {})), 'bad_range'); // first entry not from 0
  assert.equal(checkLogKeys(withKeys({ until_tree_size: 0 }, { from_tree_size: 0 })), 'bad_range'); // zero width
  assert.equal(checkLogKeys(withKeys({}, { until_tree_size: KD_M })), 'bad_range'); // zero width, last entry
  assert.equal(checkLogKeys(withKeys({ until_tree_size: null }, {})), 'bad_range'); // open range before the last entry
  assert.equal(checkLogKeys(withKeys({}, { key_id: 'log-key-2' })), 'bad_key_id');
  assert.equal(checkLogKeys(withKeys({}, { key_id: 'tm-log-2026-13' })), 'bad_key_id');
  assert.equal(checkLogKeys({ ...two, keys: [two.keys[0], two.keys[0]] }), 'bad_key_id');

  // Buffer.from(s, 'base64') would decode the base64url spelling to the same
  // 32 bytes; the document must be refused, as the package's decoder refuses it.
  const k = await makeKeyWithB64OnlyChars();
  const one = makeOneEntryDoc(k);
  assert.equal(checkLogKeys(one), null);
  assert.equal(checkLogKeys({ ...one, keys: [{ ...one.keys[0], public_key: toB64Url(k.publicKeyB64) }] }), 'bad_entry');
  assert.equal(checkLogKeys({ ...one, keys: [{ ...one.keys[0], public_key: `${k.publicKeyB64.slice(0, 20)} ${k.publicKeyB64.slice(20)}` }] }), 'bad_entry');
  assert.equal(checkLogKeys({ ...one, keys: [{ ...one.keys[0], public_key: 'AAAA' }] }), 'bad_entry');
  assert.equal(checkLogKeys({ ...one, keys: [] }), 'bad_doc');
  assert.equal(checkLogKeys({ keys: one.keys }), 'bad_doc');
});

test('checkSthKey: the document is anchored on the pinned receipt key (first_key_not_pinned)', async () => {
  const receipt = await makeKeyWithB64OnlyChars();
  const attacker = await makeEphemeralKey();
  const doc = makeOneEntryDoc(receipt);
  const head = await sharedHead(receipt, 3);
  assert.equal(checkSthKey(head, doc, receipt.publicKeyB64), null);
  for (const pin of [attacker.publicKeyB64, '', undefined, null, 42, toB64Url(receipt.publicKeyB64)]) {
    assert.equal(checkSthKey(head, doc, pin), 'first_key_not_pinned', String(pin));
  }
  // A whole document made by the attacker, internally valid, is still not the pinned one.
  const log = await makeEphemeralKey();
  const forged = await makeTwoEntryDoc(attacker, log);
  assert.equal(checkLogKeys(forged), null);
  assert.equal(checkSthKey(await ownHead(log, KD_M + 1), forged, receipt.publicKeyB64), 'first_key_not_pinned');
});

test('checkSthKey: head reasons', async () => {
  const { receipt, log, attacker } = await makeKeyDocKeys();
  const pin = receipt.publicKeyB64;
  const two = await makeTwoEntryDoc(receipt, log);

  assert.equal(checkSthKey(await sharedHead(receipt, 3), null, pin), 'invalid_key_doc');
  assert.equal(checkSthKey(await sharedHead(receipt, 3), { ...two, keys: [two.keys[0], { ...two.keys[1], handover: undefined }] }, pin), 'invalid_key_doc');
  const { signature, ...unsigned } = await sharedHead(receipt, 3);
  assert.equal(checkSthKey(unsigned, two, pin), 'no_signature');
  assert.equal(checkSthKey({ ...unsigned, signature: { ...signature, key_id: undefined } }, two, pin), 'no_signature');
  assert.equal(checkSthKey(await makeKeyedSth(attacker, { key_id: 'tm-log-2027-01', tree_size: 3, own: true }), two, pin), 'unknown_key_id');
  // A log-key head must carry key_id in its signed body.
  assert.equal(checkSthKey(await makeKeyedSth(log, { key_id: KD_LOG_KID, tree_size: KD_M + 1 }), two, pin), 'key_id_missing');
  assert.equal(checkSthKey(await makeKeyedSth(log, { key_id: KD_LOG_KID, tree_size: KD_M + 1, body: { key_id: KD_RECEIPT_KID } }), two, pin), 'key_id_mismatch');
  assert.equal(checkSthKey(await sharedHead(receipt, 3, { log_id: 'other-log' }), two, pin), 'log_id_mismatch');
  const { log_id, ...noLogId } = await sharedHead(receipt, 3);
  assert.equal(checkSthKey(noLogId, two, pin), 'log_id_mismatch');
  // Signed by the attacker under a known key id.
  assert.equal(checkSthKey(await sharedHead(attacker, 3), two, pin), 'bad_signature');
  assert.equal(checkSthKey(await ownHead(attacker, KD_M + 1), two, pin), 'bad_signature');
  // Each key signs only inside its tree-size range.
  assert.equal(checkSthKey(await sharedHead(receipt, KD_M + 1), two, pin), 'tree_size_out_of_range');
  assert.equal(checkSthKey(await ownHead(log, KD_M - 1), two, pin), 'tree_size_out_of_range');
  assert.equal(checkSthKey(await sharedHead(receipt, '3'), two, pin), 'tree_size_out_of_range');
  // At the cut-over size either key must sign the handed-over root.
  assert.equal(checkSthKey(await sharedHead(receipt, KD_M), two, pin), 'root_mismatch');
  assert.equal(checkSthKey(await ownHead(log, KD_M), two, pin), 'root_mismatch');
});

test('checkLogKeys / checkSthKey never throw: a reason string for any input', async () => {
  const { receipt, log } = await makeKeyDocKeys();
  const pin = receipt.publicKeyB64;
  const one = makeOneEntryDoc(receipt);
  const two = await makeTwoEntryDoc(receipt, log);
  const head = await sharedHead(receipt, 3);
  for (const junk of [null, undefined, 42, 'x', [], {}, { log_id: KD_LOG_ID, keys: [null] }, { log_id: KD_LOG_ID, keys: [42, []] }]) {
    assert.equal(typeof checkLogKeys(junk), 'string', JSON.stringify(junk));
    assert.equal(typeof checkSthKey(head, junk, pin), 'string', JSON.stringify(junk));
    assert.equal(typeof checkSthKey(junk, one, pin), 'string', JSON.stringify(junk));
    assert.equal(typeof checkSthKey(junk, junk, junk), 'string', JSON.stringify(junk));
  }
  // Hand-over signatures of the wrong type, and a body jcs() refuses.
  const h = two.keys[1].handover;
  for (const sig of [null, 42, 'x', [], {}, { algorithm: 'Ed25519' }, { algorithm: 'Ed25519', value: 42 }, { algorithm: 'Ed25519', value: null }]) {
    assert.equal(checkLogKeys(await makeTwoEntryDoc(receipt, log, { ...h, signature: sig })), 'handover_signature', JSON.stringify(sig));
  }
  assert.equal(checkLogKeys(await makeTwoEntryDoc(receipt, log, { ...h, note: '\ud800' })), 'handover_signature');
  for (const sig of [{ key_id: KD_RECEIPT_KID }, { key_id: KD_RECEIPT_KID, algorithm: 'Ed25519', value: 42 }]) {
    assert.equal(checkSthKey({ ...head, signature: sig }, one, pin), 'bad_signature', JSON.stringify(sig));
  }
  assert.equal(checkSthKey({ ...head, note: '\ud800' }, one, pin), 'bad_signature');
});

// Exit code and stdout of one CLI run (stdout is the JSON verdict line).
const runOut = (args) => {
  try { return { status: 0, stdout: execFileSync(process.execPath, ['scripts/verify-log.mjs', ...args], { stdio: 'pipe' }).toString() }; }
  catch (e) { return { status: e.status, stdout: String(e.stdout) }; }
};

test('CLI sth --log-keys and handover: 0 valid, 1 refused, 2 without --receipt-key', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cli-test-'));
  const f = (name, obj) => { const p = join(dir, name); writeFileSync(p, JSON.stringify(obj)); return p; };
  const { receipt, log, attacker } = await makeKeyDocKeys();
  const two = await makeTwoEntryDoc(receipt, log);
  const docPath = f('log-keys.json', two);
  const pin = `--receipt-key=${receipt.publicKeyB64}`;
  const wrongPin = `--receipt-key=${attacker.publicKeyB64}`;
  const own = f('own.json', await ownHead(log, KD_M + 1));
  const shared = f('shared.json', await sharedHead(receipt, 3));
  const late = f('late.json', await sharedHead(receipt, KD_M + 1));

  let r = runOut(['sth', own, '--log-keys', docPath, pin]);
  assert.deepEqual(r, { status: 0, stdout: `{"valid":true,"key_id":"${KD_LOG_KID}","reason":null}\n` });
  r = runOut(['sth', shared, '--log-keys', docPath, pin]);
  assert.deepEqual(r, { status: 0, stdout: `{"valid":true,"key_id":"${KD_RECEIPT_KID}","reason":null}\n` });
  r = runOut(['sth', own, '--log-keys', docPath, wrongPin]);
  assert.deepEqual(r, { status: 1, stdout: `{"valid":false,"key_id":"${KD_LOG_KID}","reason":"first_key_not_pinned"}\n` });
  r = runOut(['sth', late, '--log-keys', docPath, pin]);
  assert.deepEqual(r, { status: 1, stdout: `{"valid":false,"key_id":"${KD_RECEIPT_KID}","reason":"tree_size_out_of_range"}\n` });
  assert.equal(runOut(['sth', own, '--log-keys', docPath]).status, 2);
  assert.equal(runOut(['sth', own, '--log-keys', docPath, '--receipt-key=']).status, 2);
  assert.equal(runOut(['sth', '--log-keys', docPath, pin]).status, 2);

  r = runOut(['handover', docPath, pin]);
  assert.deepEqual(r, { status: 0, stdout: '{"valid":true,"reason":null}\n' });
  r = runOut(['handover', docPath, wrongPin]);
  assert.deepEqual(r, { status: 1, stdout: '{"valid":false,"reason":"first_key_not_pinned"}\n' });
  const tampered = f('tampered.json', { ...two, keys: [two.keys[0], { ...two.keys[1], handover: { ...two.keys[1].handover, root_hash: KD_ROOT } }] });
  r = runOut(['handover', tampered, pin]);
  assert.deepEqual(r, { status: 1, stdout: '{"valid":false,"reason":"handover_signature"}\n' });
  assert.equal(runOut(['handover', docPath]).status, 2);
  assert.equal(runOut(['handover', pin]).status, 2);
});

test('CLI sth <sth> <pub>: --receipt-key reports own / shared_with_receipts; without it the output is unchanged', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cli-test-'));
  const f = (name, obj) => { const p = join(dir, name); writeFileSync(p, JSON.stringify(obj)); return p; };
  const signer = await makeKeyWithB64OnlyChars();
  const other = await makeEphemeralKey();
  const pub = signer.publicKeyB64;
  const sth = f('sth.json', await makeSth(signer, { root_hash: KD_ROOT, tree_size: 1 }));

  assert.deepEqual(runOut(['sth', sth, pub]), { status: 0, stdout: '{"sth_signature":true}\n' });
  assert.deepEqual(runOut(['sth', sth, other.publicKeyB64]), { status: 1, stdout: '{"sth_signature":false}\n' });

  assert.deepEqual(runOut(['sth', sth, pub, `--receipt-key=${pub}`]),
    { status: 1, stdout: '{"sth_signature":true,"log_key":"shared_with_receipts"}\n' });
  assert.deepEqual(runOut(['sth', sth, pub, `--receipt-key=${pub}`, '--allow-shared']),
    { status: 0, stdout: '{"sth_signature":true,"log_key":"shared_with_receipts"}\n' });
  assert.deepEqual(runOut(['sth', sth, pub, `--receipt-key=${other.publicKeyB64}`]),
    { status: 0, stdout: '{"sth_signature":true,"log_key":"own"}\n' });
  // A bad signature is never rescued by --allow-shared.
  assert.equal(runOut(['sth', sth, other.publicKeyB64, `--receipt-key=${other.publicKeyB64}`, '--allow-shared']).status, 1);
  // A receipt key that is not a standard-base64 32-byte key cannot be compared,
  // so the same key in base64url must not come out as "own".
  assert.equal(runOut(['sth', sth, pub, `--receipt-key=${toB64Url(pub)}`]).status, 2);
  assert.equal(runOut(['sth', sth, pub, '--receipt-key=']).status, 2);
});

// ── inclusion / consistency across a key cut-over (--log-keys) ───────────────

// Recursive RFC 6962 reference tree, copied from test/log.test.mjs (MTH, PATH, PROOF).
import { createHash } from 'node:crypto';
const H = (...parts) => { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };
const refLeaf = (data) => H(Buffer.from([0]), data);
const refNode = (l, r) => H(Buffer.from([1]), l, r);
const splitK = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
function MTH(D) {
  if (D.length === 0) return H(Buffer.alloc(0));
  if (D.length === 1) return D[0];
  const k = splitK(D.length);
  return refNode(MTH(D.slice(0, k)), MTH(D.slice(k)));
}
function PATH(m, D) {
  if (D.length <= 1) return [];
  const k = splitK(D.length);
  return m < k ? [...PATH(m, D.slice(0, k)), MTH(D.slice(k))]
               : [...PATH(m - k, D.slice(k)), MTH(D.slice(0, k))];
}
function SUBPROOF(m, D, b) {
  if (m === D.length) return b ? [] : [MTH(D)];
  const k = splitK(D.length);
  return m <= k ? [...SUBPROOF(m, D.slice(0, k), b), MTH(D.slice(k))]
                : [...SUBPROOF(m - k, D.slice(k), false), MTH(D.slice(0, k))];
}
const PROOF = (m, D) => SUBPROOF(m, D, true);
const hex = (b) => Buffer.from(b).toString('hex');

// An 8-leaf log cut over at KD_M: the receipt key signs heads up to KD_M, the
// log key from KD_M on, and the hand-over carries the true root at KD_M. Leaf
// KD_M + 1 is a real receipt, so it is only ever under a log-key head.
async function makeCutOverLog() {
  const dir = mkdtempSync(join(tmpdir(), 'cli-test-'));
  const f = (name, obj) => { const p = join(dir, name); writeFileSync(p, JSON.stringify(obj)); return p; };
  const { receipt, log, attacker } = await makeKeyDocKeys();
  const { receipt: logged } = await makeVerdict();
  const index = KD_M + 1;
  const D = Array.from({ length: 8 }, (_, i) => (i === index ? leafHash(Buffer.from(jcs(logged))) : refLeaf(Buffer.from(`leaf-${i}`))));
  const root = (n) => hex(MTH(D.slice(0, n)));
  const doc = await makeTwoEntryDoc(receipt, log, await makeHandover(receipt, log, { root_hash: root(KD_M) }));
  return {
    f, D, root, index, receipt, log,
    docPath: f('log-keys.json', doc),
    receiptPath: f('receipt.json', logged),
    pin: `--receipt-key=${receipt.publicKeyB64}`,
    wrongPin: `--receipt-key=${attacker.publicKeyB64}`,
    shared: (n) => sharedHead(receipt, n, { root_hash: root(n) }),
    own: (n) => ownHead(log, n, { root_hash: root(n) }),
    // The /v1/receipts/log/consistency `data` shape for sizes a -> b.
    consistencyProof: (a, b) => ({ first: a, second: b, first_root: root(a), second_root: root(b), proof: PROOF(a, D.slice(0, b)).map(hex) }),
  };
}

test('CLI consistency --log-keys: a receipt-key head <= m to a log-key head > m passes', async () => {
  const t = await makeCutOverLog();
  const ok = { status: 0, stdout: '{"consistency":true,"sth_signatures":true,"reason":null}\n' };
  const cons = (name, a, b, older, newer, pin = t.pin) => runOut(['consistency', t.f(`${name}-proof.json`, t.consistencyProof(a, b)),
    t.f(`${name}-older.json`, older), t.f(`${name}-newer.json`, newer), '--log-keys', t.docPath, pin]);

  // Below the cut-over, and at it (where the head must carry the hand-over root).
  assert.deepEqual(cons('below', 3, 8, await t.shared(3), await t.own(8)), ok);
  assert.deepEqual(cons('at', KD_M, 8, await t.shared(KD_M), await t.own(8)), ok);
  // Both heads under the log key, and both under the receipt key.
  assert.deepEqual(cons('own', KD_M, 8, await t.own(KD_M), await t.own(8)), ok);
  assert.deepEqual(cons('old', 3, KD_M, await t.shared(3), await t.shared(KD_M)), ok);

  // A document that is not anchored on the pinned receipt key proves nothing.
  assert.deepEqual(cons('pin', 3, 8, await t.shared(3), await t.own(8), t.wrongPin),
    { status: 1, stdout: '{"consistency":false,"sth_signatures":false,"reason":"first_key_not_pinned"}\n' });
  // Heads are good but the proof is for another pair of sizes.
  const r = runOut(['consistency', t.f('other-proof.json', t.consistencyProof(4, 8)),
    t.f('other-older.json', await t.shared(3)), t.f('other-newer.json', await t.own(8)), '--log-keys', t.docPath, t.pin]);
  assert.deepEqual(r, { status: 1, stdout: '{"consistency":false,"sth_signatures":true,"reason":null}\n' });
});

test('CLI consistency --log-keys: a receipt-key head > m fails as either head (tree_size_out_of_range)', async () => {
  const t = await makeCutOverLog();
  const refused = { status: 1, stdout: '{"consistency":false,"sth_signatures":false,"reason":"tree_size_out_of_range"}\n' };
  const cons = (name, a, b, older, newer) => runOut(['consistency', t.f(`${name}-proof.json`, t.consistencyProof(a, b)),
    t.f(`${name}-older.json`, older), t.f(`${name}-newer.json`, newer), '--log-keys', t.docPath, t.pin]);

  // The retired key signing past its range: true roots, valid proof, still refused.
  assert.deepEqual(cons('older', KD_M + 1, 8, await t.shared(KD_M + 1), await t.own(8)), refused);
  assert.deepEqual(cons('newer', 3, 8, await t.shared(3), await t.shared(8)), refused);
  assert.deepEqual(cons('both', KD_M + 1, 8, await t.shared(KD_M + 1), await t.shared(8)), refused);
});

test('CLI inclusion --log-keys: a receipt under a log-key head passes; a wrong pin is first_key_not_pinned', async () => {
  const t = await makeCutOverLog();
  const proof = { leaf_index: t.index, tree_size: 8, audit_path: PATH(t.index, t.D).map(hex), root_hash: t.root(8) };
  const head = await t.own(8);
  const embedded = t.f('proof.json', { ...proof, sth: head });
  const incl = (...args) => runOut(['inclusion', ...args, '--receipt', t.receiptPath]);
  const ok = { status: 0, stdout: '{"inclusion":true,"sth_signature":true,"reason":null}\n' };

  assert.deepEqual(incl(embedded, '--log-keys', t.docPath, t.pin), ok);
  // The head as a separate file (arg 2).
  assert.deepEqual(incl(t.f('bare-proof.json', proof), t.f('sth.json', head), '--log-keys', t.docPath, t.pin), ok);
  assert.deepEqual(incl(embedded, '--log-keys', t.docPath, t.wrongPin),
    { status: 1, stdout: '{"inclusion":true,"sth_signature":false,"reason":"first_key_not_pinned"}\n' });
  // The same tree signed by the retired receipt key.
  assert.deepEqual(incl(t.f('late.json', { ...proof, sth: await t.shared(8) }), '--log-keys', t.docPath, t.pin),
    { status: 1, stdout: '{"inclusion":true,"sth_signature":false,"reason":"tree_size_out_of_range"}\n' });
  // A valid log-key head for a different tree size does not cover this proof.
  assert.deepEqual(incl(t.f('bare-proof.json', proof), t.f('sth7.json', await t.own(7)), '--log-keys', t.docPath, t.pin),
    { status: 1, stdout: '{"inclusion":true,"sth_signature":false,"reason":null}\n' });
});

test('CLI inclusion / consistency: exactly one of --key and --log-keys, and --log-keys needs --receipt-key (exit 2)', async () => {
  const t = await makeCutOverLog();
  const proof = { leaf_index: t.index, tree_size: 8, audit_path: PATH(t.index, t.D).map(hex), root_hash: t.root(8) };
  const incl = ['inclusion', t.f('proof.json', { ...proof, sth: await t.own(8) }), '--receipt', t.receiptPath];
  const cons = ['consistency', t.f('c-proof.json', t.consistencyProof(3, 8)), t.f('older.json', await t.shared(3)), t.f('newer.json', await t.own(8))];
  const key = ['--key', t.log.publicKeyB64];
  const docArg = ['--log-keys', t.docPath];

  for (const base of [incl, cons]) {
    assert.equal(runOut([...base, ...docArg, t.pin]).status, 0, base[0]);
    assert.equal(runOut([...base, ...key, ...docArg, t.pin]).status, 2, `${base[0]}: both`);
    assert.equal(runOut([...base, ...key, ...docArg]).status, 2, `${base[0]}: both, no pin`);
    assert.equal(runOut(base).status, 2, `${base[0]}: neither`);
    assert.equal(runOut([...base, t.pin]).status, 2, `${base[0]}: pin alone`);
    assert.equal(runOut([...base, ...docArg]).status, 2, `${base[0]}: no pin`);
    assert.equal(runOut([...base, ...docArg, '--receipt-key=']).status, 2, `${base[0]}: empty pin`);
  }
  // Document mode keeps the other requirements: a receipt for inclusion, three files for consistency.
  assert.equal(runOut([...incl.slice(0, 2), ...docArg, t.pin]).status, 2);
  assert.equal(runOut([...cons.slice(0, 3), ...docArg, t.pin]).status, 2);
});

test('0X-prefixed roots are refused (hand-over root_hash and head root_hash), as the library refuses them', async () => {
  const { receipt, log } = await makeKeyDocKeys();
  const pin = receipt.publicKeyB64;
  const bad0X = `0X${KD_ROOT_M}`;
  // Hand-over root: signed over the 0X spelling, so only the spelling can refuse it.
  const badDoc = await makeTwoEntryDoc(receipt, log, await makeHandover(receipt, log, { root_hash: bad0X }));
  assert.equal(checkLogKeys(badDoc), 'bad_handover');
  assert.equal(await libCheckLogKeyDoc(badDoc, [{ key_id: KD_RECEIPT_KID, public_key: pin }]), 'bad_handover');
  // Head root at the cut-over size: refused whatever the reason string.
  const two = await makeTwoEntryDoc(receipt, log);
  const head = await ownHead(log, KD_M, { root_hash: bad0X });
  assert.equal(checkSthKey(head, two, pin), 'root_mismatch');
  const r = await verifySthLib(head, two, { receiptKeys: [{ key_id: KD_RECEIPT_KID, public_key: pin }] });
  assert.equal(r.valid, false);
  assert.equal(r.reason, 'root_mismatch');
  // Control: the lower-case spelling is accepted.
  assert.equal(checkSthKey(await ownHead(log, KD_M, { root_hash: `0x${KD_ROOT_M}` }), two, pin), null);
});

test('key document: a non-integer tree_size is refused (tree_size_out_of_range)', async () => {
  const { receipt, log } = await makeKeyDocKeys();
  const pin = receipt.publicKeyB64;
  const two = await makeTwoEntryDoc(receipt, log);
  assert.equal(checkSthKey(await ownHead(log, KD_M + 0.5), two, pin), 'tree_size_out_of_range');
  assert.equal(checkSthKey(await sharedHead(receipt, 3.5), two, pin), 'tree_size_out_of_range');
});
