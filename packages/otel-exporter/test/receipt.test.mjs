import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { classifySpan, loadReceiptKey, parseOtlpJson, spanPayload, uuidv7, wrapSpanPayload } from '../dist/index.js';
import { ISSUER, RECEIPT_KEY, loadFixture, verifyWithTestLog } from './helpers.mjs';

const agent = parseOtlpJson(loadFixture())[0];
const key = loadReceiptKey('otel-test-receipt', RECEIPT_KEY.priv.export({ format: 'der', type: 'pkcs8' }));
const NOW = new Date('2025-11-28T12:00:01.500Z');

function wrapped() {
  const payload = spanPayload(classifySpan(agent), false, new Uint8Array(32).fill(1));
  return wrapSpanPayload(payload, {
    key, issuer: ISSUER, subject: `trace:${agent.traceId}`, nodeId: 'thermograph', now: NOW,
    receiptId: uuidv7(NOW.getTime(), new Uint8Array(10).fill(7)),
  });
}

test('uuidv7: version 7, RFC 4122 variant, 48-bit timestamp', () => {
  const id = uuidv7(0, new Uint8Array(10));
  assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(id.startsWith('00000000-0000-7'), true);
  assert.equal(uuidv7(0, new Uint8Array(10)), id);
});

test('receipt: envelope, payload hash, signature and deterministic statement', () => {
  const a = wrapped();
  const b = wrapped();
  assert.deepEqual(Buffer.from(a.statement), Buffer.from(b.statement));
  assert.equal(a.entryId, createHash('sha256').update(a.statement).digest('hex'));
  const r = a.receipt;
  assert.equal(r.receipt_version, '1.0');
  assert.equal(r.receipt_id, uuidv7(NOW.getTime(), new Uint8Array(10).fill(7)));
  assert.equal(r.timestamp, '2025-11-28T12:00:01.500Z');
  assert.deepEqual(r.source, { lens: 'otel', endpoint: 'otlp/v1/traces', node_id: 'thermograph' });
  assert.equal(r.subject, `trace:${agent.traceId}`);
  assert.equal(r.attestation_strength, 'self-asserted');
  assert.deepEqual(r.chain, { previous_receipt_hash: null, sequence: 0 });
  assert.equal(r.signature.algorithm, 'Ed25519');
  assert.equal(r.signature.key_id, 'otel-test-receipt');
  assert.equal(Buffer.from(r.signature.value, 'base64').length, 64);
  assert.match(r.payload_hash, /^0x[0-9a-f]{64}$/);
});

test('receipt: the real verifier accepts the statement under a test profile', async () => {
  const w = wrapped();
  const result = await verifyWithTestLog(w.statement);
  assert.deepEqual(result.errors, [], JSON.stringify(result.errors));
  assert.equal(result.profile, 'test');
  assert.equal(result.valid, false); // test profiles are never a production proof
  assert.equal(result.log.status, 'included');
  assert.equal(result.iss, ISSUER);
  assert.equal(result.sub, `lens:otel:trace:${agent.traceId}`);
  assert.equal(result.kid, 'otel-test-receipt');
  assert.equal(result.cty, 'application/vnd.tunnelmind.receipt+json');
  assert.equal(result.receipt_id, w.receipt.receipt_id);
});

test('receipt: a flipped statement byte and a swapped payload are refused', async () => {
  const w = wrapped();
  const flipped = new Uint8Array(w.statement);
  flipped[flipped.length - 1] ^= 0x01;
  const bad = await verifyWithTestLog(flipped);
  assert.equal(bad.errors.length > 0, true);
  const tamperedReceipt = { ...w.receipt, payload: { ...(w.receipt.payload), operation: 'execute_tool' } };
  const mismatch = await verifyWithTestLog(w.statement, tamperedReceipt);
  assert.match(mismatch.errors[0], /payload_mismatch/);
});

test('receipt: only Ed25519 PKCS#8 keys load', () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  assert.throws(() => loadReceiptKey('rsa', privateKey.export({ format: 'der', type: 'pkcs8' })), /not Ed25519/);
  assert.throws(() => loadReceiptKey('', RECEIPT_KEY.priv.export({ format: 'der', type: 'pkcs8' })), /key id/);
});