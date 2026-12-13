import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { configFromEnv, decodeContentSecret, deriveContentSecret, exportSpans, loadReceiptKey, parseListen, parseOtlpJson } from '../dist/index.js';
import { ISSUER, RECEIPT_KEY, loadFixture } from './helpers.mjs';

const key = loadReceiptKey('otel-test-receipt', RECEIPT_KEY.priv.export({ format: 'der', type: 'pkcs8' }));
const keyB64 = RECEIPT_KEY.priv.export({ format: 'der', type: 'pkcs8' }).toString('base64');
const spans = parseOtlpJson(loadFixture());

test('exportSpans: agent + tool spans become receipts; the HTTP span is counted as ignored', async () => {
  const result = await exportSpans(spans, { key, issuer: ISSUER });
  assert.equal(result.received, 4);
  assert.equal(result.exported, 3);
  assert.equal(result.ignored, 1);
  assert.deepEqual(result.receipts.map((r) => r.operation), ['invoke_agent', 'execute_tool', 'execute_tool']);
  for (const r of result.receipts) {
    assert.equal(r.status, 'signed');
    assert.equal(r.url, undefined);
    assert.equal(r.verifyUrl, 'https://tunnelmind.ai/standards/receipt-format/v1');
    assert.match(r.entryId, /^[0-9a-f]{64}$/);
    assert.equal(JSON.stringify(r.receipt).includes('Forecast KMDW'), false);
  }
});

test('exportSpans: the same span exports to the same receipt bytes (retry is idempotent)', async () => {
  const a = await exportSpans(spans, { key, issuer: ISSUER });
  const b = await exportSpans(spans, { key, issuer: ISSUER });
  assert.deepEqual(a.receipts.map((r) => r.receiptId), b.receipts.map((r) => r.receiptId));
  assert.deepEqual(a.receipts.map((r) => r.receipt), b.receipts.map((r) => r.receipt));
});

test('exportSpans: includeContent publishes the raw content and changes the commitment', async () => {
  const plain = await exportSpans(spans, { key, issuer: ISSUER });
  const withContent = await exportSpans(spans, { key, issuer: ISSUER, includeContent: true });
  assert.equal(JSON.stringify(withContent.receipts[0].receipt.payload).includes('Forecast KMDW'), true);
  // The salt carries the mode (Fable r2 L2), so a revealed span's commitment differs from the hashed-only
  // one for the same ids: a salt published in include-content mode never opens a hashed-only commitment.
  assert.notEqual(withContent.receipts[0].receipt.payload.content_hmac_sha256, plain.receipts[0].receipt.payload.content_hmac_sha256);
  assert.equal(plain.receipts[0].receipt.payload.content_salt, undefined);
});

test('exportSpans: the receipt time is the span end, else its start; never the wall clock', async () => {
  const agent = spans[0];
  const noEnd = { ...agent, endUnixNano: '0' };
  const neither = { ...agent, startUnixNano: '0', endUnixNano: '0' };
  const a = await exportSpans([noEnd], { key, issuer: ISSUER });
  await new Promise((r) => setTimeout(r, 5));
  const b = await exportSpans([noEnd], { key, issuer: ISSUER });
  assert.equal(a.exported, 1);
  assert.equal(a.receipts[0].receiptId, b.receipts[0].receiptId); // a retry appends no second leaf
  assert.equal(a.receipts[0].receipt.timestamp, new Date(Number(BigInt(agent.startUnixNano) / 1_000_000n)).toISOString());
  const ended = await exportSpans([agent], { key, issuer: ISSUER });
  assert.equal(ended.receipts[0].receipt.timestamp, new Date(Number(BigInt(agent.endUnixNano) / 1_000_000n)).toISOString());
  const none = await exportSpans([neither], { key, issuer: ISSUER });
  assert.deepEqual([none.exported, none.ignored], [0, 1]);
});

test('exportSpans: the default content secret is derived from the key; an explicit one is used as given', async () => {
  const derived = await exportSpans(spans, { key, issuer: ISSUER, contentSecret: deriveContentSecret(key) });
  const dflt = await exportSpans(spans, { key, issuer: ISSUER });
  assert.deepEqual(dflt.receipts.map((r) => r.receiptId), derived.receipts.map((r) => r.receiptId));
  const other = await exportSpans(spans, { key, issuer: ISSUER, contentSecret: new Uint8Array(32).fill(3) });
  assert.notEqual(other.receipts[0].receipt.payload.content_hmac_sha256, dflt.receipts[0].receipt.payload.content_hmac_sha256);
});

test('parseListen: host:port, port only, defaults', () => {
  assert.deepEqual(parseListen(undefined), { host: '127.0.0.1', port: 4318 });
  assert.deepEqual(parseListen('4318'), { host: '127.0.0.1', port: 4318 });
  assert.deepEqual(parseListen('0.0.0.0:4319'), { host: '0.0.0.0', port: 4319 });
  assert.deepEqual(parseListen('[::1]:4318'), { host: '::1', port: 4318 });
  assert.throws(() => parseListen('nope'), /TM_OTEL_LISTEN/);
});

test('configFromEnv: sign-only by default, log only with both URL and token, content opt-in', () => {
  const base = { TM_OTEL_ISSUER: ISSUER, TM_OTEL_KEY_ID: 'k', TM_OTEL_SIGNING_KEY: keyB64 };
  const signOnly = configFromEnv(base);
  assert.equal(signOnly.config.log, undefined);
  assert.equal(signOnly.config.includeContent, false);
  assert.deepEqual([signOnly.host, signOnly.port], ['127.0.0.1', 4318]);
  // No default log URL: a token alone (or a URL alone) is a configuration error.
  assert.throws(() => configFromEnv({ ...base, TM_OTEL_LOG_TOKEN: 't' }), /TM_OTEL_LOG_TOKEN and TM_OTEL_LOG_URL/);
  assert.throws(() => configFromEnv({ ...base, TM_OTEL_LOG_URL: 'https://log.example' }), /TM_OTEL_LOG_TOKEN and TM_OTEL_LOG_URL/);
  const posting = configFromEnv({ ...base, TM_OTEL_LOG_TOKEN: 't', TM_OTEL_LOG_URL: 'https://log.example', TM_OTEL_INCLUDE_CONTENT: '1', TM_OTEL_LISTEN: '0.0.0.0:9000', TM_OTEL_ALLOWED_HOSTS: 'Otel.Internal, 10.0.0.5' });
  assert.deepEqual(posting.config.log, { url: 'https://log.example', token: 't' });
  assert.deepEqual(posting.allowedHosts, ['otel.internal', '10.0.0.5']);
  assert.throws(() => configFromEnv({ ...base, TM_OTEL_ALLOWED_HOSTS: 'evil.example:80' }), /TM_OTEL_ALLOWED_HOSTS/);
  assert.equal(posting.config.includeContent, true);
  assert.deepEqual([posting.host, posting.port], ['0.0.0.0', 9000]);
  const file = join(mkdtempSync(join(tmpdir(), 'otel-exporter-')), 'key.b64');
  writeFileSync(file, keyB64);
  assert.equal(configFromEnv({ TM_OTEL_ISSUER: ISSUER, TM_OTEL_KEY_ID: 'k', TM_OTEL_SIGNING_KEY_FILE: file }).config.key.keyId, 'k');
  assert.throws(() => configFromEnv({}), /TM_OTEL_ISSUER/);
});
test('TM_OTEL_CONTENT_SECRET_FILE: strict canonical base64 of at least 32 bytes (Fable r2 L3)', () => {
  const good = Buffer.alloc(32, 7).toString('base64');
  assert.deepEqual(decodeContentSecret(good), new Uint8Array(32).fill(7));
  for (const bad of [
    'correct horse battery staple, correct horse!', // a 44-character passphrase Buffer.from would accept
    good.replace('=', ''), // unpadded
    good.slice(0, 40) + '-_' + good.slice(42), // base64url alphabet
    ' ' + good, // stray space
    Buffer.alloc(31, 7).toString('base64'), // too short
    good + '\n' + good, // two lines
  ]) assert.throws(() => decodeContentSecret(bad), /canonical base64/, JSON.stringify(bad));
});
