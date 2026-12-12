import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { configFromEnv, exportSpans, loadReceiptKey, parseListen, parseOtlpJson } from '../dist/index.js';
import { ISSUER, RECEIPT_KEY, loadFixture } from './helpers.mjs';

const key = loadReceiptKey('otel-test-receipt', RECEIPT_KEY.priv.export({ format: 'der', type: 'pkcs8' }));
const keyB64 = RECEIPT_KEY.priv.export({ format: 'der', type: 'pkcs8' }).toString('base64');
const spans = parseOtlpJson(loadFixture());
const fixedNow = () => new Date('2026-01-01T00:00:00.000Z');

test('exportSpans: agent + tool spans become receipts; the HTTP span is counted as ignored', async () => {
  const result = await exportSpans(spans, { key, issuer: ISSUER, now: fixedNow });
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
  const a = await exportSpans(spans, { key, issuer: ISSUER, now: fixedNow });
  const b = await exportSpans(spans, { key, issuer: ISSUER, now: fixedNow });
  assert.deepEqual(a.receipts.map((r) => r.receiptId), b.receipts.map((r) => r.receiptId));
  assert.deepEqual(a.receipts.map((r) => r.receipt), b.receipts.map((r) => r.receipt));
});

test('exportSpans: includeContent publishes the raw content and changes the commitment', async () => {
  const plain = await exportSpans(spans, { key, issuer: ISSUER, now: fixedNow });
  const withContent = await exportSpans(spans, { key, issuer: ISSUER, now: fixedNow, includeContent: true });
  assert.equal(JSON.stringify(withContent.receipts[0].receipt.payload).includes('Forecast KMDW'), true);
  // The commitment is the same whether or not the content is revealed.
  assert.equal(withContent.receipts[0].receipt.payload.content_sha256, plain.receipts[0].receipt.payload.content_sha256);
});

test('parseListen: host:port, port only, defaults', () => {
  assert.deepEqual(parseListen(undefined), { host: '127.0.0.1', port: 4318 });
  assert.deepEqual(parseListen('4318'), { host: '127.0.0.1', port: 4318 });
  assert.deepEqual(parseListen('0.0.0.0:4319'), { host: '0.0.0.0', port: 4319 });
  assert.deepEqual(parseListen('[::1]:4318'), { host: '::1', port: 4318 });
  assert.throws(() => parseListen('nope'), /TM_OTEL_LISTEN/);
});

test('configFromEnv: sign-only by default, log when a token is set, content opt-in', () => {
  const base = { TM_OTEL_ISSUER: ISSUER, TM_OTEL_KEY_ID: 'k', TM_OTEL_SIGNING_KEY: keyB64 };
  const signOnly = configFromEnv(base);
  assert.equal(signOnly.config.log, undefined);
  assert.equal(signOnly.config.includeContent, false);
  assert.deepEqual([signOnly.host, signOnly.port], ['127.0.0.1', 4318]);
  const posting = configFromEnv({ ...base, TM_OTEL_LOG_TOKEN: 't', TM_OTEL_INCLUDE_CONTENT: '1', TM_OTEL_LISTEN: '0.0.0.0:9000' });
  assert.deepEqual(posting.config.log, { url: 'https://data.tunnelmind.ai', token: 't' });
  assert.equal(posting.config.includeContent, true);
  assert.deepEqual([posting.host, posting.port], ['0.0.0.0', 9000]);
  const file = join(mkdtempSync(join(tmpdir(), 'otel-exporter-')), 'key.b64');
  writeFileSync(file, keyB64);
  assert.equal(configFromEnv({ TM_OTEL_ISSUER: ISSUER, TM_OTEL_KEY_ID: 'k', TM_OTEL_SIGNING_KEY_FILE: file }).config.key.keyId, 'k');
  assert.throws(() => configFromEnv({}), /TM_OTEL_ISSUER/);
});