import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { createOtlpServer, loadReceiptKey, parseOtlpJson } from '../dist/index.js';
import { ISSUER, RECEIPT_KEY, encodeOtlp, loadFixture, verifyWithTestLog } from './helpers.mjs';

const key = loadReceiptKey('otel-test-receipt', RECEIPT_KEY.priv.export({ format: 'der', type: 'pkcs8' }));
const fixture = loadFixture();

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}
function close(server) {
  return new Promise((resolve) => server.close(resolve));
}
async function logStub(received) {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      received.push(new Uint8Array(body));
      const id = createHash('sha256').update(body).digest('hex');
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, data: { entry_id: id, leaf_index: received.length - 1, tree_size: received.length } }));
    });
  });
  const port = await listen(server);
  return { server, url: `http://127.0.0.1:${port}` };
}
async function post(port, body, type) {
  return fetch(`http://127.0.0.1:${port}/v1/traces`, {
    method: 'POST', headers: type ? { 'content-type': type } : {}, body,
  });
}

test('server: OTLP JSON in, three verified COSE receipts posted to the log', async () => {
  const received = [];
  const log = await logStub(received);
  const lines = [];
  const server = createOtlpServer({
    config: { key, issuer: ISSUER, log: { url: log.url, token: 'test' } },
    logger: (l) => lines.push(l),
  });
  const port = await listen(server);
  try {
    const res = await post(port, JSON.stringify(fixture), 'application/json');
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), {});
    assert.equal(received.length, 3); // agent + two tool spans; the HTTP span is ignored
    const result = await verifyWithTestLog(received[0]);
    assert.deepEqual(result.errors, []);
    assert.equal(result.log.status, 'included');
    assert.equal(lines.filter((l) => l.includes('logged trace=')).length, 3);
    assert.equal(lines.some((l) => l.includes('verify: https://tunnelmind.ai/standards/receipt-format/v1')), true);
  } finally { await close(server); await close(log.server); }
});

test('server: OTLP protobuf in, same three receipts', async () => {
  const received = [];
  const log = await logStub(received);
  const server = createOtlpServer({ config: { key, issuer: ISSUER, log: { url: log.url, token: 'test' } }, logger: () => {} });
  const port = await listen(server);
  try {
    const protobuf = encodeOtlp(parseOtlpJson(fixture));
    const res = await post(port, protobuf, 'application/x-protobuf');
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'application/x-protobuf');
    assert.equal(received.length, 3);
    assert.deepEqual((await verifyWithTestLog(received[2])).errors, []);
  } finally { await close(server); await close(log.server); }
});

test('server: sign-only mode prints the receipt and the verifier link', async () => {
  const lines = [];
  const server = createOtlpServer({ config: { key, issuer: ISSUER }, logger: (l) => lines.push(l) });
  const port = await listen(server);
  try {
    const res = await post(port, JSON.stringify(fixture), 'application/json');
    assert.equal(res.status, 200);
    assert.equal(lines.filter((l) => l.includes('signed trace=')).length, 3);
    assert.equal(lines.some((l) => l.startsWith('[otel-exporter] receipt: {')), true);
    assert.equal(lines.some((l) => l.includes('verify: ')), true);
  } finally { await close(server); }
});

test('server: bad content type, malformed JSON, oversized body and unknown paths', async () => {
  const server = createOtlpServer({ config: { key, issuer: ISSUER }, maxBodyBytes: 64, logger: () => {} });
  const port = await listen(server);
  try {
    assert.equal((await post(port, '{}', 'text/plain')).status, 415);
    assert.equal((await post(port, '{not json', 'application/json')).status, 400);
    assert.equal((await post(port, JSON.stringify(fixture), 'application/json')).status, 413);
    const health = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { ok: true });
    const missing = await fetch(`http://127.0.0.1:${port}/nope`);
    assert.equal(missing.status, 404);
  } finally { await close(server); }
});