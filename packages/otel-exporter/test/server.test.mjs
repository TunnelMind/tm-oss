import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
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

// Raw HTTP so the test controls Host and Origin exactly (fetch may not let it).
function rawPost(port, headers, body) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1', () => {
      const lines = ['POST /v1/traces HTTP/1.1', ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
        'content-type: application/json', `content-length: ${Buffer.byteLength(body)}`, 'connection: close', '', ''];
      sock.write(lines.join('\r\n') + body);
    });
    const chunks = [];
    sock.on('data', (c) => chunks.push(c));
    sock.on('end', () => resolve(Number(/^HTTP\/1\.1 (\d{3})/.exec(Buffer.concat(chunks).toString('latin1'))?.[1])));
    sock.on('error', reject);
  });
}

test('server: DNS-rebinding guard refuses a foreign Host or any Origin before signing', async () => {
  const received = [];
  const log = await logStub(received);
  const server = createOtlpServer({ config: { key, issuer: ISSUER, log: { url: log.url, token: 'test' } }, logger: () => {} });
  const port = await listen(server);
  const body = JSON.stringify(fixture);
  try {
    // Fable's probe: a rebound page is same-origin on evil.example:<port>.
    assert.equal(await rawPost(port, { host: `evil.example:${port}`, origin: `http://evil.example:${port}` }, body), 403);
    assert.equal(await rawPost(port, { host: `evil.example:${port}` }, body), 403);
    // A loopback Host with any Origin header is a browser, not an OTLP SDK.
    assert.equal(await rawPost(port, { host: `127.0.0.1:${port}`, origin: `http://127.0.0.1:${port}` }, body), 403);
    assert.equal(await rawPost(port, { host: `localhost:${port}`, origin: 'null' }, body), 403);
    // A loopback name on another port, or with no port (= 80).
    assert.equal(await rawPost(port, { host: `127.0.0.1:${port + 1}` }, body), 403);
    assert.equal(await rawPost(port, { host: '127.0.0.1' }, body), 403);
    assert.equal(received.length, 0, 'nothing signed or posted for a refused request');
    // The SDK's own request: loopback Host on the bound port, no Origin.
    for (const host of [`127.0.0.1:${port}`, `localhost:${port}`, `LOCALHOST:${port}`]) {
      assert.equal(await rawPost(port, { host }, body), 200, host);
    }
    assert.equal(received.length, 9);
  } finally { await close(server); await close(log.server); }
});

test('server: an operator-listed host name is accepted on the bound port only', async () => {
  const server = createOtlpServer({ config: { key, issuer: ISSUER }, allowedHosts: ['otel.internal'], logger: () => {} });
  const port = await listen(server);
  const body = JSON.stringify(fixture);
  try {
    assert.equal(await rawPost(port, { host: `otel.internal:${port}` }, body), 200);
    assert.equal(await rawPost(port, { host: `otel.internal:${port + 1}` }, body), 403);
    assert.equal(await rawPost(port, { host: `other.internal:${port}` }, body), 403);
  } finally { await close(server); }
});
