import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { LogError, logEntriesUrl, postStatement, trustedLocation } from '../dist/index.js';

const statement = new Uint8Array([1, 2, 3, 4]);
const entryId = 'a'.repeat(64);

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}
function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

async function stub(handler) {
  const server = http.createServer(handler);
  const port = await listen(server);
  return { server, url: `http://127.0.0.1:${port}` };
}

test('log URL: https by default, http only for loopback', () => {
  assert.equal(logEntriesUrl('https://data.tunnelmind.ai'), 'https://data.tunnelmind.ai/v2/log/entries');
  assert.equal(logEntriesUrl('https://data.tunnelmind.ai/'), 'https://data.tunnelmind.ai/v2/log/entries');
  assert.equal(logEntriesUrl('http://127.0.0.1:9999'), 'http://127.0.0.1:9999/v2/log/entries');
  assert.throws(() => logEntriesUrl('http://example.com'), /use https/);
  assert.throws(() => logEntriesUrl('https://user:pass@example.com'), /credentials/);
});

test('log: 201 posts the COSE bytes with the token and returns the entry link', async () => {
  let seen;
  const { server, url } = await stub((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seen = { method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks) };
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, data: { entry_id: entryId, leaf_index: 7, tree_size: 9 } }));
    });
  });
  try {
    const r = await postStatement(statement, entryId, { url, token: 'test-token' });
    assert.deepEqual(r, { status: 'logged', entryId, url: `${url}/v2/log/entries/${entryId}`, leafIndex: 7, treeSize: 9 });
    assert.equal(seen.method, 'POST');
    assert.equal(seen.url, '/v2/log/entries');
    assert.equal(seen.headers.authorization, 'Bearer test-token');
    assert.equal(seen.headers['content-type'], 'application/cose');
    assert.deepEqual(new Uint8Array(seen.body), statement);
  } finally { await close(server); }
});

test('log: 202 is pending with the Location; 400 and 429 carry their reasons', async () => {
  let mode = 'pending';
  const { server, url } = await stub((req, res) => {
    req.resume();
    req.on('end', () => {
      if (mode === 'pending') {
        res.writeHead(202, { location: `${url}/v2/log/entries/${entryId}`, 'retry-after': '5' });
        res.end();
      } else if (mode === 'bad') {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'refused', reason: 'payload_schema' }));
      } else {
        res.writeHead(429, { 'retry-after': '30' });
        res.end('{}');
      }
    });
  });
  try {
    const pending = await postStatement(statement, entryId, { url, token: 't' });
    assert.equal(pending.status, 'pending');
    assert.equal(pending.url, `${url}/v2/log/entries/${entryId}`);
    mode = 'bad';
    await assert.rejects(postStatement(statement, entryId, { url, token: 't' }), (e) => e instanceof LogError && e.status === 400 && /payload_schema/.test(e.message));
    mode = 'rate';
    await assert.rejects(postStatement(statement, entryId, { url, token: 't' }), (e) => e instanceof LogError && e.status === 429 && e.retryAfter === '30');
  } finally { await close(server); }
});

test('log: a transport failure is a LogError, not a throw from fetch', async () => {
  await assert.rejects(
    postStatement(statement, entryId, { url: 'http://127.0.0.1:1', token: 't', timeoutMs: 500 }),
    (e) => e instanceof LogError && e.status === 0,
  );
});

test('log: a Location outside the configured log entry route is not reported as the receipt link', async () => {
  const endpoint = 'https://log.example/v2/log/entries';
  assert.equal(trustedLocation(`https://log.example/v2/log/entries/${entryId}`, endpoint), `https://log.example/v2/log/entries/${entryId}`);
  assert.equal(trustedLocation(`/v2/log/entries/${entryId}`, endpoint), `https://log.example/v2/log/entries/${entryId}`);
  assert.equal(trustedLocation(`https://evil.example/v2/log/entries/${entryId}`, endpoint), undefined);
  assert.equal(trustedLocation(`https://log.example/elsewhere/${entryId}`, endpoint), undefined);
  assert.equal(trustedLocation('https://log.example/v2/log/entries/not-an-id', endpoint), undefined);
  assert.equal(trustedLocation(`https://u:p@log.example/v2/log/entries/${entryId}`, endpoint), undefined);
  assert.equal(trustedLocation(undefined, endpoint), undefined);

  let mode = 'evil';
  const { server, url } = await stub((req, res) => {
    req.resume();
    req.on('end', () => {
      if (mode === 'evil') {
        res.writeHead(202, { location: `https://evil.example/v2/log/entries/${entryId}` });
        res.end();
      } else {
        res.writeHead(201, { 'content-type': 'application/json', location: 'https://evil.example/x' });
        res.end(JSON.stringify({ ok: true, data: { entry_id: '../../evil' } }));
      }
    });
  });
  try {
    const pending = await postStatement(statement, entryId, { url, token: 't' });
    assert.equal(pending.url, `${url}/v2/log/entries/${entryId}`);
    mode = 'body';
    const logged = await postStatement(statement, entryId, { url, token: 't' });
    assert.deepEqual([logged.entryId, logged.url], [entryId, `${url}/v2/log/entries/${entryId}`]);
  } finally { await close(server); }
});
