import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { classifySpan, contentCommitment, parseOtlpJson, spanContent, spanPayload as rawPayload, spanSalt } from '../dist/index.js';
import { canonicalizeBytes } from '../dist/jcs.js';
import { loadFixture } from './helpers.mjs';

const spans = parseOtlpJson(loadFixture());
const SECRET = new Uint8Array(32).fill(9);
const spanPayload = (c, inc) => rawPayload(c, inc, SECRET);
const [agent, tool1, tool2, http] = spans;

test('classify: agent + two tool-call spans; the HTTP span is ignored', () => {
  assert.deepEqual(classifySpan(agent), { operation: 'invoke_agent', span: agent });
  assert.deepEqual(classifySpan(tool1), { operation: 'execute_tool', span: tool1 });
  assert.deepEqual(classifySpan(tool2), { operation: 'execute_tool', span: tool2 });
  assert.equal(classifySpan(http), null);
});

test('classify: create_agent and attribute-only fallbacks; chat is out of scope', () => {
  const base = { ...agent, attributes: { 'gen_ai.operation.name': 'create_agent' } };
  assert.equal(classifySpan(base).operation, 'create_agent');
  const noOpTool = { ...tool1, attributes: { 'gen_ai.tool.name': 'x' } };
  assert.equal(classifySpan(noOpTool).operation, 'execute_tool');
  const noOpAgent = { ...agent, attributes: { 'gen_ai.agent.name': 'a' } };
  assert.equal(classifySpan(noOpAgent).operation, 'invoke_agent');
  assert.equal(classifySpan({ ...agent, attributes: { 'gen_ai.operation.name': 'chat' } }), null);
});

test('payload: metadata and a content hash, no raw prompt/response by default', () => {
  const payload = spanPayload(classifySpan(agent), false);
  assert.equal(payload.format, 'otel-genai-span/1');
  assert.equal(payload.operation, 'invoke_agent');
  assert.deepEqual(payload.agent, { id: 'thermograph', name: 'Thermograph' });
  assert.deepEqual(payload.service, { name: 'thermograph', version: '0.1.0' });
  assert.deepEqual(payload.model, { request: 'nbm-station-v1', response: 'nbm-station-v1' });
  assert.deepEqual(payload.usage, { input_tokens: 42, output_tokens: 17 });
  assert.deepEqual(payload.status, { code: 'ok' });
  assert.equal(payload.kind, 'internal');
  assert.equal(payload.parent_span_id, null);
  assert.match(payload.content_hmac_sha256, /^0x[0-9a-f]{64}$/);
  assert.equal('content_sha256' in payload, false);
  assert.equal('content_salt' in payload, false);
  assert.equal('content' in payload, false);
  const text = JSON.stringify(payload);
  assert.equal(text.includes('Forecast KMDW'), false);
  assert.equal(text.includes('KMDW high'), false);

  const tool = spanPayload(classifySpan(tool1), false);
  assert.deepEqual(tool.tool, { name: 'fetch_nbm_forecast', call_id: 'call-nbm-1', type: 'function' });
  const toolText = JSON.stringify(tool);
  assert.equal(toolText.includes('tmax_c'), false);
  assert.equal(toolText.includes('KMDW'), false);
});

test('privacy: raw IPs, prompts and error messages stay out unless content is opted in', () => {
  const leaky = {
    ...agent,
    status: { code: 2, message: 'internal path /srv/private failed' },
    attributes: {
      ...agent.attributes,
      'client.address': '192.0.2.1',
      'gen_ai.input.messages': 'a private prompt',
    },
    resource: { ...agent.resource, 'host.ip': '192.0.2.2' },
  };
  const payload = spanPayload(classifySpan(leaky), false);
  const text = JSON.stringify(payload);
  assert.equal(text.includes('192.0.2.1'), false);
  assert.equal(text.includes('192.0.2.2'), false);
  assert.equal(text.includes('a private prompt'), false);
  assert.equal(text.includes('internal path'), false);
  assert.deepEqual(payload.status, { code: 'error' });
  const withContent = spanPayload(classifySpan(leaky), true);
  assert.equal(JSON.stringify(withContent).includes('192.0.2.1'), true);
  assert.equal(JSON.stringify(withContent).includes('a private prompt'), true);
});

test('content commitment: keyed per span, covers every attribute; includeContent reveals content + salt', () => {
  const payload = spanPayload(classifySpan(tool1), true);
  const salt = spanSalt(SECRET, tool1, 'revealed');
  assert.equal(payload.content_salt, '0x' + Buffer.from(salt).toString('hex'));
  assert.equal(payload.content_hmac_sha256, contentCommitment(spanContent(tool1), salt));
  // Anyone holding the revealed content + salt recomputes the commitment.
  const recomputed = '0x' + createHmac('sha256', Buffer.from(payload.content_salt.slice(2), 'hex')).update(canonicalizeBytes(payload.content)).digest('hex');
  assert.equal(payload.content_hmac_sha256, recomputed);
  assert.equal(JSON.stringify(payload.content).includes('tmax_c'), true);
  const changed = { ...tool1, attributes: { ...tool1.attributes, 'gen_ai.tool.call.result': '{"tmax_c":12.4}' } };
  assert.notEqual(contentCommitment(spanContent(changed), salt), contentCommitment(spanContent(tool1), salt));
});

test('content commitment: a reader without the secret cannot confirm a guess by plain hashing', () => {
  const payload = spanPayload(classifySpan(tool1), false);
  const unsalted = '0x' + createHash('sha256').update(canonicalizeBytes(spanContent(tool1))).digest('hex');
  assert.notEqual(payload.content_hmac_sha256, unsalted);
  // Another span's salt differs, and another secret gives another commitment.
  assert.notDeepEqual(spanSalt(SECRET, tool1, 'hashed'), spanSalt(SECRET, tool2, 'hashed'));
  assert.notEqual(rawPayload(classifySpan(tool1), false, new Uint8Array(32).fill(8)).content_hmac_sha256, payload.content_hmac_sha256);
  assert.throws(() => rawPayload(classifySpan(tool1), false, new Uint8Array(16)), /at least 32 bytes/);
});

test('content salt: the mode is in the label, so include-content mode is not a salt oracle (Fable r2 L2)', () => {
  // A hashed-only receipt for tool1, then the receiver is switched to include-content and a span with
  // the same (public) trace and span ids but other content is posted: its published salt must not
  // open the earlier hashed commitment.
  const hashed = spanPayload(classifySpan(tool1), false);
  assert.equal(hashed.content_hmac_sha256, contentCommitment(spanContent(tool1), spanSalt(SECRET, tool1, 'hashed')));
  const replay = { ...tool1, attributes: { ...tool1.attributes, 'gen_ai.tool.call.result': 'other' } };
  const revealed = spanPayload(classifySpan(replay), true);
  const published = Buffer.from(revealed.content_salt.slice(2), 'hex');
  assert.notDeepEqual(new Uint8Array(published), spanSalt(SECRET, tool1, 'hashed'));
  assert.notEqual(contentCommitment(spanContent(tool1), new Uint8Array(published)), hashed.content_hmac_sha256);
  // The deliberate reveal still works: the operator computes the hashed salt.
  assert.equal(contentCommitment(spanContent(tool1), spanSalt(SECRET, tool1, 'hashed')), hashed.content_hmac_sha256);
  assert.throws(() => spanSalt(SECRET, tool1, undefined), /hashed or revealed/);
});
