import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifySpan, contentHash, parseOtlpJson, spanContent, spanPayload } from '../dist/index.js';
import { loadFixture } from './helpers.mjs';

const spans = parseOtlpJson(loadFixture());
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
  assert.match(payload.content_sha256, /^0x[0-9a-f]{64}$/);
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

test('content hash commits to every attribute; includeContent reveals exactly what was hashed', () => {
  const payload = spanPayload(classifySpan(tool1), true);
  assert.equal(payload.content_sha256, contentHash(spanContent(tool1)));
  assert.equal(payload.content_sha256, contentHash(payload.content));
  assert.equal(JSON.stringify(payload.content).includes('tmax_c'), true);
  const changed = { ...tool1, attributes: { ...tool1.attributes, 'gen_ai.tool.call.result': '{"tmax_c":12.4}' } };
  assert.notEqual(contentHash(spanContent(changed)), contentHash(spanContent(tool1)));
});