import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseOtlpJson } from '../dist/index.js';
import { loadFixture } from './helpers.mjs';

const plain = (v) => JSON.parse(JSON.stringify(v));

test('OTLP JSON: the sanitized Thermograph fixture parses into four spans', () => {
  const spans = parseOtlpJson(loadFixture());
  assert.equal(spans.length, 4);
  const agent = spans[0];
  assert.equal(agent.traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
  assert.equal(agent.spanId, '00f067aa0ba902b7');
  assert.equal(agent.parentSpanId, null);
  assert.equal(agent.name, 'invoke_agent Thermograph');
  assert.equal(agent.attributes['gen_ai.operation.name'], 'invoke_agent');
  assert.equal(agent.attributes['gen_ai.usage.input_tokens'], 42);
  assert.equal(agent.resource['service.name'], 'thermograph');
  assert.deepEqual(plain(agent.scope), { name: 'tm-weather', version: '0.1.0' });
  assert.deepEqual(plain(agent.status), { code: 1 });
  assert.equal(spans[1].parentSpanId, '00f067aa0ba902b7');
});

test('OTLP JSON: every AnyValue shape decodes', () => {
  const span = {
    traceId: '0'.repeat(32), spanId: '1'.repeat(16),
    attributes: [
      { key: 's', value: { stringValue: 'x' } },
      { key: 'b', value: { boolValue: true } },
      { key: 'i', value: { intValue: '-7' } },
      { key: 'big', value: { intValue: '9007199254740993' } },
      { key: 'd', value: { doubleValue: 1.5 } },
      { key: 'a', value: { arrayValue: { values: [{ stringValue: 'y' }, { intValue: '2' }] } } },
      { key: 'k', value: { kvlistValue: { values: [{ key: 'nested', value: { boolValue: false } }] } } },
      { key: 'raw', value: { bytesValue: 'AAEC' } },
      { key: 'empty', value: {} },
    ],
  };
  const [s] = parseOtlpJson({ resourceSpans: [{ scopeSpans: [{ spans: [span] }] }] });
  assert.deepEqual(plain(s.attributes), {
    s: 'x', b: true, i: -7, big: '9007199254740993', d: 1.5, a: ['y', 2], k: { nested: false }, raw: 'AAEC', empty: null,
  });
});

test('OTLP JSON: empty request, malformed ids and bad shapes', () => {
  assert.deepEqual(parseOtlpJson({}), []);
  assert.deepEqual(parseOtlpJson({ resourceSpans: [] }), []);
  assert.deepEqual(parseOtlpJson({ resourceSpans: [{}] }), []);
  assert.throws(() => parseOtlpJson(null), /not an object/);
  assert.throws(() => parseOtlpJson({ resourceSpans: [{ scopeSpans: [{ spans: [{ traceId: 'x', spanId: 'y' }] }] }] }), /traceId/);
});

test('OTLP JSON: times are unsigned 64-bit integers or refused (never published as sent)', () => {
  const wrap = (fields) => ({ resourceSpans: [{ scopeSpans: [{ spans: [{ traceId: '0'.repeat(32), spanId: '1'.repeat(16), ...fields }] }] }] });
  const [ok] = parseOtlpJson(wrap({ startTimeUnixNano: '01700000000000000000', endTimeUnixNano: 1700000000000000 }));
  assert.equal(ok.startUnixNano, '1700000000000000000');
  assert.equal(ok.endUnixNano, '1700000000000000');
  const [unset] = parseOtlpJson(wrap({}));
  assert.deepEqual([unset.startUnixNano, unset.endUnixNano], ['0', '0']);
  for (const bad of ['SECRET PROMPT TEXT', '-1', '1.5', '18446744073709551616', '', -1, 1.5, 2 ** 60, true, {}]) {
    assert.throws(() => parseOtlpJson(wrap({ startTimeUnixNano: bad })), /startTimeUnixNano is not an unsigned 64-bit integer/, String(bad));
    assert.throws(() => parseOtlpJson(wrap({ endTimeUnixNano: bad })), /endTimeUnixNano/);
    assert.throws(() => parseOtlpJson(wrap({ events: [{ name: 'e', timeUnixNano: bad }] })), /event 0 timeUnixNano/);
  }
});
