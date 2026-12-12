import { test } from 'node:test';
import assert from 'node:assert/strict';
import { contentCommitment, parseOtlpJson, parseOtlpProtobuf, spanContent } from '../dist/index.js';

const SALT = new Uint8Array(32).fill(7);
const contentHash = (c) => contentCommitment(c, SALT);
import { encodeOtlp, loadFixture } from './helpers.mjs';

const plain = (v) => JSON.parse(JSON.stringify(v));

test('OTLP protobuf: the fixture decodes to the same spans as the JSON form', () => {
  const json = parseOtlpJson(loadFixture());
  const proto = parseOtlpProtobuf(encodeOtlp(json));
  assert.deepEqual(plain(proto), plain(json));
  // Same logical span, same content commitment, whichever wire carried it.
  assert.deepEqual(proto.map((s) => contentHash(spanContent(s))), json.map((s) => contentHash(spanContent(s))));
});

test('OTLP protobuf: a hand-assembled ExportTraceServiceRequest (field numbers anchored)', () => {
  // ExportTraceServiceRequest.resource_spans=1 -> ResourceSpans.scope_spans=2
  // -> ScopeSpans.spans=2 -> Span{trace_id=1, span_id=2, name=5,
  // start_time_unix_nano=7 (fixed64), end_time_unix_nano=8 (fixed64)}.
  // Status: message = 2, code = 3 (field 1 is the reserved deprecated code).
  const status = [0x12, 0x04, 0x62, 0x6f, 0x6f, 0x6d, 0x18, 0x02];
  const span = [
    0x0a, 0x10, ...Array(16).fill(0xab),
    0x12, 0x08, ...Array(8).fill(0xcd),
    0x2a, 0x01, 0x78,
    0x39, 1, 0, 0, 0, 0, 0, 0, 0,
    0x41, 2, 0, 0, 0, 0, 0, 0, 0,
    0x7a, status.length, ...status,
  ];
  const scopeSpans = [0x12, span.length, ...span];
  const resourceSpans = [0x12, scopeSpans.length, ...scopeSpans];
  const request = Uint8Array.from([0x0a, resourceSpans.length, ...resourceSpans]);
  const [s] = parseOtlpProtobuf(request);
  assert.equal(s.traceId, 'ab'.repeat(16));
  assert.equal(s.spanId, 'cd'.repeat(8));
  assert.equal(s.name, 'x');
  assert.equal(s.startUnixNano, '1');
  assert.equal(s.endUnixNano, '2');
  assert.deepEqual(plain(s.status), { code: 2, message: 'boom' });
  assert.deepEqual(plain(s.attributes), {});
});

test('OTLP protobuf: truncated and unknown-wire input is refused', () => {
  assert.throws(() => parseOtlpProtobuf(Uint8Array.from([0x0a, 0x05, 0x01])), /truncated|bad length/);
  assert.throws(() => parseOtlpProtobuf(Uint8Array.from([0x0b])), /wire type/);
});