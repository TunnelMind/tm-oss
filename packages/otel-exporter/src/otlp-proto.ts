// Minimal OTLP/HTTP protobuf decoder (ExportTraceServiceRequest) -> the same
// OtlpSpan shape as the JSON parser. No protobuf runtime: the OTLP schema is
// small and fixed, and an agent's default OTLP/HTTP exporter usually sends
// application/x-protobuf, so the one-env-var path must accept it.
//
// ponytail: decode-only, unknown fields skipped, no metrics/logs messages.
// Ceiling: if OTLP adds fields to spans/attributes they are not committed
// until this file learns them. Upgrade path: replace with
// @opentelemetry/otlp-transformer if the hand-rolled schema ever drifts.

import type { JsonValue, OtlpSpan, SpanEvent, SpanLink } from './otlp.js';

interface Field { n: number; wire: number; v: bigint | Uint8Array }

const MAX_DEPTH = 16;
const td = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function fields(buf: Uint8Array, depth = 0): Field[] {
  if (depth > MAX_DEPTH) throw new Error('otlp-proto: message nested too deep');
  const out: Field[] = [];
  let i = 0;
  const need = (n: number): void => { if (n > buf.length - i) throw new Error('otlp-proto: truncated message'); };
  const varint = (): bigint => {
    let v = 0n;
    for (let shift = 0n, count = 0; ; shift += 7n, count++) {
      need(1);
      const b = buf[i++] as number;
      if (count === 9 && b > 1) throw new Error('otlp-proto: varint overflows 64 bits');
      v |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return v;
      if (count === 9) throw new Error('otlp-proto: varint too long');
    }
  };
  while (i < buf.length) {
    const tag = varint();
    const n = Number(tag >> 3n);
    const wire = Number(tag & 7n);
    if (n === 0) throw new Error('otlp-proto: field number 0');
    if (wire === 0) out.push({ n, wire, v: varint() });
    else if (wire === 1) { need(8); out.push({ n, wire, v: buf.slice(i, i + 8) }); i += 8; }
    else if (wire === 2) {
      const len = Number(varint());
      if (!Number.isSafeInteger(len) || len > buf.length - i) throw new Error('otlp-proto: bad length');
      out.push({ n, wire, v: buf.slice(i, i + len) });
      i += len;
    } else if (wire === 5) { need(4); out.push({ n, wire, v: buf.slice(i, i + 4) }); i += 4; }
    else throw new Error(`otlp-proto: unsupported wire type ${wire}`);
  }
  return out;
}

const sub = (f: Field, depth: number): Field[] => {
  if (f.wire !== 2) throw new Error(`otlp-proto: field ${f.n} is not length-delimited`);
  return fields(f.v as Uint8Array, depth + 1);
};
const all = (fs: Field[], n: number): Field[] => fs.filter((f) => f.n === n);
const one = (fs: Field[], n: number): Field | undefined => fs.find((f) => f.n === n);
const text = (f: Field | undefined): string => (f && f.wire === 2 ? td.decode(f.v as Uint8Array) : '');
const bytes = (f: Field | undefined): Uint8Array => (f && f.wire === 2 ? f.v as Uint8Array : new Uint8Array(0));
const int = (f: Field | undefined): bigint => (f && f.wire === 0 ? f.v as bigint : 0n);
const fixed64 = (f: Field | undefined): string => {
  if (!f || f.wire !== 1) return '0';
  const b = f.v as Uint8Array;
  return new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, true).toString();
};

function signed64(v: bigint): bigint {
  return v >= 1n << 63n ? v - (1n << 64n) : v;
}

function anyValue(f: Field, depth: number): JsonValue {
  const fs = sub(f, depth);
  const s = one(fs, 1);
  if (s) return text(s);
  const b = one(fs, 2);
  if (b) return int(b) !== 0n;
  const i = one(fs, 3);
  if (i) {
    const n = signed64(int(i));
    return n >= BigInt(Number.MIN_SAFE_INTEGER) && n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n.toString();
  }
  const d = one(fs, 4);
  if (d) {
    if (d.wire !== 1) throw new Error('otlp-proto: double is not fixed64');
    const b = d.v as Uint8Array;
    const v = new DataView(b.buffer, b.byteOffset, 8).getFloat64(0, true);
    if (!Number.isFinite(v)) throw new Error('otlp-proto: non-finite double');
    return v;
  }
  const a = one(fs, 5);
  if (a) return all(sub(a, depth), 1).map((x) => anyValue(x, depth + 1));
  const kv = one(fs, 6);
  if (kv) {
    const out: Record<string, JsonValue> = Object.create(null) as Record<string, JsonValue>;
    for (const entry of all(sub(kv, depth), 1)) {
      const e = sub(entry, depth + 1);
      const k = text(one(e, 1));
      if (k === '') throw new Error('otlp-proto: kvlist entry has no key');
      const v = one(e, 2);
      out[k] = v ? anyValue(v, depth + 2) : null;
    }
    return out;
  }
  const raw = one(fs, 7);
  if (raw) return Buffer.from(bytes(raw)).toString('base64');
  return null;
}

function attrs(fs: Field[], n: number, depth: number): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = Object.create(null) as Record<string, JsonValue>;
  for (const kv of all(fs, n)) {
    const e = sub(kv, depth);
    const k = text(one(e, 1));
    if (k === '') throw new Error('otlp-proto: attribute has no key');
    const v = one(e, 2);
    out[k] = v ? anyValue(v, depth + 1) : null;
  }
  return out;
}

function hex(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}

function span(f: Field, resource: Record<string, JsonValue>, scope: { name?: string; version?: string; attributes?: Record<string, JsonValue> }, depth: number): OtlpSpan {
  const fs = sub(f, depth);
  const traceId = hex(bytes(one(fs, 1)));
  const spanId = hex(bytes(one(fs, 2)));
  const parent = hex(bytes(one(fs, 4)));
  if (!/^[0-9a-f]{32}$/.test(traceId)) throw new Error('otlp-proto: trace_id is not 16 bytes');
  if (!/^[0-9a-f]{16}$/.test(spanId)) throw new Error('otlp-proto: span_id is not 8 bytes');
  if (parent !== '' && !/^[0-9a-f]{16}$/.test(parent)) throw new Error('otlp-proto: parent_span_id is not 8 bytes');
  const kind = Number(int(one(fs, 6)));
  if (kind > 5) throw new Error(`otlp-proto: unknown span kind ${kind}`);
  const events: SpanEvent[] = all(fs, 11).map((ef) => {
    const e = sub(ef, depth + 1);
    return { timeUnixNano: fixed64(one(e, 1)), name: text(one(e, 2)), attributes: attrs(e, 3, depth + 1) };
  });
  const links: SpanLink[] = all(fs, 13).map((lf) => {
    const l = sub(lf, depth + 1);
    return { traceId: hex(bytes(one(l, 1))), spanId: hex(bytes(one(l, 2))), attributes: attrs(l, 4, depth + 1) };
  });
  const st = one(fs, 15);
  const status: { code: number; message?: string } = { code: 0 };
  if (st) {
    const s = sub(st, depth + 1);
    // OTLP reserves Status field 1 (deprecated_code): message = 2, code = 3.
    const code = Number(int(one(s, 3)));
    if (code > 2) throw new Error(`otlp-proto: unknown status code ${code}`);
    status.code = code;
    const message = text(one(s, 2));
    if (message !== '') status.message = message;
  }
  return {
    traceId,
    spanId,
    parentSpanId: parent === '' ? null : parent,
    name: text(one(fs, 5)),
    kind,
    startUnixNano: fixed64(one(fs, 7)),
    endUnixNano: fixed64(one(fs, 8)),
    attributes: attrs(fs, 9, depth),
    events,
    links,
    status,
    resource,
    scope,
  };
}

/** Parse one ExportTraceServiceRequest (OTLP/HTTP protobuf). */
export function parseOtlpProtobuf(body: Uint8Array): OtlpSpan[] {
  const out: OtlpSpan[] = [];
  for (const rf of all(fields(body), 1)) {
    const r = sub(rf, 0);
    const resourceField = one(r, 1);
    const resource = resourceField ? attrs(sub(resourceField, 1), 1, 1) : {};
    for (const sf of all(r, 2)) {
      const s = sub(sf, 1);
      const scopeField = one(s, 1);
      const scope: { name?: string; version?: string; attributes?: Record<string, JsonValue> } = {};
      if (scopeField) {
        const sc = sub(scopeField, 2);
        const name = text(one(sc, 1));
        const version = text(one(sc, 2));
        if (name !== '') scope.name = name;
        if (version !== '') scope.version = version;
        const scopeAttrs = attrs(sc, 3, 2);
        if (Object.keys(scopeAttrs).length > 0) scope.attributes = scopeAttrs;
      }
      for (const sp of all(s, 2)) out.push(span(sp, resource, scope, 2));
    }
  }
  return out;
}