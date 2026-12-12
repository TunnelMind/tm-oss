// OTLP/HTTP JSON (ExportTraceServiceRequest) -> the one span shape the
// exporter uses. Protobuf decodes into this same shape (otlp-proto.ts), so
// the rest of the package has one input.
//
// Only what a span receipt needs is kept, but every attribute/event/link is
// decoded: the content hash commits to all of it, and an operator who opts
// into content publishes exactly this object.

export type { JsonValue } from './jcs.js';
import type { JsonValue } from './jcs.js';

export interface SpanEvent {
  timeUnixNano: string;
  name: string;
  attributes: Record<string, JsonValue>;
}

export interface SpanLink {
  traceId: string;
  spanId: string;
  attributes: Record<string, JsonValue>;
}

export interface OtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId: string | null;
  name: string;
  /** OTLP SpanKind: 0 unspecified, 1 internal, 2 server, 3 client, 4 producer, 5 consumer. */
  kind: number;
  startUnixNano: string;
  endUnixNano: string;
  attributes: Record<string, JsonValue>;
  events: SpanEvent[];
  links: SpanLink[];
  /** OTLP StatusCode: 0 unset, 1 ok, 2 error. */
  status: { code: number; message?: string };
  resource: Record<string, JsonValue>;
  scope: { name?: string; version?: string; attributes?: Record<string, JsonValue> };
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => v !== null && typeof v === 'object' && !Array.isArray(v);
const obj = (v: unknown, what: string): Obj => {
  if (!isObj(v)) throw new Error(`otlp: ${what} is not an object`);
  return v;
};
function arr(v: unknown): unknown[] {
  if (v === undefined) return [];
  if (!Array.isArray(v)) throw new Error('otlp: expected an array');
  return v;
}
const str = (v: unknown, fallback = ''): string => (typeof v === 'string' ? v : fallback);

const U64_MAX = (1n << 64n) - 1n;
/** OTLP fixed64 time as a canonical decimal string. Absent = "0" (unset, as in
 *  OTLP). Anything else that is not an unsigned 64-bit integer (a JSON string of
 *  digits or a safe-integer number) is refused, never published as sent. */
export function unixNano(v: unknown, what: string): string {
  if (v === undefined || v === null) return '0';
  if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) return String(v);
  if (typeof v === 'string' && /^\d{1,20}$/.test(v)) {
    const n = BigInt(v);
    if (n <= U64_MAX) return n.toString();
  }
  throw new Error(`otlp: ${what} is not an unsigned 64-bit integer`);
}

function attrs(v: unknown, what: string): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = Object.create(null) as Record<string, JsonValue>;
  for (const item of arr(v)) {
    const kv = obj(item, `${what} attribute`);
    if (typeof kv.key !== 'string') throw new Error(`otlp: ${what} attribute has no key`);
    out[kv.key] = anyValue(kv.value, `${what} attribute ${kv.key}`);
  }
  return out;
}

function anyValue(v: unknown, what: string): JsonValue {
  if (v === undefined || v === null) return null;
  const o = obj(v, what);
  if (typeof o.stringValue === 'string') return o.stringValue;
  if (typeof o.boolValue === 'boolean') return o.boolValue;
  if (typeof o.intValue === 'string' || typeof o.intValue === 'number') {
    const n = Number(o.intValue);
    if (!Number.isFinite(n)) throw new Error(`otlp: ${what} intValue is not a number`);
    return Number.isSafeInteger(n) ? n : String(o.intValue);
  }
  if (typeof o.doubleValue === 'number') {
    if (!Number.isFinite(o.doubleValue)) throw new Error(`otlp: ${what} doubleValue is not finite`);
    return o.doubleValue;
  }
  if (o.arrayValue !== undefined) return arr(obj(o.arrayValue, what).values).map((x, i) => anyValue(x, `${what}[${i}]`));
  if (o.kvlistValue !== undefined) {
    const out: Record<string, JsonValue> = Object.create(null) as Record<string, JsonValue>;
    for (const item of arr(obj(o.kvlistValue, what).values)) {
      const kv = obj(item, `${what} kvlist entry`);
      if (typeof kv.key !== 'string') throw new Error(`otlp: ${what} kvlist entry has no key`);
      out[kv.key] = anyValue(kv.value, `${what}.${kv.key}`);
    }
    return out;
  }
  if (typeof o.bytesValue === 'string') return o.bytesValue; // already base64 in OTLP JSON
  return null;
}

const KINDS: Record<string, number> = {
  SPAN_KIND_UNSPECIFIED: 0, SPAN_KIND_INTERNAL: 1, SPAN_KIND_SERVER: 2,
  SPAN_KIND_CLIENT: 3, SPAN_KIND_PRODUCER: 4, SPAN_KIND_CONSUMER: 5,
};
const STATUS: Record<string, number> = { STATUS_CODE_UNSET: 0, STATUS_CODE_OK: 1, STATUS_CODE_ERROR: 2 };
const enumNumber = (v: unknown, names: Record<string, number>, max: number, what: string): number => {
  if (typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= max) return v;
  if (typeof v === 'string' && names[v] !== undefined) return names[v];
  if (v === undefined) return 0;
  throw new Error(`otlp: ${what} is not a known enum value`);
};

function span(v: unknown, resource: Record<string, JsonValue>, scope: { name?: string; version?: string; attributes?: Record<string, JsonValue> }): OtlpSpan {
  const s = obj(v, 'span');
  const traceId = str(s.traceId);
  const spanId = str(s.spanId);
  if (!/^[0-9a-f]{32}$/.test(traceId)) throw new Error(`otlp: span traceId is not 32 lowercase hex chars: ${traceId}`);
  if (!/^[0-9a-f]{16}$/.test(spanId)) throw new Error(`otlp: span spanId is not 16 lowercase hex chars: ${spanId}`);
  const parent = str(s.parentSpanId);
  if (parent !== '' && !/^[0-9a-f]{16}$/.test(parent)) throw new Error('otlp: span parentSpanId is not 16 lowercase hex chars');
  const st = isObj(s.status) ? s.status : {};
  const status: { code: number; message?: string } = { code: enumNumber(st.code, STATUS, 2, 'status.code') };
  if (typeof st.message === 'string' && st.message !== '') status.message = st.message;
  return {
    traceId,
    spanId,
    parentSpanId: parent === '' ? null : parent,
    name: str(s.name),
    kind: enumNumber(s.kind, KINDS, 5, 'span.kind'),
    startUnixNano: unixNano(s.startTimeUnixNano, `span ${spanId} startTimeUnixNano`),
    endUnixNano: unixNano(s.endTimeUnixNano, `span ${spanId} endTimeUnixNano`),
    attributes: attrs(s.attributes, `span ${spanId}`),
    events: arr(s.events).map((e, i) => {
      const ev = obj(e, `span ${spanId} event ${i}`);
      return { timeUnixNano: unixNano(ev.timeUnixNano, `span ${spanId} event ${i} timeUnixNano`), name: str(ev.name), attributes: attrs(ev.attributes, `span ${spanId} event ${i}`) };
    }),
    links: arr(s.links).map((l, i) => {
      const li = obj(l, `span ${spanId} link ${i}`);
      return { traceId: str(li.traceId), spanId: str(li.spanId), attributes: attrs(li.attributes, `span ${spanId} link ${i}`) };
    }),
    status,
    resource,
    scope,
  };
}

/** Parse one ExportTraceServiceRequest (OTLP/HTTP JSON). */
export function parseOtlpJson(body: unknown): OtlpSpan[] {
  const root = obj(body, 'request');
  const out: OtlpSpan[] = [];
  for (const rs of arr(root.resourceSpans)) {
    const r = obj(rs, 'resourceSpans entry');
    const resource = attrs(isObj(r.resource) ? r.resource.attributes : undefined, 'resource');
    for (const ss of arr(r.scopeSpans)) {
      const s = obj(ss, 'scopeSpans entry');
      const rawScope = isObj(s.scope) ? s.scope : {};
      const scope: { name?: string; version?: string; attributes?: Record<string, JsonValue> } = {};
      if (typeof rawScope.name === 'string') scope.name = rawScope.name;
      if (typeof rawScope.version === 'string') scope.version = rawScope.version;
      const scopeAttrs = attrs(rawScope.attributes, 'scope');
      if (Object.keys(scopeAttrs).length > 0) scope.attributes = scopeAttrs;
      for (const sp of arr(s.spans)) out.push(span(sp, resource, scope));
    }
  }
  return out;
}
