// GenAI semantic-convention span selection and the receipt payload.
//
// v0 scope is agent + tool-call spans only (Josh's work order): operation
// `invoke_agent`, `create_agent` and `execute_tool`. Everything else (chat,
// embeddings, HTTP, database) is ignored, not receipted.
//
// Published payload = curated metadata + a keyed commitment to the full span
// content. Raw prompt/response text, tool arguments/results, resource
// attributes and events stay out unless the operator opts in with
// includeContent. The commitment is HMAC-SHA256 under a per-span salt that
// only the operator can compute, so a reader cannot confirm a guessed tool
// argument by hashing candidates (a plain SHA-256 of short, guessable content
// would be a permanent dictionary oracle in an append-only log). The operator
// reveals a span by publishing its `content` and `content_salt`; anyone can
// then recompute the commitment.

import { createHmac, hkdfSync } from 'node:crypto';
import type { ReceiptKey } from './receipt.js';
import { canonicalizeBytes, type JsonValue } from './jcs.js';
import type { OtlpSpan } from './otlp.js';

export type SpanOperation = 'invoke_agent' | 'create_agent' | 'execute_tool';

export interface ClassifiedSpan {
  operation: SpanOperation;
  span: OtlpSpan;
}

const attr = (span: OtlpSpan, key: string): JsonValue | undefined => span.attributes[key];
const attrString = (span: OtlpSpan, key: string): string | undefined => {
  const v = attr(span, key);
  return typeof v === 'string' && v !== '' ? v : undefined;
};
const attrNumber = (span: OtlpSpan, ...keys: string[]): number | undefined => {
  for (const key of keys) {
    const v = attr(span, key);
    if (typeof v === 'number' && Number.isSafeInteger(v)) return v;
    if (typeof v === 'string' && /^-?\d+$/.test(v)) {
      const n = Number(v);
      if (Number.isSafeInteger(n)) return n;
    }
  }
  return undefined;
};

/** Agent/tool-call spans only; null means ignore. */
export function classifySpan(span: OtlpSpan): ClassifiedSpan | null {
  const op = attrString(span, 'gen_ai.operation.name');
  if (op === 'invoke_agent' || op === 'create_agent') return { operation: op, span };
  if (op === 'execute_tool') return { operation: 'execute_tool', span };
  if (op !== undefined) return null;
  // Some instrumentations set the GenAI attributes but not the operation.
  if (attrString(span, 'gen_ai.tool.name') !== undefined) return { operation: 'execute_tool', span };
  if (attrString(span, 'gen_ai.agent.name') !== undefined || attrString(span, 'gen_ai.agent.id') !== undefined) {
    return { operation: 'invoke_agent', span };
  }
  return null;
}

/** Everything the content hash commits to. Published only with includeContent. */
export interface SpanContent {
  attributes: Record<string, JsonValue>;
  events: { time_unix_nano: string; name: string; attributes: Record<string, JsonValue> }[];
  links: { trace_id: string; span_id: string; attributes: Record<string, JsonValue> }[];
  resource: Record<string, JsonValue>;
  scope: { name?: string; version?: string; attributes?: Record<string, JsonValue> };
  status: { code: number; message?: string };
}

export function spanContent(span: OtlpSpan): SpanContent {
  return {
    attributes: span.attributes,
    events: span.events.map((e) => ({ time_unix_nano: e.timeUnixNano, name: e.name, attributes: e.attributes })),
    links: span.links.map((l) => ({ trace_id: l.traceId, span_id: l.spanId, attributes: l.attributes })),
    resource: span.resource,
    scope: span.scope,
    status: { code: span.status.code, ...(span.status.message !== undefined ? { message: span.status.message } : {}) },
  };
}

const CONTENT_SECRET_INFO = 'tm-otel-exporter/content-secret/v1';
const CONTENT_SALT_LABEL = 'tm-otel-exporter/content-salt/v1';

/** The operator's content secret when none is configured: HKDF-SHA256 over the
 *  Ed25519 signing seed with its own info label (key separation: the output
 *  is never used to sign, and it reveals nothing about the seed). Stable for
 *  the key's life, so a retried span re-sends identical bytes. */
export function deriveContentSecret(key: ReceiptKey): Uint8Array {
  const der = key.privateKey.export({ format: 'der', type: 'pkcs8' });
  const seed = der.subarray(der.length - 32);
  return new Uint8Array(hkdfSync('sha256', seed, new Uint8Array(0), CONTENT_SECRET_INFO, 32));
}

/** Which commitment a salt belongs to: `hashed` (content withheld) or
 *  `revealed` (TM_OTEL_INCLUDE_CONTENT, salt published with the content). */
export type ContentMode = 'hashed' | 'revealed';

/** Per-span salt = HMAC-SHA256(secret, label "/" mode 0 trace_id 0 span_id).
 *  Revealing one span's salt reveals neither the secret nor any other span's
 *  salt. The mode is in the label so a receiver switched to include-content
 *  is not a salt oracle: a span replayed with the same (public) trace and span
 *  ids gets the `revealed` salt, which never opens an earlier `hashed`
 *  commitment. Revealing a hashed span later is a deliberate operator act:
 *  spanSalt(secret, span, 'hashed'). */
export function spanSalt(secret: Uint8Array, span: Pick<OtlpSpan, 'traceId' | 'spanId'>, mode: ContentMode): Uint8Array {
  if (mode !== 'hashed' && mode !== 'revealed') throw new Error('span: content mode must be hashed or revealed');
  return new Uint8Array(createHmac('sha256', secret)
    .update(`${CONTENT_SALT_LABEL}/${mode}\0${span.traceId}\0${span.spanId}`).digest());
}

/** content_hmac_sha256 = HMAC-SHA256(salt, JCS(content)), 0x-hex. */
export function contentCommitment(content: SpanContent, salt: Uint8Array): string {
  return '0x' + createHmac('sha256', salt).update(canonicalizeBytes(content as unknown as JsonValue)).digest('hex');
}

const hex0x = (b: Uint8Array): string => '0x' + Buffer.from(b).toString('hex');

const KINDS = ['unspecified', 'internal', 'server', 'client', 'producer', 'consumer'] as const;
const STATUS = ['unset', 'ok', 'error'] as const;

type Obj = Record<string, JsonValue>;
const put = (o: Obj, key: string, value: JsonValue | undefined): void => {
  if (value !== undefined) o[key] = value;
};

/** The receipt payload for one classified span. `contentSecret` is the
 *  operator's (see deriveContentSecret); it never appears in the payload. */
export function spanPayload(c: ClassifiedSpan, includeContent: boolean, contentSecret: Uint8Array): Obj {
  if (contentSecret.length < 32) throw new Error('span: content secret must be at least 32 bytes');
  const { span, operation } = c;
  const content = spanContent(span);
  const salt = spanSalt(contentSecret, span, includeContent ? 'revealed' : 'hashed');
  const payload: Obj = {
    format: 'otel-genai-span/1',
    trace_id: span.traceId,
    span_id: span.spanId,
    parent_span_id: span.parentSpanId,
    name: span.name,
    kind: KINDS[span.kind] ?? 'unspecified',
    start_time_unix_nano: span.startUnixNano,
    end_time_unix_nano: span.endUnixNano,
    // The status message is content, not metadata: hashed, published only on opt-in.
    status: { code: STATUS[span.status.code] ?? 'unset' },
    operation,
    content_hmac_sha256: contentCommitment(content, salt),
  };

  const serviceName = span.resource['service.name'];
  const serviceVersion = span.resource['service.version'];
  if (typeof serviceName === 'string' || typeof serviceVersion === 'string') {
    const service: Obj = {};
    put(service, 'name', typeof serviceName === 'string' ? serviceName : undefined);
    put(service, 'version', typeof serviceVersion === 'string' ? serviceVersion : undefined);
    payload.service = service;
  }

  const provider = attrString(span, 'gen_ai.provider.name') ?? attrString(span, 'gen_ai.system');
  put(payload, 'provider', provider);

  if (operation === 'invoke_agent' || operation === 'create_agent') {
    const agent: Obj = {};
    put(agent, 'id', attrString(span, 'gen_ai.agent.id'));
    put(agent, 'name', attrString(span, 'gen_ai.agent.name'));
    if (Object.keys(agent).length > 0) payload.agent = agent;
  } else {
    const tool: Obj = {};
    put(tool, 'name', attrString(span, 'gen_ai.tool.name'));
    put(tool, 'call_id', attrString(span, 'gen_ai.tool.call.id'));
    put(tool, 'type', attrString(span, 'gen_ai.tool.type'));
    if (Object.keys(tool).length > 0) payload.tool = tool;
  }

  const requestModel = attrString(span, 'gen_ai.request.model');
  const responseModel = attrString(span, 'gen_ai.response.model');
  if (requestModel !== undefined || responseModel !== undefined) {
    const model: Obj = {};
    put(model, 'request', requestModel);
    put(model, 'response', responseModel);
    payload.model = model;
  }

  const inputTokens = attrNumber(span, 'gen_ai.usage.input_tokens', 'gen_ai.usage.prompt_tokens');
  const outputTokens = attrNumber(span, 'gen_ai.usage.output_tokens', 'gen_ai.usage.completion_tokens');
  if (inputTokens !== undefined || outputTokens !== undefined) {
    const usage: Obj = {};
    put(usage, 'input_tokens', inputTokens);
    put(usage, 'output_tokens', outputTokens);
    payload.usage = usage;
  }

  if (includeContent) {
    payload.content = content as unknown as JsonValue;
    payload.content_salt = hex0x(salt);
  }
  return payload;
}