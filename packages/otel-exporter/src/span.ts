// GenAI semantic-convention span selection and the receipt payload.
//
// v0 scope is agent + tool-call spans only (Josh's work order): operation
// `invoke_agent`, `create_agent` and `execute_tool`. Everything else (chat,
// embeddings, HTTP, database) is ignored, not receipted.
//
// Published payload = curated metadata + a hash of the full span content.
// Raw prompt/response text, tool arguments/results, resource attributes and
// events stay out unless the operator opts in with includeContent. The hash
// is over the exact object `content`, so an operator can reveal it later and
// anyone can recompute the commitment.

import { createHash } from 'node:crypto';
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

export function contentHash(content: SpanContent): string {
  return '0x' + createHash('sha256').update(canonicalizeBytes(content as unknown as JsonValue)).digest('hex');
}

const KINDS = ['unspecified', 'internal', 'server', 'client', 'producer', 'consumer'] as const;
const STATUS = ['unset', 'ok', 'error'] as const;

type Obj = Record<string, JsonValue>;
const put = (o: Obj, key: string, value: JsonValue | undefined): void => {
  if (value !== undefined) o[key] = value;
};

/** The receipt payload for one classified span. */
export function spanPayload(c: ClassifiedSpan, includeContent: boolean): Obj {
  const { span, operation } = c;
  const content = spanContent(span);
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
    content_sha256: contentHash(content),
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

  if (includeContent) payload.content = content as unknown as JsonValue;
  return payload;
}