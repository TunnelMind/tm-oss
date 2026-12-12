// The exporter: normalized spans -> Receipt v1 + COSE statement -> log.
// One span = one receipt. Non-GenAI spans are counted and ignored.

import { createHash } from 'node:crypto';
import type { JsonValue, OtlpSpan } from './otlp.js';
import { canonicalizeBytes } from './jcs.js';
import { classifySpan, deriveContentSecret, spanPayload, type SpanOperation } from './span.js';
import { uuidv7, wrapSpanPayload, type ReceiptKey } from './receipt.js';
import { postStatement, type LogConfig, type LogPostResult } from './log.js';

/** The public verifier's documentation. There is no hosted receipt viewer yet. */
export const PUBLIC_VERIFIER_URL = 'https://tunnelmind.ai/standards/receipt-format/v1';

export interface ExporterConfig {
  key: ReceiptKey;
  /** The issuer URI the log's key registration binds to this key. */
  issuer: string;
  /** Receipt source.lens. Default "otel". */
  lens?: string;
  /** Receipt source.node_id. Default: the span's service.name, else "unknown". */
  nodeId?: string;
  /** Receipt source.endpoint. Default "otlp/v1/traces". */
  endpoint?: string;
  /** Publish raw span content (prompt/response, tool args/results) in the receipt. Default false. */
  includeContent?: boolean;
  /** Operator secret (>= 32 bytes) for the per-span content salt. Default:
   *  derived from the signing key (deriveContentSecret). */
  contentSecret?: Uint8Array;
  /** Omit to sign without posting (the server prints the receipts instead). */
  log?: LogConfig;
}

export interface ReceiptResult {
  traceId: string;
  spanId: string;
  operation: SpanOperation;
  receiptId: string;
  entryId: string;
  status: 'logged' | 'pending' | 'signed';
  receipt: Record<string, JsonValue>;
  /** The public log entry, when the log accepted it (or it is pending). */
  url?: string;
  /** Where to verify it: the public verifier (no hosted viewer route exists). */
  verifyUrl: string;
}

export interface ExportResult {
  received: number;
  exported: number;
  ignored: number;
  receipts: ReceiptResult[];
}

/** The receipt time is the span's own claimed end time (else its start
 *  time). Never the wall clock: the receipt id and bytes must be the same on
 *  every retry of the same span. A span with neither time is ignored. Only
 *  the log's inclusion time is witnessed; this one is the agent's claim. */
function spanDate(span: OtlpSpan): Date | null {
  for (const t of [span.endUnixNano, span.startUnixNano]) {
    const ns = BigInt(t); // canonical decimal, checked by the parsers
    if (ns > 0n) return new Date(Number(ns / 1_000_000n));
  }
  return null;
}

/** Deterministic per (trace, span, content): a retried OTLP batch re-sends the
 *  same receipt bytes, and the log answers a resend from its store instead of
 *  appending a second leaf. */
function receiptIdFor(span: OtlpSpan, payload: Record<string, JsonValue>, now: Date): string {
  const seed = createHash('sha256')
    .update('otel-exporter/receipt-id/v1\0')
    .update(span.traceId)
    .update('\0')
    .update(span.spanId)
    .update('\0')
    .update(canonicalizeBytes(payload))
    .digest();
  return uuidv7(now.getTime(), new Uint8Array(seed.subarray(0, 10)));
}

export async function exportSpans(spans: OtlpSpan[], config: ExporterConfig): Promise<ExportResult> {
  const contentSecret = config.contentSecret ?? deriveContentSecret(config.key);
  const out: ExportResult = { received: spans.length, exported: 0, ignored: 0, receipts: [] };
  for (const span of spans) {
    const c = classifySpan(span);
    const at = c ? spanDate(span) : null;
    if (!c || at === null) { out.ignored++; continue; }
    const payload = spanPayload(c, config.includeContent === true, contentSecret);
    const serviceName = span.resource['service.name'];
    const nodeId = config.nodeId ?? (typeof serviceName === 'string' && serviceName !== '' ? serviceName : 'unknown');
    const wrapped = wrapSpanPayload(payload, {
      key: config.key,
      issuer: config.issuer,
      subject: `trace:${span.traceId}`,
      lens: config.lens ?? 'otel',
      nodeId,
      ...(config.endpoint !== undefined ? { endpoint: config.endpoint } : {}),
      now: at,
      receiptId: receiptIdFor(span, payload, at),
    });
    let posted: LogPostResult | undefined;
    if (config.log) posted = await postStatement(wrapped.statement, wrapped.entryId, config.log);
    out.exported++;
    out.receipts.push({
      traceId: span.traceId,
      spanId: span.spanId,
      operation: c.operation,
      receiptId: wrapped.receipt.receipt_id as string,
      entryId: wrapped.entryId,
      status: posted?.status ?? 'signed',
      receipt: wrapped.receipt,
      ...(posted ? { url: posted.url } : {}),
      verifyUrl: PUBLIC_VERIFIER_URL,
    });
  }
  return out;
}