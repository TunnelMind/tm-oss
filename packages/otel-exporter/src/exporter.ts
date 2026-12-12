// The exporter: normalized spans -> Receipt v1 + COSE statement -> log.
// One span = one receipt. Non-GenAI spans are counted and ignored.

import { createHash } from 'node:crypto';
import type { JsonValue, OtlpSpan } from './otlp.js';
import { canonicalizeBytes } from './jcs.js';
import { classifySpan, spanPayload, type SpanOperation } from './span.js';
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
  /** Omit to sign without posting (the server prints the receipts instead). */
  log?: LogConfig;
  /** Test clock. Default () => new Date(). */
  now?: () => Date;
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

function spanDate(span: OtlpSpan, fallback: Date): Date {
  try {
    const ns = BigInt(span.endUnixNano);
    if (ns > 0n) {
      const ms = Number(ns / 1_000_000n);
      if (Number.isSafeInteger(ms)) return new Date(ms);
    }
  } catch { /* fall through */ }
  return fallback;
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
  const now = config.now ?? (() => new Date());
  const out: ExportResult = { received: spans.length, exported: 0, ignored: 0, receipts: [] };
  for (const span of spans) {
    const c = classifySpan(span);
    if (!c) { out.ignored++; continue; }
    const payload = spanPayload(c, config.includeContent === true);
    const at = spanDate(span, now());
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