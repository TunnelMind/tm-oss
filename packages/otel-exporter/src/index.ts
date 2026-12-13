// @tunnelmindai/otel-exporter — GenAI agent/tool spans in, signed receipts out.

export { parseOtlpJson, unixNano } from './otlp.js';
export type { JsonValue, OtlpSpan, SpanEvent, SpanLink } from './otlp.js';
export { parseOtlpProtobuf } from './otlp-proto.js';
export { classifySpan, spanContent, spanPayload, contentCommitment, deriveContentSecret, spanSalt } from './span.js';
export type { ContentMode } from './span.js';
export type { ClassifiedSpan, SpanOperation, SpanContent } from './span.js';
export { loadReceiptKey, uuidv7, wrapSpanPayload } from './receipt.js';
export type { ReceiptKey, ReceiptOptions, WrappedReceipt } from './receipt.js';
export { postStatement, logEntriesUrl, trustedLocation, LogError } from './log.js';
export type { LogConfig, LogPostResult } from './log.js';
export { exportSpans, PUBLIC_VERIFIER_URL } from './exporter.js';
export type { ExporterConfig, ReceiptResult, ExportResult } from './exporter.js';
export { createOtlpServer, parseHostHeader, requestRefusal } from './server.js';
export type { OtlpServerOptions } from './server.js';
export { configFromEnv, decodeContentSecret, parseListen, main } from './cli.js';
export type { CliConfig } from './cli.js';