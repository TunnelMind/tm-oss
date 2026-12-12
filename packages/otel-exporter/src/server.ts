// OTLP/HTTP receiver: point an agent's OTEL_EXPORTER_OTLP_ENDPOINT at this
// process and its GenAI agent/tool spans become receipts. One request = one
// synchronous export before the OTLP response, so a 5xx tells the SDK to
// retry (the receipt id is deterministic per span, so a retry re-sends the
// same bytes and the log answers it from its store).

import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { ExporterConfig, ExportResult } from './exporter.js';
import { exportSpans } from './exporter.js';
import { parseOtlpJson } from './otlp.js';
import { parseOtlpProtobuf } from './otlp-proto.js';

export interface OtlpServerOptions {
  config: ExporterConfig;
  maxBodyBytes?: number;
  logger?: (line: string) => void;
}

const DEFAULT_MAX_BODY = 4 * 1024 * 1024;

type BodyError = Error & { statusCode?: number };
const bad = (status: number, message: string): BodyError => Object.assign(new Error(message), { statusCode: status });

async function readBody(req: IncomingMessage, max: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let length = 0;
  let tooLarge = false;
  for await (const chunk of req) {
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    length += b.length;
    if (length > max) tooLarge = true;
    else if (!tooLarge) chunks.push(b);
  }
  if (tooLarge) throw bad(413, `request body over ${max} bytes`);
  return Buffer.concat(chunks);
}

function send(res: ServerResponse, status: number, body: string, type: string): void {
  res.writeHead(status, { 'content-type': type, 'content-length': Buffer.byteLength(body), connection: 'close' });
  res.end(body);
}

function logResult(log: (line: string) => void, result: ExportResult): void {
  for (const r of result.receipts) {
    const where = r.url ?? '(no log configured)';
    log(`[otel-exporter] ${r.status} trace=${r.traceId} span=${r.spanId} op=${r.operation} receipt=${r.receiptId} entry=${r.entryId} ${where}`);
    log(`[otel-exporter] verify: ${r.verifyUrl}`);
    if (r.status === 'signed') log(`[otel-exporter] receipt: ${JSON.stringify(r.receipt)}`);
  }
}

export function createOtlpServer(opts: OtlpServerOptions): http.Server {
  const log = opts.logger ?? ((line: string) => console.log(line));
  const max = opts.maxBodyBytes ?? DEFAULT_MAX_BODY;
  return http.createServer((req, res) => {
    void (async () => {
      const path = new URL(req.url ?? '/', 'http://localhost').pathname;
      if (req.method === 'GET' && path === '/health') return send(res, 200, '{"ok":true}\n', 'application/json');
      if (path !== '/v1/traces') return send(res, 404, '{"ok":false,"error":"not found"}\n', 'application/json');
      if (req.method !== 'POST') return send(res, 405, '{"ok":false,"error":"method not allowed"}\n', 'application/json');
      const type = (req.headers['content-type'] ?? '').split(';', 1)[0]?.trim().toLowerCase();
      if (type !== 'application/json' && type !== 'application/x-protobuf') {
        return send(res, 415, '{"ok":false,"error":"content-type must be application/json or application/x-protobuf"}\n', 'application/json');
      }
      let spans;
      try {
        const body = await readBody(req, max);
        spans = type === 'application/json' ? parseOtlpJson(JSON.parse(body.toString('utf8'))) : parseOtlpProtobuf(body);
      } catch (e) {
        const status = (e as BodyError).statusCode ?? 400;
        return send(res, status, `${JSON.stringify({ ok: false, error: (e as Error).message })}\n`, 'application/json');
      }
      try {
        const result = await exportSpans(spans, opts.config);
        logResult(log, result);
        // ExportTraceServiceResponse: empty JSON object / empty protobuf message.
        if (type === 'application/json') return send(res, 200, '{}\n', 'application/json');
        res.writeHead(200, { 'content-type': 'application/x-protobuf', 'content-length': 0, connection: 'close' });
        return res.end();
      } catch (e) {
        return send(res, 500, `${JSON.stringify({ ok: false, error: (e as Error).message })}\n`, 'application/json');
      }
    })().catch((e) => send(res, 500, `${JSON.stringify({ ok: false, error: (e as Error).message })}\n`, 'application/json'));
  });
}