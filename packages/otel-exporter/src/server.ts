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
  /** Extra Host names (no port) this receiver answers to besides the loopback
   *  names and the address it is bound to, e.g. a name used behind a proxy. */
  allowedHosts?: string[];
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

const LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

/** Split a Host header into a lowercase name (IPv6 kept in brackets) and a port. */
export function parseHostHeader(value: string): { name: string; port: number } | null {
  const m = /^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::(\d{1,5}))?$/.exec(value.trim().toLowerCase());
  if (!m) return null;
  const port = m[2] === undefined ? 80 : Number(m[2]);
  return port > 65535 ? null : { name: m[1] as string, port };
}

const bracket = (address: string): string => (address.includes(':') ? `[${address.toLowerCase()}]` : address.toLowerCase());
const WILDCARD = new Set(['0.0.0.0', '[::]']);

/** DNS-rebinding guard: a browser page on a rebound name reaches this port
 *  same-origin, so the receiver answers only to a Host it knows (loopback
 *  names, its bound address, or an operator-listed name) on its own port, and
 *  never to a request that carries an Origin header (OTLP SDKs send none;
 *  browsers send one on every POST). Without this the receiver would sign
 *  attacker-chosen spans under the operator's key. */
export function requestRefusal(req: IncomingMessage, server: http.Server, allowedHosts: readonly string[]): string | null {
  if (req.headers.origin !== undefined) return 'requests with an Origin header are refused';
  const addr = server.address();
  if (addr === null || typeof addr === 'string') return 'receiver is not bound to a TCP port';
  const host = typeof req.headers.host === 'string' ? parseHostHeader(req.headers.host) : null;
  if (host === null) return 'missing or malformed Host header';
  const names = new Set([...LOOPBACK_HOSTS, ...allowedHosts.map((h) => h.toLowerCase())]);
  const bound = bracket(addr.address);
  if (!WILDCARD.has(bound)) names.add(bound);
  if (host.port !== addr.port || !names.has(host.name)) return 'Host is not this receiver';
  return null;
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
  const allowedHosts = opts.allowedHosts ?? [];
  const server = http.createServer((req, res) => {
    void (async () => {
      const refusal = requestRefusal(req, server, allowedHosts);
      if (refusal !== null) return send(res, 403, `${JSON.stringify({ ok: false, error: refusal })}\n`, 'application/json');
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
  return server;
}