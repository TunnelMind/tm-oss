#!/usr/bin/env node
// tm-otel-exporter: run the OTLP receiver. The agent needs one env var:
//   OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
// The operator configures this process once (issuer key + log token).

import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createOtlpServer } from './server.js';
import { loadReceiptKey } from './receipt.js';
import type { ExporterConfig } from './exporter.js';

export interface CliConfig {
  config: ExporterConfig;
  host: string;
  port: number;
  maxBodyBytes?: number;
  allowedHosts?: string[];
}

const truthy = (v: string | undefined): boolean => v === '1' || v?.toLowerCase() === 'true';

export function parseListen(v: string | undefined): { host: string; port: number } {
  if (v === undefined || v === '') return { host: '127.0.0.1', port: 4318 };
  if (/^\d+$/.test(v)) return { host: '127.0.0.1', port: Number(v) };
  const m = /^(\[[^\]]*\]|[^:]*):(\d+)$/.exec(v);
  if (!m) throw new Error(`TM_OTEL_LISTEN must be [host:]port, got ${JSON.stringify(v)}`);
  const port = Number(m[2]);
  if (port > 65535) throw new Error(`TM_OTEL_LISTEN port out of range: ${port}`);
  return { host: (m[1] as string).replace(/^\[|\]$/g, ''), port };
}

/** Strict base64 for TM_OTEL_CONTENT_SECRET_FILE: Buffer.from(…, 'base64')
 *  skips characters outside the alphabet, so a 44-character passphrase would
 *  pass a length check. Only canonical, padded base64 of at least 32 bytes. */
export function decodeContentSecret(text: string): Uint8Array {
  const bytes = /^[A-Za-z0-9+/]{43,}={0,2}$/.test(text) ? Buffer.from(text, 'base64') : undefined;
  if (bytes === undefined || bytes.toString('base64') !== text || bytes.length < 32) {
    throw new Error('TM_OTEL_CONTENT_SECRET_FILE must hold canonical base64 of at least 32 bytes');
  }
  return new Uint8Array(bytes);
}

export function configFromEnv(env: NodeJS.ProcessEnv = process.env): CliConfig {
  const issuer = env.TM_OTEL_ISSUER ?? '';
  const keyId = env.TM_OTEL_KEY_ID ?? '';
  if (issuer === '' || keyId === '') throw new Error('TM_OTEL_ISSUER and TM_OTEL_KEY_ID are required');
  let keyMaterial = env.TM_OTEL_SIGNING_KEY;
  if (keyMaterial === undefined && env.TM_OTEL_SIGNING_KEY_FILE !== undefined) {
    keyMaterial = readFileSync(env.TM_OTEL_SIGNING_KEY_FILE, 'utf8').trim();
  }
  if (keyMaterial === undefined || keyMaterial === '') {
    throw new Error('TM_OTEL_SIGNING_KEY (base64 PKCS#8) or TM_OTEL_SIGNING_KEY_FILE is required');
  }
  const key = loadReceiptKey(keyId, keyMaterial);
  // No default log: an append-only public log is never written to because one
  // env var (the token) happened to be set, and a staging token is never sent
  // to production by default. Posting needs both, named explicitly.
  const token = env.TM_OTEL_LOG_TOKEN !== '' ? env.TM_OTEL_LOG_TOKEN : undefined;
  const logUrl = env.TM_OTEL_LOG_URL !== '' ? env.TM_OTEL_LOG_URL : undefined;
  if ((token === undefined) !== (logUrl === undefined)) {
    throw new Error('TM_OTEL_LOG_TOKEN and TM_OTEL_LOG_URL go together: set both to post, neither to sign only');
  }
  let contentSecret: Uint8Array | undefined;
  if (env.TM_OTEL_CONTENT_SECRET_FILE !== undefined && env.TM_OTEL_CONTENT_SECRET_FILE !== '') {
    contentSecret = decodeContentSecret(readFileSync(env.TM_OTEL_CONTENT_SECRET_FILE, 'utf8').trim());
  }
  const allowedHosts = (env.TM_OTEL_ALLOWED_HOSTS ?? '').split(',').map((h) => h.trim().toLowerCase()).filter((h) => h !== '');
  for (const h of allowedHosts) {
    if (!/^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)$/.test(h)) throw new Error(`TM_OTEL_ALLOWED_HOSTS: not a host name: ${JSON.stringify(h)}`);
  }
  const { host, port } = parseListen(env.TM_OTEL_LISTEN);
  const maxBody = env.TM_OTEL_MAX_BODY_BYTES !== undefined ? Number(env.TM_OTEL_MAX_BODY_BYTES) : undefined;
  if (maxBody !== undefined && (!Number.isSafeInteger(maxBody) || maxBody <= 0)) {
    throw new Error('TM_OTEL_MAX_BODY_BYTES must be a positive integer');
  }
  return {
    host,
    port,
    ...(maxBody !== undefined ? { maxBodyBytes: maxBody } : {}),
    ...(allowedHosts.length > 0 ? { allowedHosts } : {}),
    config: {
      key,
      issuer,
      ...(env.TM_OTEL_LENS !== undefined ? { lens: env.TM_OTEL_LENS } : {}),
      ...(env.TM_OTEL_NODE_ID !== undefined ? { nodeId: env.TM_OTEL_NODE_ID } : {}),
      ...(env.TM_OTEL_ENDPOINT !== undefined ? { endpoint: env.TM_OTEL_ENDPOINT } : {}),
      includeContent: truthy(env.TM_OTEL_INCLUDE_CONTENT),
      ...(contentSecret !== undefined ? { contentSecret } : {}),
      ...(token !== undefined && logUrl !== undefined ? { log: { url: logUrl, token } } : {}),
    },
  };
}

export function main(): void {
  let cfg: CliConfig;
  try {
    cfg = configFromEnv();
  } catch (e) {
    console.error(`[otel-exporter] ${(e as Error).message}`);
    process.exit(1);
  }
  const server = createOtlpServer({
    config: cfg.config,
    ...(cfg.maxBodyBytes !== undefined ? { maxBodyBytes: cfg.maxBodyBytes } : {}),
    ...(cfg.allowedHosts !== undefined ? { allowedHosts: cfg.allowedHosts } : {}),
  });
  server.listen(cfg.port, cfg.host, () => {
    const endpoint = `http://${cfg.host}:${cfg.port}`;
    console.log(`[otel-exporter] listening on ${endpoint}/v1/traces`);
    console.log(`[otel-exporter] agent env: OTEL_EXPORTER_OTLP_ENDPOINT=${endpoint}`);
    console.log(`[otel-exporter] issuer=${cfg.config.issuer} key=${cfg.config.key.keyId} lens=${cfg.config.lens ?? 'otel'}`);
    console.log(`[otel-exporter] content secret: ${cfg.config.contentSecret !== undefined
      ? 'TM_OTEL_CONTENT_SECRET_FILE'
      : 'derived from the signing key (keep the retired key to open old spans; see README)'}`);
    console.log(cfg.config.log
      ? `[otel-exporter] log=${cfg.config.log.url} (content ${cfg.config.includeContent ? 'INCLUDED' : 'hashed only'})`
      : '[otel-exporter] log not configured: signing only (set TM_OTEL_LOG_URL and TM_OTEL_LOG_TOKEN to post)');
    if (cfg.host !== '127.0.0.1' && cfg.host !== 'localhost' && cfg.host !== '::1') {
      console.warn('[otel-exporter] WARNING: listening beyond loopback; put this behind authentication before exposing it');
    }
  });
  const stop = (): void => { server.close(() => process.exit(0)); };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) main();