// Test helpers: deterministic test keys, a test profile for the real
// @tunnelmindai/receipt-verify, and a tiny OTLP protobuf encoder so the
// decoder is exercised on both wire forms. No network, no production keys.

import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const ISSUER = 'https://test.tunnelmind.invalid/agents/thermograph';
export const CTY = 'application/vnd.tunnelmind.receipt+json';
export const V1_LOG = 'tunnelmind-receipts-log-test-v1';
export const V2_LOG = 'tunnelmind-receipts-log-test-v2';
export const FEED = { feed_version: 1, updated_at: '2026-01-01T00:00:00Z', revoked_keys: [], revoked_receipts: [] };

const sha = (...parts) => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};

/** A test key from a public label; nothing here may be a real key. */
export function testKey(label) {
  const seed = sha(Buffer.from(`otel-exporter test key: ${label}`));
  const priv = createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
    format: 'der', type: 'pkcs8',
  });
  const pub = createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(12);
  return { priv, pub, b64: Buffer.from(pub).toString('base64'), sign: (m) => sign(null, m, priv) };
}

export const RECEIPT_KEY = testKey('receipt');
export const LOG_KEY = testKey('log');

export function profile() {
  return {
    name: 'otel-exporter tests',
    bundle: {
      keys: [{
        key_id: 'otel-test-receipt', algorithm: 'Ed25519', public_key: RECEIPT_KEY.b64, status: 'active',
        created_at: '2025-01-01T00:00:00Z', rotation_after: '2099-01-01T00:00:00Z', attestation_strength: 'software',
      }],
    },
    v1: {
      log_keys: { log_id: V1_LOG, keys: [{ key_id: 'otel-test-log', public_key: LOG_KEY.b64, from_tree_size: 0, until_tree_size: null, shared_with_receipts: true }] },
      proof_url: 'https://data.tunnelmind.invalid/v1/receipts/log/proof',
    },
    v2: {
      log_id: V2_LOG,
      log_keys: [{ key_id: 'otel-test-log', public_key: LOG_KEY.b64, alg: 'Ed25519' }],
      statement_keys: [{
        key_id: 'otel-test-receipt', public_key: RECEIPT_KEY.b64, alg: 'Ed25519', use: 'receipt',
        iss: ISSUER, cty: CTY, attestation_strength: 'software',
      }],
      entries_url: 'https://data.tunnelmind.invalid/v2/log/entries',
    },
  };
}

export function loadFixture() {
  return JSON.parse(readFileSync(new URL('./fixtures/thermograph-otlp.json', import.meta.url), 'utf8'));
}

/** Verify one attached statement with the real verifier, including a one-leaf
 *  inclusion proof under the test log key. Returns the verifier's result. */
export async function verifyWithTestLog(statement, receipt) {
  const { verifyStatement, canonicalizeBytes } = await import('../../receipt-verify/dist/index.js');
  const p = profile();
  const id = sha(Buffer.from(statement)).toString('hex');
  const leaf = sha(Buffer.from([0]), Buffer.from(statement));
  const body = {
    key_id: 'otel-test-log', log_id: V2_LOG, root_hash: `0x${leaf.toString('hex')}`,
    timestamp: '2026-11-28T00:00:00.000Z', tree_size: 1,
  };
  const sth = {
    ...body,
    signature: { algorithm: 'Ed25519', key_id: 'otel-test-log', public_key: LOG_KEY.b64, value: LOG_KEY.sign(Buffer.from(canonicalizeBytes(body))).toString('base64') },
  };
  // The test profile fetches inclusion from its own entries_url; the fetcher
  // serves this one statement's entry. No network.
  const fetcher = async (url) => {
    if (url !== `${p.v2.entries_url}/${id}`) return new Response('{"ok":false}', { status: 404 });
    const data = { entry_id: id, leaf_index: 0, tree_size: 1, inclusion_path: [], root_hash: body.root_hash, leaf_hash: body.root_hash, sth };
    return new Response(JSON.stringify({ ok: true, data }), { status: 200 });
  };
  return verifyStatement(new Uint8Array(statement), {
    testProfile: p, revocations: FEED, fetcher, ...(receipt !== undefined ? { receipt } : {}),
  });
}

// ── Tiny protobuf encoder for the OTLP fixture (tests only) ──────────────────

function varint(n) {
  let v = BigInt(n);
  if (v < 0) v += 1n << 64n;
  const out = [];
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return out;
}
const tag = (n, wire) => varint((n << 3) | wire);
const bytesField = (n, bytes) => [...tag(n, 2), ...varint(bytes.length), ...bytes];
const msgField = (n, bytes) => bytesField(n, bytes);
const strField = (n, s) => bytesField(n, [...Buffer.from(s, 'utf8')]);
const intField = (n, v) => [...tag(n, 0), ...varint(v)];
const fixed64Field = (n, v) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(v));
  return [...tag(n, 1), ...b];
};
const kvBody = (k, value) => [...strField(1, k), ...msgField(2, anyValue(value))];
const keyValue = (k, value) => msgField(1, kvBody(k, value));
function anyValue(v) {
  if (v === null) return [];
  if (typeof v === 'string') return strField(1, v);
  if (typeof v === 'boolean') return intField(2, v ? 1 : 0);
  if (typeof v === 'number') return Number.isInteger(v) ? intField(3, v) : (() => { const b = Buffer.alloc(8); b.writeDoubleLE(v); return [...tag(4, 1), ...b]; })();
  if (Array.isArray(v)) return msgField(5, v.flatMap((x) => msgField(1, anyValue(x))));
  return msgField(6, Object.entries(v).flatMap(([k, x]) => keyValue(k, x)));
}
const attrs = (o) => Object.entries(o).flatMap(([k, v]) => keyValue(k, v));

/** Encode normalized spans (as parseOtlpJson returns them) to OTLP protobuf. */
export function encodeOtlp(spans) {
  const byResource = new Map();
  for (const s of spans) {
    const key = JSON.stringify(s.resource);
    if (!byResource.has(key)) byResource.set(key, []);
    byResource.get(key).push(s);
  }
  const resourceSpans = [];
  for (const [resourceJson, group] of byResource) {
    const resource = JSON.parse(resourceJson);
    const byScope = new Map();
    for (const s of group) {
      const key = JSON.stringify(s.scope);
      if (!byScope.has(key)) byScope.set(key, []);
      byScope.get(key).push(s);
    }
    const scopeSpans = [];
    for (const [scopeJson, list] of byScope) {
      const scope = JSON.parse(scopeJson);
      const scopeMsg = [
        ...(scope.name ? strField(1, scope.name) : []),
        ...(scope.version ? strField(2, scope.version) : []),
        ...Object.entries(scope.attributes ?? {}).flatMap(([k, v]) => msgField(3, kvBody(k, v))),
      ];
      const spansMsg = list.flatMap((s) => {
        const attrsMsg = Object.entries(s.attributes).flatMap(([k, v]) => msgField(9, kvBody(k, v)));
        // Event attributes are field 3 inside the event message.
        const eventsFixed = s.events.flatMap((e) => msgField(11, [
          ...fixed64Field(1, e.timeUnixNano), ...strField(2, e.name),
          ...Object.entries(e.attributes).flatMap(([k, v]) => msgField(3, kvBody(k, v))),
        ]));
        const links = s.links.flatMap((l) => msgField(13, [
          ...bytesField(1, [...Buffer.from(l.traceId, 'hex')]),
          ...bytesField(2, [...Buffer.from(l.spanId, 'hex')]),
          ...Object.entries(l.attributes).flatMap(([k, v]) => msgField(4, kvBody(k, v))),
        ]));
        const status = msgField(15, [
          ...(s.status.message ? strField(2, s.status.message) : []),
          ...intField(3, s.status.code),
        ]);
        return msgField(2, [
          ...bytesField(1, [...Buffer.from(s.traceId, 'hex')]),
          ...bytesField(2, [...Buffer.from(s.spanId, 'hex')]),
          ...(s.parentSpanId ? bytesField(4, [...Buffer.from(s.parentSpanId, 'hex')]) : []),
          ...strField(5, s.name),
          ...intField(6, s.kind),
          ...fixed64Field(7, s.startUnixNano),
          ...fixed64Field(8, s.endUnixNano),
          ...attrsMsg,
          ...eventsFixed,
          ...links,
          ...status,
        ]);
      });
      scopeSpans.push(...msgField(2, [...msgField(1, scopeMsg), ...spansMsg]));
    }
    const resourceMsg = msgField(1, attrs(resource));
    resourceSpans.push(...msgField(1, [...resourceMsg, ...scopeSpans]));
  }
  return new Uint8Array(resourceSpans);
}