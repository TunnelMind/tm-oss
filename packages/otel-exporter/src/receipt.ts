// Receipt v1.0 + the receipts-log v2 COSE statement, using the same
// canonicalization, CBOR and Sig_structure as @tunnelmindai/receipt-verify.
// The exporter signs; the verifier (and the log) re-derive the same bytes.

import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, type KeyObject } from 'node:crypto';
import { canonicalizeBytes, type JsonValue } from './jcs.js';
import { encode as cborEncode } from './cbor.js';

type Cbor = Parameters<typeof cborEncode>[0];

// The log's fixed statement dialect (ADR-052 D1/D4): COSE_Sign1, Ed25519,
// receipt content type. Same constants as @tunnelmindai/receipt-verify.
const COSE_SIGN1_TAG = 18;
const ALG_ED25519 = -19;
const CTY_RECEIPT = 'application/vnd.tunnelmind.receipt+json';

/** RFC 9052 §4.4 Sig_structure for COSE_Sign1 with empty external_aad. */
function sigStructure(protectedBytes: Uint8Array, payload: Uint8Array): Uint8Array {
  return cborEncode(['Signature1', protectedBytes, new Uint8Array(0), payload]);
}

export interface ReceiptKey {
  keyId: string;
  privateKey: KeyObject;
  publicKey: Uint8Array;
  publicKeyB64: string;
}

/** PKCS#8 Ed25519 key from base64 (or raw DER bytes). */
export function loadReceiptKey(keyId: string, pkcs8: string | Uint8Array): ReceiptKey {
  if (keyId === '') throw new Error('receipt: key id is required');
  const der = typeof pkcs8 === 'string' ? Buffer.from(pkcs8, 'base64') : Buffer.from(pkcs8);
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error(`receipt: key ${keyId} is not Ed25519`);
  const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  const publicKey = new Uint8Array(spki.subarray(spki.length - 32));
  return { keyId, privateKey, publicKey, publicKeyB64: Buffer.from(publicKey).toString('base64') };
}

/** RFC 9562 UUIDv7: 48-bit unix-ms time, version 7, random rest. */
export function uuidv7(now = Date.now(), random: Uint8Array = randomBytes(10)): string {
  const ts = BigInt(now);
  const b = new Uint8Array(16);
  for (let i = 0; i < 6; i++) b[i] = Number((ts >> BigInt(8 * (5 - i))) & 0xffn);
  b.set(random.subarray(0, 10), 6);
  b[6] = ((b[6] as number) & 0x0f) | 0x70;
  b[8] = ((b[8] as number) & 0x3f) | 0x80;
  const h = Buffer.from(b).toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export interface ReceiptOptions {
  key: ReceiptKey;
  issuer: string;
  subject: string;
  lens?: string;
  nodeId?: string;
  endpoint?: string;
  now?: Date;
  receiptId?: string;
}

export interface WrappedReceipt {
  receipt: Record<string, JsonValue>;
  /** Attached COSE_Sign1 statement: what the log stores as one leaf. */
  statement: Uint8Array;
  /** D9 entry id: lowercase hex SHA-256 of the statement. */
  entryId: string;
}

const sha256 = (b: Uint8Array): Uint8Array => new Uint8Array(createHash('sha256').update(b).digest());

/** Build and sign the receipt, then its COSE statement. */
export function wrapSpanPayload(payload: Record<string, JsonValue>, opts: ReceiptOptions): WrappedReceipt {
  const lens = opts.lens ?? 'otel';
  if (lens === '') throw new Error('receipt: source lens is required');
  if (opts.issuer === '') throw new Error('receipt: issuer is required');
  if (opts.subject === '') throw new Error('receipt: subject is required');
  const payloadHash = '0x' + Buffer.from(sha256(canonicalizeBytes(payload))).toString('hex');
  const base: Record<string, JsonValue> = {
    receipt_version: '1.0',
    receipt_id: opts.receiptId ?? uuidv7(opts.now?.getTime()),
    timestamp: (opts.now ?? new Date()).toISOString(),
    timestamp_proof: { method: 'none' },
    source: { lens, endpoint: opts.endpoint ?? 'otlp/v1/traces', node_id: opts.nodeId ?? 'unknown' },
    subject: opts.subject,
    attestation_strength: 'self-asserted',
    payload_hash: payloadHash,
    payload,
    chain: { previous_receipt_hash: null, sequence: 0 },
    signature: {
      algorithm: 'Ed25519',
      key_id: opts.key.keyId,
      public_key: opts.key.publicKeyB64,
    },
  };
  const { payload: _p, signature, ...rest } = base;
  void _p;
  const sig = signature as { algorithm: string; key_id: string; public_key: string };
  const signingObject = { ...rest, signature: { algorithm: sig.algorithm, key_id: sig.key_id, public_key: sig.public_key } };
  const signatureValue = sign(null, canonicalizeBytes(signingObject), opts.key.privateKey).toString('base64');
  const receipt = { ...base, signature: { ...sig, value: signatureValue } } as Record<string, JsonValue>;

  const payloadBytes = canonicalizeBytes(receipt);
  const sub = `lens:${lens}:${opts.subject}`;
  const header: Cbor = new Map<number | string, Cbor>([
    [1, ALG_ED25519],
    [3, CTY_RECEIPT],
    [4, new TextEncoder().encode(opts.key.keyId)],
    [15, new Map<number | string, Cbor>([[1, opts.issuer], [2, sub]])],
  ]);
  const protectedBytes = cborEncode(header);
  const statementSignature = new Uint8Array(sign(null, sigStructure(protectedBytes, payloadBytes), opts.key.privateKey));
  const statement = cborEncode({
    tag: COSE_SIGN1_TAG,
    value: [protectedBytes, new Map<number | string, Cbor>(), payloadBytes, statementSignature],
  });
  return {
    receipt,
    statement,
    entryId: Buffer.from(sha256(statement)).toString('hex'),
  };
}