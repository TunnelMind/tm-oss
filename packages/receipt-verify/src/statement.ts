// ADR-052 Signed Statements: a receipts-log v2 leaf is one COSE_Sign1_Tagged
// message (D1) whose payload is the JCS bytes of a Receipt v1.0 (or a
// rune-record weather receipt), signed by the issuer's key (D4, D5).
//
//   18([ protected: bstr .cbor { 1: -19, 3: cty, 4: kid, 15: { 1: iss, 2: sub } },
//        unprotected: {},                 ; empty map, 0xA0
//        payload: bstr / nil,             ; nil = detached (public reads, D9)
//        signature: bstr .size 64 ])
//
// checkStatement() runs, in the registration policy's order (D9, P1..P6):
//   P1 encoding  tag 18, four elements, empty unprotected map, 64-byte
//                signature, the WHOLE statement and the protected map each
//                re-encoding to themselves (core deterministic CBOR, D3)
//   P2 header    exactly labels 1, 3, 4, 15 and CWT exactly { 1, 2 }; any
//                other label (crit, 2, included) is refused; alg -19
//   P3 key       kid -> a pinned `use: "receipt"` key of THIS log's pin set,
//                bound to the header's iss and cty (D5 rule 3)
//   P4 signature strict Ed25519 over Sig_structure (RFC 9052 §4.4) (D7)
//   P5 payload   payload == JCS(parse(payload)); kid == inner key_id; inner
//                public_key == the pinned key; inner signature strict
//   P6 subject   sub derived from the payload, never chosen (D4); a bet's
//                stream needs the statement it names, else `sub_unchecked`
// The inner Receipt v1.0 check (verifyReceipt) and inclusion are the
// caller's (index.ts verifyStatement), so this file imports nothing that
// imports it. Every error string starts with a stable code.

import { decode, encode, equalBytes, isTagged, type CborValue } from './cbor.js';
import { verifyStrict } from './ed25519-strict.js';
import { canonicalizeBytes, parseJsonStrict, type JsonValue } from './jcs.js';
import { b64ToBytes, signatureBytes, toAB } from './bytes.js';
import { leafHash } from './merkle.js';
import type { V2LogPins, V2StatementKey } from './pinned-v2.js';

export const COSE_SIGN1_TAG = 18;
export const ALG_ED25519 = -19;
export const CTY_RECEIPT = 'application/vnd.tunnelmind.receipt+json';
export const CTY_WX_RECEIPT = 'application/vnd.tunnelmind.wx-receipt+json';
const KNOWN_CTY = new Set([CTY_RECEIPT, CTY_WX_RECEIPT]);
/** Largest statement taken, as on the write path (LOG-V2-WRITE §3). */
export const MAX_STATEMENT_BYTES = 256 * 1024;
const HEADER_LABELS = [1, 3, 4, 15];
const MAX_SUBJECT_DEPTH = 4;

// ignoreBOM: keep a leading U+FEFF, so a kid is its exact bytes (as data-api).
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => v !== null && typeof v === 'object' && !Array.isArray(v);

const hex = (b: Uint8Array): string => Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');
async function sha256(b: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', toAB(b)));
}

export interface ParsedStatement {
  protectedBytes: Uint8Array;
  header: Map<number | string, CborValue>;
  payload: Uint8Array | null;
  signature: Uint8Array;
}

type ParseResult = { ok: true; st: ParsedStatement } | { ok: false; reason: string };

/** P1. Decode and shape-check one statement; `payload` is null when
 *  detached. Returns the reason on refusal. Takes exactly one argument
 *  (a second one, as `statements.map(parseStatement)` passes, is ignored). */
export const parseStatement = (bytes: Uint8Array): ParseResult => parseStatementWith(bytes, decode);

/** parseStatement with the decoder given. TESTS ONLY, not exported from the
 *  package: the strict decoder already refuses every non-deterministic form
 *  it knows, so the two re-encode checks below are a second guard, and a
 *  test passes a laxer decoder to show they catch what it lets through. */
export function parseStatementWith(bytes: Uint8Array, decodeFn: typeof decode): ParseResult {
  const no = (r: string) => ({ ok: false as const, reason: `malformed_cose: ${r}` });
  if (!(bytes instanceof Uint8Array)) return no('not bytes');
  if (bytes.length > MAX_STATEMENT_BYTES) return no(`over ${MAX_STATEMENT_BYTES} bytes`);
  const d = decodeFn(bytes);
  if (!d.ok) return no(d.reason);
  const t = d.value;
  if (!isTagged(t) || t.tag !== COSE_SIGN1_TAG) return no('not tag 18 (COSE_Sign1)');
  if (!Array.isArray(t.value) || t.value.length !== 4) return no('not a four-element array');
  const [protectedBytes, unprotected, payload, signature] = t.value;
  if (!(protectedBytes instanceof Uint8Array)) return no('protected header is not a byte string');
  if (!(unprotected instanceof Map) || unprotected.size !== 0) return no('unprotected header is not the empty map');
  if (!(payload instanceof Uint8Array) && payload !== null) return no('payload is neither bytes nor nil');
  if (!(signature instanceof Uint8Array) || signature.length !== 64) return no('signature is not 64 bytes');
  // D3 round 1 L1: the whole statement re-encodes to itself (decode already
  // refuses non-minimal heads; this pins the rest of the form).
  if (!equalBytes(encode(t), bytes)) return no('statement does not re-encode to itself');
  const ph = decodeFn(protectedBytes);
  if (!ph.ok || !(ph.value instanceof Map)) return no('protected header is not a map');
  if (!equalBytes(encode(ph.value), protectedBytes)) return no('protected header does not re-encode to itself');
  return { ok: true, st: { protectedBytes, header: ph.value, payload, signature } };
}

export interface StatementHeader { alg: number; cty: string; kid: string; iss: string; sub: string }

/** P2. Exactly D4's four labels, with the right types. */
export function readHeader(h: Map<number | string, CborValue>): { ok: true; h: StatementHeader } | { ok: false; reason: string } {
  const labels = [...h.keys()];
  const unknown = labels.find((l) => !HEADER_LABELS.includes(l as number));
  if (unknown !== undefined) return { ok: false, reason: `header_not_allowed: label ${String(unknown)}${unknown === 2 ? ' (crit)' : ''} is not in the allow-list` };
  if (h.size !== HEADER_LABELS.length) return { ok: false, reason: `header_not_allowed: missing label(s) ${HEADER_LABELS.filter((l) => !h.has(l)).join(', ')}` };
  const alg = h.get(1);
  const cty = h.get(3);
  const kidBytes = h.get(4);
  const cwt = h.get(15);
  if (typeof cty !== 'string' || !(kidBytes instanceof Uint8Array) || !(cwt instanceof Map)) return { ok: false, reason: 'header_not_allowed: wrong types for cty, kid or CWT claims' };
  if (cwt.size !== 2 || typeof cwt.get(1) !== 'string' || typeof cwt.get(2) !== 'string') {
    return { ok: false, reason: 'header_not_allowed: CWT claims must be exactly { 1: iss, 2: sub }' };
  }
  let kid: string;
  try { kid = utf8.decode(kidBytes); } catch { return { ok: false, reason: 'header_not_allowed: kid is not UTF-8' }; }
  if (alg !== ALG_ED25519) return { ok: false, reason: `alg_mismatch: alg ${String(alg)}, only -19 (Ed25519) is allowed` };
  return { ok: true, h: { alg, cty, kid, iss: cwt.get(1) as string, sub: cwt.get(2) as string } };
}

/** RFC 9052 §4.4 Sig_structure for COSE_Sign1 with empty external_aad. */
export function sigStructure(protectedBytes: Uint8Array, payload: Uint8Array): Uint8Array {
  return encode(['Signature1', protectedBytes, new Uint8Array(0), payload]);
}

/** Re-encode a statement with `payload` in the payload slot (attach) or nil
 *  (detach). The deterministic encoding makes the result a single byte
 *  string (D9: the verifier puts JCS of the receipt it holds back). */
export function withPayload(st: ParsedStatement, payload: Uint8Array | null): Uint8Array {
  return encode({ tag: COSE_SIGN1_TAG, value: [st.protectedBytes, new Map(), payload, st.signature] });
}

/** D2: leaf_hash = SHA-256(0x00 || statement), the attached bytes. */
export function statementLeafHash(statement: Uint8Array): Promise<Uint8Array> {
  return leafHash(statement);
}

/** D9 entry id: lowercase hex SHA-256 of the statement. */
export async function statementId(statement: Uint8Array): Promise<string> {
  return hex(await sha256(statement));
}

export interface StatementCheck {
  errors: string[];
  /** The attached statement (payload in place), once P1 passed. */
  statement?: Uint8Array;
  header?: StatementHeader;
  key?: V2StatementKey;
  receipt?: Obj;
}

export interface StatementCheckInput {
  bytes: Uint8Array;
  pins: V2LogPins;
  /** For a detached statement: the payload bytes to put back. For an
   *  attached one, if given, the payload must be byte-equal to it. */
  payload?: Uint8Array;
  /** The iss the caller asked for (the Q12 lookup sends the pinned key's). */
  expectIss?: string;
  /** Statements a bet's stream can be read from (D4, Q16). */
  subjectStatements?: Uint8Array[];
}

const keyBytes = (b64: string): Uint8Array | null => {
  try { const k = b64ToBytes(b64); return k.length === 32 ? k : null; } catch { return null; }
};

/** P1..P5 for one statement: everything that needs no other statement. */
async function checkSigned(input: StatementCheckInput, out: StatementCheck): Promise<void> {
  const p = parseStatement(input.bytes);
  if (!p.ok) { out.errors.push(p.reason); return; }
  const st = p.st;
  let payload = st.payload;
  if (payload === null) {
    if (!input.payload) { out.errors.push('payload_detached: the statement has no payload; pass the receipt it was made from'); return; }
    payload = input.payload;
  } else if (input.payload && !equalBytes(payload, input.payload)) {
    out.errors.push('payload_mismatch: the statement\'s payload is not JCS of the receipt given');
    return;
  }
  out.statement = withPayload(st, payload);
  // The size cap holds for the attached form too: a detached statement plus
  // the receipt put back is the leaf, and the log refuses one over the cap.
  if (out.statement.length > MAX_STATEMENT_BYTES) {
    out.errors.push(`malformed_cose: over ${MAX_STATEMENT_BYTES} bytes with the payload attached`);
    delete out.statement;
    return;
  }
  const hr = readHeader(st.header);
  if (!hr.ok) { out.errors.push(hr.reason); return; }
  const h = hr.h;
  out.header = h;
  if (input.expectIss !== undefined && h.iss !== input.expectIss) {
    out.errors.push(`iss_mismatch: statement iss ${h.iss}, asked for ${input.expectIss}`);
    return;
  }
  // P3. Keys of THIS log's pin set only, chosen by (key_id, use) (D5 rule 2).
  const key = input.pins.statement_keys.find((k) => k.key_id === h.kid && k.use === 'receipt');
  if (!key) {
    const isLogKey = input.pins.log_keys.some((k) => k.key_id === h.kid);
    out.errors.push(isLogKey
      ? `key_not_receipt: ${h.kid} is a log key of ${input.pins.log_id}, not a statement key`
      : `unknown_kid: ${h.kid} is not a pinned statement key of ${input.pins.log_id}`);
    return;
  }
  out.key = key;
  if (key.alg !== undefined && key.alg !== 'Ed25519') { out.errors.push(`alg_mismatch: key ${key.key_id} is ${String(key.alg)}`); return; }
  if (key.iss !== h.iss) { out.errors.push(`iss_mismatch: key ${key.key_id} is bound to ${key.iss}, the statement says ${h.iss}`); return; }
  if (key.cty !== h.cty) { out.errors.push(`cty_mismatch: key ${key.key_id} signs ${key.cty}, the statement says ${h.cty}`); return; }
  if (!KNOWN_CTY.has(h.cty)) { out.errors.push(`cty_unknown: ${h.cty}`); return; }
  const pub = keyBytes(key.public_key);
  if (!pub) { out.errors.push(`pins_invalid: ${key.key_id} is not a 32-byte key`); return; }
  // P4
  if (!(await verifyStrict(pub, st.signature, sigStructure(st.protectedBytes, payload)))) {
    out.errors.push('signature_invalid: the COSE signature does not verify under the pinned key (strict Ed25519)');
    return;
  }
  // P5
  let receipt: JsonValue;
  try {
    receipt = parseJsonStrict(utf8.decode(payload));
    if (!equalBytes(canonicalizeBytes(receipt), payload)) throw new Error('not canonical');
  } catch {
    out.errors.push('payload_not_jcs: the payload is not the JCS form of one JSON document');
    return;
  }
  if (!isObj(receipt) || !isObj(receipt.signature)) { out.errors.push('payload_schema: the payload is not a receipt'); return; }
  out.receipt = receipt;
  const sig = receipt.signature;
  if (sig.key_id !== h.kid) { out.errors.push(`inner_key_mismatch: kid ${h.kid}, inner signature.key_id ${String(sig.key_id)}`); return; }
  const inner = typeof sig.public_key === 'string' ? keyBytes(sig.public_key) : null;
  if (!inner || !equalBytes(inner, pub)) { out.errors.push('inner_key_mismatch: the inner public_key is not the pinned key'); return; }
  // The inner signature, strict (D7). verifyReceipt checks it again, with
  // the bundle's window and ceiling; this adds the S < L and point checks.
  let innerSig: Uint8Array;
  try { innerSig = signatureBytes(String(sig.value)); } catch { out.errors.push('inner_receipt_invalid: signature.value is not canonical base64'); return; }
  const { payload: _p, signature: _s, ...rest } = receipt;
  void _p; void _s;
  const { value: _v, ...sigNoValue } = sig;
  void _v;
  const signing = canonicalizeBytes({ ...rest, signature: sigNoValue } as JsonValue);
  if (!(await verifyStrict(pub, innerSig, signing))) {
    out.errors.push('inner_receipt_invalid: the inner signature does not verify (strict Ed25519)');
  }
}

/** D4: the stream (sub) a payload names by itself, or the payload_hash of
 *  the statement it must be read from (a bet). */
function subjectOf(cty: string, receipt: Obj): { sub: string } | { ref: unknown } | { error: string } {
  if (cty === CTY_RECEIPT) {
    const lens = isObj(receipt.source) ? receipt.source.lens : undefined;
    if (typeof lens !== 'string' || lens === '') return { error: 'payload_schema: source.lens is missing' };
    if (receipt.subject === undefined) return { sub: `lens:${lens}` };
    if (typeof receipt.subject !== 'string') return { error: 'payload_schema: subject is not a string' };
    return { sub: `lens:${lens}:${receipt.subject}` };
  }
  const p = receipt.payload;
  if (!isObj(p)) return { error: 'payload_schema: payload is not an object' };
  if (typeof p.station === 'string') return { sub: `wx:stream:${p.station}` };
  if (p.type === 'wx.bet.commit') return { ref: p.reveal_commit_ref };
  if (p.type === 'wx.bet.reveal') return { ref: p.commit_ref };
  return { sub: 'wx:stream:_global' };
}

async function deriveSub(
  cty: string, receipt: Obj, iss: string, input: StatementCheckInput, depth: number,
): Promise<{ sub: string } | { error: string }> {
  const s = subjectOf(cty, receipt);
  if ('sub' in s || 'error' in s) return s;
  if (typeof s.ref !== 'string' || s.ref === '') return { error: 'payload_schema: the bet names no statement' };
  if (depth >= MAX_SUBJECT_DEPTH) return { error: 'sub_unchecked: the chain of named statements is too long' };
  for (const other of input.subjectStatements ?? []) {
    const o: StatementCheck = { errors: [] };
    await checkSigned({ bytes: other, pins: input.pins }, o);
    // Same issuer only (registration reads the commit "same iss", D4).
    if (o.errors.length > 0 || !o.receipt || o.header?.iss !== iss || o.receipt.payload_hash !== s.ref) continue;
    const d = await deriveSub(o.header.cty, o.receipt, iss, input, depth + 1);
    if ('error' in d) return d;
    if (d.sub !== o.header.sub) return { error: 'sub_mismatch: the named statement\'s own sub is not the one its payload derives' };
    return d;
  }
  return { error: `sub_unchecked: the stream of this bet comes from the statement whose payload_hash is ${s.ref}; pass it in subjectStatements` };
}

/** P1..P6 for one statement under one log's pins. */
export async function checkStatement(input: StatementCheckInput): Promise<StatementCheck> {
  const out: StatementCheck = { errors: [] };
  await checkSigned(input, out);
  if (out.errors.length > 0 || !out.receipt || !out.header) return out;
  const d = await deriveSub(out.header.cty, out.receipt, out.header.iss, input, 0);
  if ('error' in d) out.errors.push(d.error);
  else if (d.sub !== out.header.sub) out.errors.push(`sub_mismatch: the payload derives ${d.sub}, the header says ${out.header.sub}`);
  return out;
}
