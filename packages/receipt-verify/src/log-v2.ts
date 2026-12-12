// Receipts log v2 (ADR-052 D6, D9): signed tree heads under a pinned v2 log
// key, RFC 9162 inclusion of a statement's leaf, and the two read routes a
// verifier calls (an entry by id; the Q12 lookup). Dialect, as data-api
// serves it (api/routes/log-v2-entries.js, docs/LOG-V2-WRITE.md §4):
//   STH   = { key_id, log_id, root_hash, timestamp, tree_size,
//             signature: { algorithm: 'Ed25519', key_id, value, public_key? } }
//           signed bytes = JCS(sth minus `signature`), standard base64.
//   leaf  = SHA-256(0x00 || statement), the exact tagged bytes (D2).
//   proof = { leaf_index, tree_size, inclusion_path[0x hex], root_hash, leaf_hash?, sth? }
// Stricter than v1 on purpose (fail closed on anything unexpected): the head
// carries exactly those fields; it must name its log and its key in the
// signed body; the key must be pinned for that log_id; hashes are `0x` and
// 64 lowercase hex digits; the signature is checked as strict Ed25519 (D7).
// Tree size, index and time come only from a signed head and a full RFC 9162
// check at that size (D6, M1). Nothing a proof or head carries is trusted:
// its own public_key and leaf_hash are only compared.

import { canonicalizeBytes, type JsonValue } from './jcs.js';
import { b64ToBytes, signatureBytes } from './bytes.js';
import { bytesEqual, verifyConsistency, verifyInclusion } from './merkle.js';
import { verifyStrict, acceptablePublicKey } from './ed25519-strict.js';
import { fetchTextNoRedirect, type LogStatus } from './log.js';
import type { V2LogPins } from './pinned-v2.js';

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => v !== null && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const isSize = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;
const HASH_RE = /^0x[0-9a-f]{64}$/;
const hash = (v: unknown): Uint8Array | null => {
  if (typeof v !== 'string' || !HASH_RE.test(v)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(v.slice(2 + i * 2, 4 + i * 2), 16);
  return out;
};
/** Strict RFC 3339 date-time (§5.6), upper-case T and Z, with every field
 *  in range (Date.parse accepts other forms and rolls 02-30 into March).
 *  Returns ms since epoch, or null. */
export function parseRfc3339(v: unknown): number | null {
  if (typeof v !== 'string') return null;
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|([+-])(\d{2}):(\d{2}))$/.exec(v);
  if (!m) return null;
  const n = (i: number): number => Number(m[i]);
  const [y, mo, d] = [n(1), n(2), n(3)];
  if (mo < 1 || mo > 12 || n(4) > 23 || n(5) > 59 || n(6) > 59) return null;
  const days = new Date(Date.UTC(y, mo, 0)).getUTCDate();
  if (d < 1 || d > days) return null;
  if (m[8] !== 'Z' && (Number(m[10]) > 23 || Number(m[11]) > 59)) return null;
  const ms = Date.parse(v);
  return Number.isFinite(ms) ? ms : null;
}

const key32 = (b64: unknown): Uint8Array | null => {
  try {
    if (typeof b64 !== 'string') return null;
    const k = b64ToBytes(b64);
    return k.length === 32 ? k : null;
  } catch { return null; }
};

export interface V2SignedTreeHead {
  key_id: string;
  log_id: string;
  root_hash: string;
  timestamp: string;
  tree_size: number;
  signature: { algorithm: 'Ed25519'; key_id: string; value: string; public_key?: string };
}

export interface V2InclusionProof {
  leaf_index: number;
  tree_size: number;
  inclusion_path: string[];
  root_hash: string;
  leaf_hash?: string;
  sth?: V2SignedTreeHead;
}

export interface V2ConsistencyProof { first: number; second: number; proof: string[] }

const STH_FIELDS = new Set(['key_id', 'log_id', 'root_hash', 'timestamp', 'tree_size', 'signature']);
const SIG_FIELDS = new Set(['algorithm', 'key_id', 'value', 'public_key']);

export interface V2SthResult {
  ok: boolean;
  errors: string[];
  key_id?: string;
  tree_size?: number;
  timestamp?: string;
}

/** Check a v2 head under the pin set of the log it must belong to. Never
 *  throws. The first error names what failed. */
export async function verifyV2Sth(sth: unknown, pins: V2LogPins): Promise<V2SthResult> {
  const bad = (e: string): V2SthResult => ({ ok: false, errors: [e] });
  try {
    if (!isObj(sth)) return bad('sth_malformed: not an object');
    const extra = Object.keys(sth).filter((k) => !STH_FIELDS.has(k));
    if (extra.length > 0) return bad(`sth_malformed: unexpected field ${extra[0]}`);
    // The log first: a head of another log (a staging head offered for a
    // production claim, say) is refused before any key is looked at.
    if (sth.log_id !== pins.log_id) return bad(`log_id_mismatch: head names ${String(sth.log_id)}, the pinned log is ${pins.log_id}`);
    const sig = sth.signature;
    if (!isObj(sig) || Object.keys(sig).some((k) => !SIG_FIELDS.has(k))) return bad('sth_malformed: signature');
    if (sig.algorithm !== 'Ed25519') return bad(`sth_malformed: algorithm ${String(sig.algorithm)}`);
    if (!isStr(sig.key_id) || sth.key_id !== sig.key_id) return bad('sth_malformed: key_id must be in the signed body and equal signature.key_id');
    if (!isSize(sth.tree_size)) return bad('sth_malformed: tree_size');
    if (hash(sth.root_hash) === null) return bad('sth_malformed: root_hash is not 0x and 64 lowercase hex digits');
    if (parseRfc3339(sth.timestamp) === null) return bad('sth_malformed: timestamp is not an RFC 3339 date-time');
    const pin = pins.log_keys.find((k) => k.key_id === sig.key_id);
    if (!pin) return bad(`unknown_log_key: ${sig.key_id} is not a pinned key of ${pins.log_id}`);
    if (pin.alg !== undefined && pin.alg !== 'Ed25519') return bad(`alg_mismatch: pinned key ${pin.key_id} is ${String(pin.alg)}`);
    const pub = key32(pin.public_key);
    if (!pub) return bad(`pins_invalid: ${pin.key_id} is not a 32-byte key`);
    if (sig.public_key !== undefined) {
      const carried = key32(sig.public_key);
      if (!carried || !bytesEqual(carried, pub)) return bad('public_key_mismatch: the head carries another key than the pinned one');
    }
    let sigBytes: Uint8Array;
    try { sigBytes = signatureBytes(String(sig.value)); } catch { return bad('sth_signature_invalid: not canonical standard base64'); }
    const { signature: _s, ...body } = sth;
    void _s;
    const ok = await verifyStrict(pub, sigBytes, canonicalizeBytes(body as JsonValue));
    if (!ok) return bad('sth_signature_invalid');
    return { ok: true, errors: [], key_id: sig.key_id, tree_size: sth.tree_size, timestamp: sth.timestamp as string };
  } catch (e) {
    return bad(`sth_malformed: ${(e as Error).message}`);
  }
}

export interface V2InclusionResult {
  status: LogStatus;
  errors: string[];
  log_id: string;
  tree_size?: number;
  leaf_index?: number;
  log_key_id?: string;
  sth_timestamp?: string;
}

/** Is the leaf `leaf` (32 bytes, computed by the caller from the statement)
 *  in the log `pins` names, under the head `sth` (else `proof.sth`)? */
export async function verifyV2Inclusion(
  leaf: Uint8Array,
  proof: unknown,
  sth: unknown,
  pins: V2LogPins,
): Promise<V2InclusionResult> {
  const out: V2InclusionResult = { status: 'failed', errors: [], log_id: pins.log_id };
  if (!isObj(proof)) { out.errors.push('proof_malformed: not an object'); return out; }
  const head = sth ?? proof.sth;
  const s = await verifyV2Sth(head, pins);
  if (!s.ok) { out.errors.push(...s.errors); return out; }
  const h = head as V2SignedTreeHead;
  if (!isSize(proof.leaf_index) || !isSize(proof.tree_size)) { out.errors.push('proof_malformed: leaf_index / tree_size'); return out; }
  // Size and root from the signed head only (D6 M1); the proof must agree.
  if (proof.tree_size !== h.tree_size) { out.errors.push(`proof_head_mismatch: proof tree_size ${proof.tree_size}, signed head ${h.tree_size}`); return out; }
  if (proof.root_hash !== h.root_hash) { out.errors.push('proof_head_mismatch: proof root_hash is not the signed head\'s'); return out; }
  if (!Array.isArray(proof.inclusion_path)) { out.errors.push('proof_malformed: inclusion_path'); return out; }
  const path = proof.inclusion_path.map(hash);
  if (path.some((p) => p === null)) { out.errors.push('proof_malformed: a path hash is not 0x and 64 lowercase hex digits'); return out; }
  if (proof.leaf_hash !== undefined) {
    const lh = hash(proof.leaf_hash);
    if (!lh || !bytesEqual(lh, leaf)) { out.errors.push('leaf_mismatch: the proof is for another leaf than this statement'); return out; }
  }
  const ok = await verifyInclusion({
    leafIndex: proof.leaf_index, treeSize: h.tree_size, leaf, path: path as Uint8Array[], root: hash(h.root_hash) as Uint8Array,
  });
  if (!ok) { out.errors.push('inclusion_invalid: the path does not lead from this leaf to the signed root'); return out; }
  out.status = 'included';
  out.tree_size = h.tree_size;
  out.leaf_index = proof.leaf_index;
  out.log_key_id = s.key_id;
  out.sth_timestamp = s.timestamp;
  return out;
}

/** The earliest signed head above an entry, linked to the newer one by a
 *  consistency proof (D9, round 9 R9-3; D11 dates by it). Both heads under
 *  the same pins; null when it holds, else the reason. */
export async function verifyV2Earliest(
  earliest: unknown, consistency: unknown, newer: V2SignedTreeHead, leafIndex: number, pins: V2LogPins,
): Promise<string | null> {
  const e = await verifyV2Sth(earliest, pins);
  if (!e.ok) return `earliest head: ${e.errors[0]}`;
  const eh = earliest as V2SignedTreeHead;
  if (!(eh.tree_size > leafIndex)) return 'earliest head: its size does not cover the entry';
  if (eh.tree_size > newer.tree_size) return 'earliest head: its size is above the newest head\'s';
  if ((parseRfc3339(eh.timestamp) as number) > (parseRfc3339(newer.timestamp) as number)) return 'earliest head: it is dated after the newest head';
  if (!isObj(consistency) || consistency.first !== eh.tree_size || consistency.second !== newer.tree_size || !Array.isArray(consistency.proof)) {
    return 'earliest head: consistency proof is missing or for other sizes';
  }
  const proof = consistency.proof.map(hash);
  if (proof.some((p) => p === null)) return 'earliest head: consistency proof hash malformed';
  const ok = await verifyConsistency({
    first: eh.tree_size, second: newer.tree_size,
    firstRoot: hash(eh.root_hash) as Uint8Array, secondRoot: hash(newer.root_hash) as Uint8Array,
    proof: proof as Uint8Array[],
  });
  return ok ? null : 'earliest head: consistency proof does not verify';
}

// ── reads ─────────────────────────────────────────────────────────────────────

/** Largest v2 read answer taken. A statement is at most 256 KiB on the
 *  write path (LOG-V2-WRITE §3); base64 makes that ~342 KiB, plus a proof. */
export const MAX_V2_READ_BYTES = 512 * 1024;

export class V2ReadUnavailable extends Error {
  constructor(message: string, readonly kind: 'pending' | 'absent' | 'unavailable') {
    super(message);
    this.name = 'V2ReadUnavailable';
  }
}

export interface V2ReadOptions { fetcher?: typeof fetch; timeoutMs?: number }

function baseUrl(pins: V2LogPins): URL {
  let u: URL;
  try { u = new URL(pins.entries_url); } catch { throw new V2ReadUnavailable('entries_url is not a URL', 'unavailable'); }
  if (u.protocol !== 'https:' || u.username !== '' || u.password !== '' || u.search !== '' || u.hash !== '') {
    throw new V2ReadUnavailable('entries_url must be https with no user name, password, query or fragment', 'unavailable');
  }
  return u;
}

async function read(u: URL, opts: V2ReadOptions): Promise<Obj> {
  let status: number;
  let text: string;
  try {
    [status, text] = await fetchTextNoRedirect(u, { fetcher: opts.fetcher, timeoutMs: opts.timeoutMs, maxBytes: MAX_V2_READ_BYTES });
  } catch (e) {
    throw new V2ReadUnavailable(e instanceof Error ? e.message : String(e), 'unavailable');
  }
  const where = `${u.origin}${u.pathname}`;
  // SCRAPI-11 §2.4 and D9: 204 while no signed head covers the entry, 404
  // for no entry (and, on the lookup, for a payload_sha256 that does not match).
  if (status === 204) throw new V2ReadUnavailable(`${where}: the entry is not in a signed head yet`, 'pending');
  if (status === 404) throw new V2ReadUnavailable(`${where}: no such entry`, 'absent');
  if (status < 200 || status > 299) throw new V2ReadUnavailable(`${where} returned ${status}`, 'unavailable');
  let j: unknown;
  try { j = JSON.parse(text); } catch { j = undefined; }
  if (!isObj(j) || j.ok !== true || !isObj(j.data)) throw new V2ReadUnavailable('answer is not { ok: true, data }', 'unavailable');
  return j.data;
}

/** GET <entries_url>/{id}, id = lowercase hex SHA-256 of the statement:
 *  the entry's inclusion proof under the newest head (the statement itself,
 *  if returned, is ignored). Throws V2ReadUnavailable only. */
export async function fetchV2Entry(statementId: string, pins: V2LogPins, opts: V2ReadOptions = {}): Promise<Obj> {
  if (!/^[0-9a-f]{64}$/.test(statementId)) throw new V2ReadUnavailable('statement id is not 64 lowercase hex digits', 'unavailable');
  const u = baseUrl(pins);
  u.pathname = `${u.pathname.replace(/\/+$/, '')}/${statementId}`;
  return read(u, opts);
}

export interface V2LookupQuery { iss: string; receipt_id: string; payload_sha256: string }

/** The Q12 lookup, GET <entries_url>?iss&receipt_id&payload_sha256 (D9).
 *  The route is not deployed yet (2026-11-29); this is its client, tested
 *  against recorded answers. Returns the answer's `data`: the statement with
 *  its payload detached, leaf_index, tree_size, inclusion_path, root_hash,
 *  sth and, optionally, earliest_sth with a consistency proof to sth.
 *  Throws V2ReadUnavailable only. */
export async function lookupV2(q: V2LookupQuery, pins: V2LogPins, opts: V2ReadOptions = {}): Promise<Obj> {
  if (!isStr(q.iss) || !/^[A-Za-z0-9-]{1,64}$/.test(q.receipt_id) || !/^[0-9a-f]{64}$/.test(q.payload_sha256)) {
    throw new V2ReadUnavailable('lookup query is malformed', 'unavailable');
  }
  const u = baseUrl(pins);
  u.searchParams.set('iss', q.iss);
  u.searchParams.set('receipt_id', q.receipt_id);
  u.searchParams.set('payload_sha256', q.payload_sha256);
  return read(u, opts);
}

/** Pin-set shape and key checks (D5): every key a 32-byte Ed25519 key of
 *  large order, unique ids, no key both a log key and a statement key (the
 *  v2 log has no shared mode, D5 rule 1). null when valid, else the reason. */
export function checkV2Pins(pins: unknown): string | null {
  if (!isObj(pins) || !isStr(pins.log_id) || !Array.isArray(pins.log_keys) || !Array.isArray(pins.statement_keys) || !isStr(pins.entries_url)) {
    return 'pins_invalid: not { log_id, log_keys, statement_keys, entries_url }';
  }
  const seen = new Set<string>();
  const pubs: Uint8Array[] = [];
  for (const k of [...pins.log_keys, ...pins.statement_keys] as unknown[]) {
    if (!isObj(k) || !isStr(k.key_id)) return 'pins_invalid: a key entry has no key_id';
    if (seen.has(k.key_id)) return `pins_invalid: key_id ${k.key_id} pinned twice`;
    seen.add(k.key_id);
    if (k.alg !== undefined && k.alg !== 'Ed25519') return `pins_invalid: ${k.key_id} alg ${String(k.alg)} is not known`;
    const pub = key32(k.public_key);
    if (!pub || !acceptablePublicKey(pub)) return `pins_invalid: ${k.key_id} is not an acceptable Ed25519 key`;
    if (pubs.some((p) => bytesEqual(p, pub))) return `pins_invalid: ${k.key_id} reuses a key pinned under another id`;
    pubs.push(pub);
  }
  for (const k of pins.statement_keys as Obj[]) {
    if (k.use !== 'receipt' || !isStr(k.iss) || !isStr(k.cty)) return `pins_invalid: statement key ${String(k.key_id)} needs use "receipt", iss and cty`;
  }
  return null;
}

/** Every public key a pin set holds (for the never-mixed check). */
export function pinKeys(pins: V2LogPins): Uint8Array[] {
  return [...pins.log_keys, ...pins.statement_keys].map((k) => key32(k.public_key)).filter((k): k is Uint8Array => k !== null);
}
