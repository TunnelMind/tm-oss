// Vendored from @tunnelmindai/receipt-verify (Apache-2.0), unchanged: the
// log's COSE statements must re-encode byte-for-byte as the verifier expects.
//
// Core deterministic CBOR (RFC 8949 §4.2.1) for the few types a COSE_Sign1
// statement uses (ADR-052 D1, D3). A port of data-api api/lib/cbor-strict.js,
// so the verifier and the log refuse the same bytes. No dependency.
//
// Decoded values:
//   unsigned / negative int  -> number (refused outside the safe-integer range)
//   byte string              -> Uint8Array
//   text string              -> string (UTF-8, fatal on bad bytes)
//   array                    -> Array
//   map                      -> Map (keys: number or string only)
//   tag                      -> { tag, value }  (see isTagged)
//   null (simple 22)         -> null
// Everything else (floats, booleans, undefined, other simple values,
// indefinite lengths, reserved additional info) is refused.
//
// Refused as well, so one value has exactly one byte form: a head that is not
// the shortest for its argument, a repeated map key, map keys out of bytewise
// order of their encodings, trailing bytes after the one item, and nesting
// deeper than MAX_DEPTH. Every claimed length is checked against the bytes
// left before anything is allocated, so a hostile length cannot make the
// verifier allocate. decode() never throws: it returns { ok: false, reason }.

export const MAX_DEPTH = 16;

export type CborValue = number | string | null | Uint8Array | CborValue[] | Map<number | string, CborValue> | CborTagged;
export interface CborTagged { tag: number; value: CborValue }

class CborError extends Error {}
const fail = (m: string): never => { throw new CborError(m); };

// ignoreBOM: keep a leading U+FEFF, so a text string decodes to exactly its
// bytes and re-encodes to itself (the default would strip it).
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const utf8enc = new TextEncoder();

export function isTagged(v: unknown): v is CborTagged {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array)
    && !(v instanceof Map) && Number.isInteger((v as { tag?: unknown }).tag) && 'value' in (v as object);
}

interface State { b: Uint8Array; i: number }

/** Decode exactly one item spanning all of `bytes`. */
export function decode(bytes: Uint8Array): { ok: true; value: CborValue } | { ok: false; reason: string } {
  if (!(bytes instanceof Uint8Array)) return { ok: false, reason: 'not bytes' };
  try {
    const st: State = { b: bytes, i: 0 };
    const value = item(st, 0);
    if (st.i !== bytes.length) fail('trailing bytes');
    return { ok: true, value };
  } catch (e) {
    if (e instanceof CborError) return { ok: false, reason: e.message };
    return { ok: false, reason: 'decode error' };
  }
}

const at = (st: State, k: number): number => st.b[st.i + k] as number;

function need(st: State, n: number): void {
  if (n > st.b.length - st.i) fail('truncated');
}

function head(st: State): { major: number; ai: number; arg: number } {
  need(st, 1);
  const ib = at(st, 0);
  st.i += 1;
  const major = ib >> 5;
  const ai = ib & 0x1f;
  let arg = 0;
  if (ai < 24) arg = ai;
  else if (ai === 24) { need(st, 1); arg = at(st, 0); st.i += 1; if (arg < 24) fail('non-minimal head'); }
  else if (ai === 25) { need(st, 2); arg = (at(st, 0) << 8) | at(st, 1); st.i += 2; if (arg < 0x100) fail('non-minimal head'); }
  else if (ai === 26) {
    need(st, 4);
    arg = ((at(st, 0) << 24) >>> 0) + (at(st, 1) << 16) + (at(st, 2) << 8) + at(st, 3);
    st.i += 4;
    if (arg < 0x10000) fail('non-minimal head');
  } else if (ai === 27) {
    need(st, 8);
    const hi = ((at(st, 0) << 24) >>> 0) + (at(st, 1) << 16) + (at(st, 2) << 8) + at(st, 3);
    const lo = ((at(st, 4) << 24) >>> 0) + (at(st, 5) << 16) + (at(st, 6) << 8) + at(st, 7);
    st.i += 8;
    if (hi === 0) fail('non-minimal head');
    if (hi > 0x1fffff) fail('integer too large');
    arg = hi * 0x100000000 + lo;
  } else if (ai === 31) fail('indefinite length');
  else fail('reserved additional info');
  return { major, ai, arg };
}

function item(st: State, depth: number): CborValue {
  if (depth > MAX_DEPTH) fail('too deep');
  const { major, ai, arg } = head(st);
  switch (major) {
    case 0: return arg;
    case 1:
      if (arg >= Number.MAX_SAFE_INTEGER) fail('integer too large');
      return -1 - arg;
    case 2: {
      need(st, arg);
      const out = st.b.slice(st.i, st.i + arg);
      st.i += arg;
      return out;
    }
    case 3: {
      need(st, arg);
      let s = '';
      try { s = utf8.decode(st.b.subarray(st.i, st.i + arg)); } catch { fail('bad utf-8'); }
      st.i += arg;
      return s;
    }
    case 4: {
      // Each element is at least one byte: a length above what is left is a lie.
      need(st, arg);
      const out: CborValue[] = [];
      for (let k = 0; k < arg; k++) out.push(item(st, depth + 1));
      return out;
    }
    case 5: {
      need(st, arg * 2);
      const m = new Map<number | string, CborValue>();
      let prevKeyBytes: Uint8Array | null = null;
      for (let k = 0; k < arg; k++) {
        const ks = st.i;
        const key = item(st, depth + 1);
        if (typeof key !== 'number' && typeof key !== 'string') fail('map key type');
        const kb = st.b.subarray(ks, st.i);
        if (prevKeyBytes) {
          const c = compareBytes(prevKeyBytes, kb);
          if (c >= 0) fail(c === 0 ? 'duplicate map key' : 'map keys out of order');
        }
        prevKeyBytes = kb;
        if (m.has(key as number | string)) fail('duplicate map key');
        m.set(key as number | string, item(st, depth + 1));
      }
      return m;
    }
    case 6: return { tag: arg, value: item(st, depth + 1) };
    case 7:
      if (ai === 22) return null;
      return fail('simple or float value');
    default:
      return fail('bad major type');
  }
}

export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return (a[i] as number) - (b[i] as number);
  return a.length - b.length;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && compareBytes(a, b) === 0;
}

// ── encoder ─────────────────────────────────────────────────────────────────

function encHead(major: number, arg: number, out: number[]): void {
  if (!Number.isSafeInteger(arg) || arg < 0) throw new Error('cbor: bad argument');
  const m = major << 5;
  if (arg < 24) out.push(m | arg);
  else if (arg < 0x100) out.push(m | 24, arg);
  else if (arg < 0x10000) out.push(m | 25, arg >> 8, arg & 0xff);
  else if (arg < 0x100000000) out.push(m | 26, (arg >>> 24) & 0xff, (arg >>> 16) & 0xff, (arg >>> 8) & 0xff, arg & 0xff);
  else {
    const hi = Math.floor(arg / 0x100000000);
    const lo = arg >>> 0;
    out.push(m | 27, (hi >>> 24) & 0xff, (hi >>> 16) & 0xff, (hi >>> 8) & 0xff, hi & 0xff,
      (lo >>> 24) & 0xff, (lo >>> 16) & 0xff, (lo >>> 8) & 0xff, lo & 0xff);
  }
}

function enc(v: CborValue, out: number[]): void {
  if (v === null) { out.push(0xf6); return; }
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('cbor: only safe integers');
    if (v >= 0) encHead(0, v, out); else encHead(1, -1 - v, out);
    return;
  }
  if (typeof v === 'string') {
    const b = utf8enc.encode(v);
    encHead(3, b.length, out);
    for (const x of b) out.push(x);
    return;
  }
  if (v instanceof Uint8Array) {
    encHead(2, v.length, out);
    for (const x of v) out.push(x);
    return;
  }
  if (Array.isArray(v)) {
    encHead(4, v.length, out);
    for (const x of v) enc(x, out);
    return;
  }
  if (v instanceof Map) {
    const entries = [...v.entries()].map(([k, val]): [Uint8Array, CborValue] => {
      if (typeof k !== 'number' && typeof k !== 'string') throw new Error('cbor: map key type');
      return [encode(k), val];
    });
    entries.sort((a, b) => compareBytes(a[0], b[0]));
    encHead(5, entries.length, out);
    for (const [kb, val] of entries) { for (const x of kb) out.push(x); enc(val, out); }
    return;
  }
  if (isTagged(v)) { encHead(6, v.tag, out); enc(v.value, out); return; }
  throw new Error('cbor: unsupported value');
}

/** Core deterministic encoding of `value` (same type model as decode). */
export function encode(value: CborValue): Uint8Array<ArrayBuffer> {
  const out: number[] = [];
  enc(value, out);
  const r = new Uint8Array(new ArrayBuffer(out.length));
  r.set(out);
  return r;
}
