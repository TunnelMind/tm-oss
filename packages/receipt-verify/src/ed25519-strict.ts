// Strict Ed25519 (ADR-052 D7, round 1 L9 and round 3 R3-8): the checks a
// library may skip, run before the platform verify. A port of data-api
// api/lib/ed25519-strict.js, so the log and this verifier refuse alike.
//   - S must be below the group order L (RFC 8032 §5.1.7 step 1), so one
//     message cannot carry a second valid signature S + L (a second leaf);
//   - R and the public key A must be canonical point encodings, y below p
//     (RFC 8032 §5.1.3);
//   - R and A must not be of small order (beyond RFC 8032).
// The equation is the platform's: WebCrypto Ed25519 on Node (OpenSSL) and
// Workers (BoringSSL) is the cofactorless one, the ADR's pick, so a
// mixed-order key that only the cofactored equation lets through is refused
// by the platform. Never throws: any bad input is a refusal (false).
//
// Used for v2 only (statements, the inner receipt of a statement, v2 heads).
// The v1 path keeps its own verify, unchanged.

import { toAB } from './bytes.js';

const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const P = (1n << 255n) - 19n;

// Canonical encodings of the small-order points, sign bit masked off
// (libsodium's list): identity, order 2, order 4 (y = 0) and the two order-8
// y values. A sign-bit variant of any of these is caught by the mask.
const SMALL_ORDER_HEX = [
  '0100000000000000000000000000000000000000000000000000000000000000',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  '0000000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
];

const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const leInt = (b: Uint8Array): bigint => {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i] as number);
  return n;
};
function masked(b: Uint8Array): Uint8Array {
  const c = Uint8Array.from(b);
  c[31] = (c[31] as number) & 0x7f;
  return c;
}

/** True when a 32-byte point encoding is canonical (y < p). */
export function canonicalPoint(b: Uint8Array): boolean {
  return b instanceof Uint8Array && b.length === 32 && leInt(masked(b)) < P;
}

/** True when a 32-byte point encoding names a small-order point. */
export function smallOrder(b: Uint8Array): boolean {
  return SMALL_ORDER_HEX.includes(hex(masked(b)));
}

/** True when S (the second half of a signature) is below L. */
export function scalarBelowL(s: Uint8Array): boolean {
  return s instanceof Uint8Array && s.length === 32 && leInt(s) < L;
}

/** The checks a public key must pass to be pinned or to verify. */
export function acceptablePublicKey(a: Uint8Array): boolean {
  return canonicalPoint(a) && !smallOrder(a);
}

/** Verify `sig` (64 bytes) over `msg` under the raw 32-byte key `pub`, with
 *  the strict refusals above. */
export async function verifyStrict(pub: Uint8Array, sig: Uint8Array, msg: Uint8Array): Promise<boolean> {
  try {
    if (!(pub instanceof Uint8Array) || !(sig instanceof Uint8Array) || sig.length !== 64) return false;
    if (!acceptablePublicKey(pub)) return false;
    const R = sig.subarray(0, 32);
    const S = sig.subarray(32, 64);
    if (!canonicalPoint(R) || smallOrder(R) || !scalarBelowL(S)) return false;
    const key = await globalThis.crypto.subtle.importKey('raw', toAB(pub), { name: 'Ed25519' }, false, ['verify']);
    return await globalThis.crypto.subtle.verify('Ed25519', key, toAB(sig), toAB(msg));
  } catch {
    return false;
  }
}

export const _ED25519_CONSTANTS = { L, P };
