/**
 * MurmurHash3 (x86 32-bit) and the Shodan-style favicon hash, pure and offline.
 * Shodan computes `mmh3.hash( base64.encodebytes(favicon) )` with seed 0 and a
 * SIGNED 32-bit result — we reproduce that exactly so a hash matches the public
 * favicon-hash databases. No Node/Web crypto; `shared` stays platform-neutral.
 */

const STD_B64 =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Python `base64.encodebytes`: standard base64, a newline every 76 chars and a
 *  trailing newline. This is exactly what Shodan hashes. */
export function base64Newlines(bytes: readonly number[]): string {
  let raw = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const b1 = i + 1 < bytes.length ? bytes[i + 1]! : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2]! : 0;
    raw += STD_B64[b0 >> 2]!;
    raw += STD_B64[((b0 & 3) << 4) | (b1 >> 4)]!;
    raw += i + 1 < bytes.length ? STD_B64[((b1 & 15) << 2) | (b2 >> 6)]! : "=";
    raw += i + 2 < bytes.length ? STD_B64[b2 & 63]! : "=";
  }
  let out = "";
  for (let i = 0; i < raw.length; i += 76) out += `${raw.slice(i, i + 76)}\n`;
  return out;
}

/** MurmurHash3 x86 32-bit, signed result. `bytes` are 0–255. */
export function murmur3_32(bytes: readonly number[], seed = 0): number {
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;
  let h1 = seed | 0;
  const len = bytes.length;
  const blocks = len - (len % 4);
  for (let i = 0; i < blocks; i += 4) {
    let k1 =
      bytes[i]! |
      (bytes[i + 1]! << 8) |
      (bytes[i + 2]! << 16) |
      (bytes[i + 3]! << 24) |
      0;
    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);
    h1 ^= k1;
    h1 = (h1 << 13) | (h1 >>> 19);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) | 0;
  }
  let k1 = 0;
  const rem = len % 4;
  if (rem === 3) k1 ^= bytes[blocks + 2]! << 16;
  if (rem >= 2) k1 ^= bytes[blocks + 1]! << 8;
  if (rem >= 1) {
    k1 ^= bytes[blocks]!;
    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);
    h1 ^= k1;
  }
  h1 ^= len;
  h1 ^= h1 >>> 16;
  h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13;
  h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;
  return h1 | 0;
}

/** Shodan favicon hash of the raw favicon bytes (signed 32-bit). */
export function faviconHash(bytes: readonly number[]): number {
  const b64 = base64Newlines(bytes);
  const asc: number[] = [];
  for (let i = 0; i < b64.length; i += 1) asc.push(b64.charCodeAt(i));
  return murmur3_32(asc, 0);
}
