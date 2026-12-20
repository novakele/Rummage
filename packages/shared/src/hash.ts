/**
 * Tiny, stable, non-cryptographic string hash (djb2) → 8-char hex. Used only for
 * dedupe keys, so a different offending value becomes a different finding while
 * the same value across many requests stays one. Never used for security.
 */
export function shortHash(input: string): string {
  let h = 5381;
  for (let i = 0; i < input.length; i++) {
    h = (h * 33) ^ input.charCodeAt(i);
  }
  // >>> 0 → unsigned; pad to 8 hex chars.
  return (h >>> 0).toString(16).padStart(8, "0");
}
