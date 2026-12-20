/**
 * Secret-safe text helpers. Rummage findings surface matched values deliberately
 * (that's the point), but anything that reaches a LOG or a status line must go
 * through here: these never echo a raw value and never reveal its length.
 */

/** Fixed-width mask — always this many chars, so the real length never leaks. */
export const MASK = "\u2022".repeat(8);

export function maskSecret(_value: string): string {
  return MASK;
}

/**
 * A fixed, non-sensitive message for an error, chosen from its shape not its
 * content (error text can embed a request body or a token).
 */
export function safeError(err: unknown): string {
  const m = err instanceof Error ? err.message : String(err);
  if (/timed out|timeout/i.test(m)) return "the operation timed out";
  return "the operation failed";
}
