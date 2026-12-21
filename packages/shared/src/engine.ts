import type { Check, CheckContext, Finding, Observed } from "./types";

/** An in-memory history context (per-host counts), capped at `cap` keys with
 *  oldest-first eviction so a long proxying session can't grow it unbounded. */
export function memoryContext(cap = 5000): CheckContext {
  const counts = new Map<string, number>();
  return {
    seen(key) {
      return counts.get(key) ?? 0;
    },
    remember(key) {
      counts.set(key, (counts.get(key) ?? 0) + 1);
      if (counts.size > cap) {
        const oldest = counts.keys().next().value;
        if (oldest !== undefined) counts.delete(oldest);
      }
    },
  };
}

/**
 * Run the enabled checks over one observed pair. A check that throws is skipped,
 * never breaking the scan. Dedup is the caller's (Caido's) job via `dedupeKey`.
 */
export function scan(
  o: Observed,
  checks: readonly Check[],
  opts?: { enabled?: ReadonlySet<string>; ctx?: CheckContext },
): Finding[] {
  const ctx = opts?.ctx ?? memoryContext();
  const out: Finding[] = [];
  for (const c of checks) {
    if (opts?.enabled && !opts.enabled.has(c.id)) continue;
    try {
      if (c.when && !c.when(o)) continue;
      const r = c.run(o, ctx);
      if (r === undefined) continue;
      if (Array.isArray(r)) out.push(...r);
      else out.push(r);
    } catch {
      // A buggy check must never break the whole scan.
    }
  }
  return out;
}

/** The stable, per-host, per-value dedupe key Caido uses to collapse duplicates. */
export function dedupeKey(f: Finding, host: string): string {
  return `${f.checkId}:${host}:${f.dedupe}`;
}

/**
 * Render a finding's Caido description (markdown). No severity (product decision):
 * CWE + OWASP when present, a confidence line, evidence, and — for crack findings
 * only — the recovered key and forged token (shown deliberately; it's the point).
 */
export function renderFinding(f: Finding): string {
  const lines: string[] = [];
  if (f.evidence !== undefined && f.evidence !== "") {
    lines.push(f.evidence);
    lines.push("");
  }
  const candidate =
    f.tier === "candidate"
      ? " (candidate — observed in traffic, not verified)"
      : "";
  const meta: string[] = [];
  if (f.cwe.length > 0) meta.push(`**CWE:** ${f.cwe.join(", ")}`);
  if (f.owasp !== undefined && f.owasp !== "")
    meta.push(`**OWASP:** ${f.owasp}`);
  meta.push(`**Confidence:** ${f.confidence}${candidate}`);
  // One per line, no blank line between: a trailing hard break ("  ") so every
  // markdown renderer stacks them tightly instead of running them together.
  meta.forEach((m, i) => {
    lines.push(i < meta.length - 1 ? `${m}  ` : m);
  });
  // Copy-paste artifacts go in fenced blocks so renderers show a clean,
  // one-click-copy box instead of a wrapped inline blob.
  if (f.secret !== undefined) {
    lines.push("", "**Recovered signing key**", "```", f.secret, "```");
  }
  if (f.forged !== undefined) {
    lines.push("", "**Forged token — ready to paste**", "```", f.forged, "```");
  }
  if (f.notes !== undefined) for (const n of f.notes) lines.push("", n);
  return lines.join("\n");
}
