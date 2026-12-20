import type {
  Check,
  CheckContext,
  Confidence,
  Finding,
  Observed,
  Tier,
} from "./types";

export interface CheckMeta {
  id: string;
  title: string;
  tier: Tier;
  cwe: string[];
  owasp?: string;
  needsHistory?: boolean;
}

/** What a check's `run` calls to emit a finding; metadata is filled from CheckMeta. */
export type Emit = (f: {
  dedupe: string;
  confidence: Confidence;
  /** Override the default title (e.g. to name the matched provider). */
  title?: string;
  evidence?: string;
  secret?: string;
  forged?: string;
  notes?: string[];
}) => void;

export interface RunArgs {
  o: Observed;
  ctx: CheckContext;
  emit: Emit;
}

/**
 * Declare a check. Keeps each check tiny: a `when` gate and a `run(emit)` body;
 * id/title/tier/cwe/owasp are stamped onto every emitted finding automatically.
 */
export function defineCheck(
  meta: CheckMeta,
  body: { when?(o: Observed): boolean; run(a: RunArgs): void },
): Check {
  return {
    id: meta.id,
    title: meta.title,
    tier: meta.tier,
    cwe: meta.cwe,
    owasp: meta.owasp,
    needsHistory: meta.needsHistory,
    when: body.when,
    run(o: Observed, ctx: CheckContext): Finding[] {
      const out: Finding[] = [];
      const emit: Emit = (f) =>
        out.push({
          checkId: meta.id,
          title: f.title ?? meta.title,
          tier: meta.tier,
          cwe: meta.cwe,
          owasp: meta.owasp,
          confidence: f.confidence,
          dedupe: f.dedupe,
          evidence: f.evidence,
          secret: f.secret,
          forged: f.forged,
          notes: f.notes,
        });
      body.run({ o, ctx, emit });
      return out;
    },
  };
}
