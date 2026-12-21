/**
 * Rummage engine types. Everything here is pure and platform-neutral: a check is
 * a pure function of an observed request/response pair (plus optional history) to
 * findings. Because `shared` has no network and no SDK, a check *cannot* send a
 * request — the offline guarantee is structural, not a promise.
 */

/** Default-on (confirmed) vs default-off (candidate/info). Drives the UI toggles. */
export type Tier = "confirmed" | "candidate" | "info";

/** Per-finding certainty, shown in the finding. A cracked secret is `high`; a
 * reflected-parameter or name-heuristic guess is `low`. Orthogonal to `tier`. */
export type Confidence = "high" | "medium" | "low";

export interface QueryParam {
  name: string;
  value: string;
}

/** A name=value pair from a request `Cookie` header. */
export interface CookiePair {
  name: string;
  value: string;
}

/** A parsed `Set-Cookie` response header. Attribute names are lower-cased. */
export interface SetCookie {
  name: string;
  value: string;
  secure: boolean;
  httpOnly: boolean;
  /** "strict" | "lax" | "none" (lower-cased), or undefined if absent. */
  sameSite?: string;
  domain?: string;
  path?: string;
  maxAge?: number;
  expires?: string;
  raw: string;
}

/** Case-insensitive view over a header multimap. */
export interface HeaderMap {
  /** First value for a header (case-insensitive), or undefined. */
  get(name: string): string | undefined;
  /** All values for a header (case-insensitive). */
  all(name: string): string[];
  has(name: string): boolean;
  /** Every [lowercased-name, value] pair, one row per value. */
  entries(): Array<[string, string]>;
}

/** What a check sees: one observed request + its response, fully parsed. */
export interface Observed {
  // --- request ---
  method: string;
  /** Full URL if the adapter has it, else path. */
  url: string;
  host: string;
  port: number;
  /** https. */
  tls: boolean;
  /** Path only (no query). */
  path: string;
  query: QueryParam[];
  reqHeaders: HeaderMap;
  /** Decoded request body text (may be ""). */
  reqBody: string;
  reqCookies: CookiePair[];
  // --- response ---
  status: number;
  resHeaders: HeaderMap;
  setCookies: SetCookie[];
  /** Content-Type without parameters, lower-cased (e.g. "text/html"). */
  mime: string;
  /** Decoded response body text, capped by the adapter (may be ""). */
  resBody: string;
  // --- convenience ---
  isHtml: boolean;
  isJs: boolean;
  isJson: boolean;
}

/** Raw exchange the backend (or a test) hands to `observe()` to build `Observed`. */
export interface RawExchange {
  method: string;
  url: string;
  host: string;
  port: number;
  tls: boolean;
  reqHeaders: Record<string, string[]>;
  reqBody: string;
  status: number;
  resHeaders: Record<string, string[]>;
  resBody: string;
}

/**
 * A finding a check emits. The engine/backend turns it into a native Caido
 * finding: title + description (via `renderFinding`), reporter "Rummage", and a
 * dedupe key of `${checkId}:${host}:${dedupe}` so it is one finding per issue per
 * host. Keep `evidence`/`secret`/`forged` redaction-safe at the call site.
 */
export interface Finding {
  checkId: string;
  title: string;
  tier: Tier;
  confidence: Confidence;
  cwe: string[];
  owasp?: string;
  /** Value component of the dedupe key — usually a hash of the offending value. */
  dedupe: string;
  /** One-line human evidence ("`Server: Apache/2.4.49`"), already safe to show. */
  evidence?: string;
  /** For §7/§8 crack findings only: the recovered signing key (shown — it's the point). */
  secret?: string;
  /** For crack findings: a ready-to-paste forged/escalated token. */
  forged?: string;
  /** Extra context lines appended to the description, already safe. */
  notes?: string[];
}

/** Optional cross-request memory for the few checks that need it (#49/#50/#274/#280). */
export interface CheckContext {
  /** How many times this exact (key) has been seen before this call. */
  seen(key: string): number;
  /** Record that (key) has now been seen. */
  remember(key: string): void;
}

/** The whole extensibility surface. A typical check is a `when` gate + a `run`. */
/** Optional explainer for the config UI: what the check finds, how it's
 *  detected, and a sample finding to preview. Pure docs — never used at scan
 *  time. */
export interface CheckDetail {
  /** What it finds and why it matters (1–3 sentences). */
  describe: string;
  /** How Rummage detects it passively (the signal, the source). */
  how: string;
  /** Sample values to render a representative finding preview. */
  evidence?: string;
  secret?: string;
  forged?: string;
}

export interface Check {
  /** Stable kebab-case id; matches a CHECKS.md row. */
  id: string;
  title: string;
  tier: Tier;
  cwe: string[];
  owasp?: string;
  /** Needs the history context (cross-request). */
  needsHistory?: boolean;
  /** Optional config-UI explainer; pure docs. */
  detail?: CheckDetail;
  /** Cheap gate — skip body work when irrelevant. */
  when?(o: Observed): boolean;
  /** The matcher. Return 0+ findings. Must never throw (engine guards anyway). */
  run(o: Observed, ctx: CheckContext): Finding[] | Finding | undefined;
}
