/**
 * OPT-IN active probes. Pure applies/build/judge logic; the backend does the
 * actual sending (and scope + dedupe + recursion guards).
 *
 * Two tiers:
 *  - SAFE (default when the Active master is on): idempotent, header-only,
 *    GET/HEAD — can never change server state. These point reflection/trust
 *    tests at a non-routable canary origin (`*.invalid`) so nothing leaks.
 *  - INTRUSIVE (`intrusive: true`, gated behind a SEPARATE payload-consent
 *    toggle, default-off): send attack-shaped payloads (XSS/traversal/redirect/
 *    SQLi/SSTI) into parameters to CONFIRM a vuln. Still GET-based, scope-gated,
 *    deduped and bounded, but this is real exploit traffic — opt-in only.
 *
 * See ACTIVE_CHECKS.md for the catalog.
 */
import { parseJwt } from "./crack";
import { base64urlEncode, utf8Bytes } from "./crypto/bytes";
import {
  OPEN_REDIRECT_PAYLOADS,
  REDIRECT_PARAM_NAMES,
  SQL_ERROR_SIGNATURES,
  SQLI_PAYLOADS,
  SSTI_PROBES,
  TRAVERSAL_PAYLOADS,
  TRAVERSAL_SIGNATURES,
  XSS_PAYLOADS,
} from "./data/payloads";
import type { Confidence, Observed, QueryParam } from "./types";

/** A non-routable origin we use to prove arbitrary-origin trust. */
export const PROBE_ORIGIN = "https://rummage-probe.invalid";
/** Canary host for open-redirect confirmation (never resolves). */
export const OOB_HOST = "rummage-oob.invalid";

/** Mutation the backend applies to a clone of the original request. */
export interface ProbeMutation {
  method?: string;
  path?: string;
  /** A fully-built raw query string set verbatim (payload probes own encoding). */
  rawQuery?: string;
  setHeaders?: [string, string][];
  removeHeaders?: string[];
}

/** One send to try. `marker` is the exact injected string (for reflection). */
export interface ProbeAttempt {
  mutation: ProbeMutation;
  marker?: string;
  /** For evaluation probes (SSTI): the string that proves the payload ran. */
  expect?: string;
  /** Which parameter we injected into, for the evidence line. */
  param?: string;
}

export interface ActiveResult {
  confidence: Confidence;
  evidence: string;
  notes?: string[];
}

export interface ActiveProbe {
  id: string;
  title: string;
  cwe: string[];
  owasp?: string;
  /** Payload-tier probe: sends attack traffic, needs the consent toggle. */
  intrusive?: boolean;
  /** True if this exchange is worth probing. Cheap + conservative. */
  applies: (o: Observed) => boolean;
  /** Single header/idempotent mutation (safe probes). */
  build?: (o: Observed) => ProbeMutation;
  /** Multiple sends to try (payload probes); the backend caps how many. */
  attempts?: (o: Observed) => ProbeAttempt[];
  /** Verdict from the probe's response (and the original + attempt context). */
  judge: (
    probe: Observed,
    original: Observed,
    attempt?: ProbeAttempt,
  ) => ActiveResult | undefined;
}

const idempotent = (o: Observed): boolean =>
  o.method === "GET" || o.method === "HEAD";
const ok2xx = (s: number): boolean => s >= 200 && s < 300;

/** The bearer JWT on the request, if any (3-segment token after "Bearer "). */
function bearerJwt(o: Observed): string | undefined {
  const auth = o.reqHeaders.get("authorization");
  if (auth === undefined) return undefined;
  const m = /^bearer\s+(\S+)/i.exec(auth);
  if (m === null) return undefined;
  const t = m[1]!;
  return parseJwt(t) !== undefined ? t : undefined;
}

/** Rewrite a JWT to the `alg:none` form (unsigned): same claims, empty sig. */
export function algNoneToken(token: string): string {
  const parts = token.split(".");
  if (parts.length !== 3) return token;
  const header = base64urlEncode(
    utf8Bytes(JSON.stringify({ alg: "none", typ: "JWT" })),
  );
  return `${header}.${parts[1]!}.`;
}

/** Flip one character of a JWT's signature so it no longer verifies. */
export function tamperJwtSig(token: string): string {
  const parts = token.split(".");
  if (parts.length !== 3) return token;
  const sig = parts[2]!;
  if (sig === "") return `${parts[0]!}.${parts[1]!}.AAAA`;
  const last = sig[sig.length - 1]!;
  const repl = last === "A" ? "B" : "A";
  return `${parts[0]!}.${parts[1]!}.${sig.slice(0, -1)}${repl}`;
}

// ---- Payload (intrusive) probe helpers ------------------------------------
const PAYLOAD_PARAM_CAP = 8;
const PAYLOAD_ATTEMPT_CAP = 24;
const XSS_MARKER = "rmg9z1q";

/** Minimal query-value encoding: keep attack chars literal, only fix the
 *  characters that would break the value out of its param (`&`, `#`, space,
 *  `+`). `%` is left alone so pre-encoded payloads (`%2f`, `%252f`) survive. */
function qEnc(v: string): string {
  return v
    .replace(/&/g, "%26")
    .replace(/#/g, "%23")
    .replace(/ /g, "%20")
    .replace(/\+/g, "%2B");
}

/** Rebuild the query string with `target` set to `payload` (verbatim), the rest
 *  normally encoded. */
function rawQueryWith(o: Observed, target: string, payload: string): string {
  return o.query
    .map((q) =>
      q.name === target
        ? `${encodeURIComponent(q.name)}=${qEnc(payload)}`
        : `${encodeURIComponent(q.name)}=${encodeURIComponent(q.value)}`,
    )
    .join("&");
}

/** One GET attempt per (payload × matching param), capped. Payload-outer so
 *  that under the cap every candidate param gets a fair share of payloads
 *  (otherwise the first param alone eats the whole budget). */
function injectEach(
  o: Observed,
  payloads: readonly string[],
  paramOk: (q: QueryParam) => boolean = () => true,
): ProbeAttempt[] {
  const out: ProbeAttempt[] = [];
  const params = o.query.filter(paramOk).slice(0, PAYLOAD_PARAM_CAP);
  for (const payload of payloads)
    for (const p of params) {
      if (out.length >= PAYLOAD_ATTEMPT_CAP) return out;
      out.push({
        mutation: { method: "GET", rawQuery: rawQueryWith(o, p.name, payload) },
        marker: payload,
        param: p.name,
      });
    }
  return out;
}

/** Host component of a Location redirect value (handles //host and scheme://host). */
function redirectHost(loc: string): string {
  const m = /^\s*(?:https?:)?\/\/\\?\/?([^/\\?#]+)/i.exec(loc);
  // Strip userinfo to the LAST '@' — the URL authority host is after it, so
  // `user@pass@real` resolves to `real` (matches how a browser redirects).
  return m ? m[1]!.replace(/^.*@/, "").toLowerCase() : "";
}
const is3xx = (s: number): boolean => s >= 300 && s < 400;
/** Test a (possibly /g) data regex without carrying lastIndex between calls. */
function reTest(re: RegExp, s: string): boolean {
  re.lastIndex = 0;
  return re.test(s);
}
/** A param worth trying for open-redirect: known name, or a URL/path-ish value. */
function redirectish(q: QueryParam): boolean {
  return (
    REDIRECT_PARAM_NAMES.includes(q.name.toLowerCase()) ||
    /^https?:\/\//i.test(q.value) ||
    q.value.startsWith("/")
  );
}

export const ACTIVE_PROBES: readonly ActiveProbe[] = [
  {
    id: "active-cors-arbitrary-origin",
    title: "CORS reflects an arbitrary origin (confirmed)",
    cwe: ["CWE-942", "CWE-346"],
    owasp: "A01:2021 Broken Access Control",
    applies: (o) =>
      idempotent(o) &&
      (o.resHeaders.has("access-control-allow-origin") ||
        o.reqHeaders.has("origin")),
    build: () => ({ setHeaders: [["Origin", PROBE_ORIGIN]] }),
    judge: (probe) => {
      const acao = probe.resHeaders.get("access-control-allow-origin");
      if (acao !== PROBE_ORIGIN) return undefined;
      const creds =
        (probe.resHeaders.get("access-control-allow-credentials") ?? "")
          .trim()
          .toLowerCase() === "true";
      return {
        confidence: "high",
        evidence: `Server reflected an arbitrary Origin (${PROBE_ORIGIN}) into Access-Control-Allow-Origin${creds ? " with Access-Control-Allow-Credentials: true" : ""}.`,
        notes: creds
          ? [
              "Any website can read this origin's authenticated responses — account-takeover-grade CORS misconfiguration.",
            ]
          : undefined,
      };
    },
  },
  {
    id: "active-cors-null-origin",
    title: "CORS trusts the null origin (confirmed)",
    cwe: ["CWE-346"],
    owasp: "A01:2021 Broken Access Control",
    applies: (o) =>
      idempotent(o) &&
      (o.resHeaders.has("access-control-allow-origin") ||
        o.reqHeaders.has("origin")),
    build: () => ({ setHeaders: [["Origin", "null"]] }),
    judge: (probe) => {
      if (probe.resHeaders.get("access-control-allow-origin") !== "null")
        return undefined;
      return {
        confidence: "high",
        evidence:
          "Server returned Access-Control-Allow-Origin: null — reachable from a sandboxed iframe / data: document.",
      };
    },
  },
  {
    id: "active-missing-authorization",
    title: "Endpoint serves data without credentials (confirmed)",
    cwe: ["CWE-862"],
    owasp: "A01:2021 Broken Access Control",
    applies: (o) =>
      idempotent(o) &&
      ok2xx(o.status) &&
      (o.reqHeaders.has("authorization") || o.reqCookies.length > 0),
    build: () => ({ removeHeaders: ["authorization", "cookie"] }),
    judge: (probe, original) => {
      if (!ok2xx(probe.status)) return undefined;
      // A near-equal body length is a strong tell it returned the same data.
      const close =
        original.resBody.length === 0 ||
        probe.resBody.length >= original.resBody.length * 0.5;
      return {
        confidence: close ? "high" : "medium",
        evidence: `Request still returned HTTP ${probe.status} after removing Authorization/Cookie — the endpoint may not enforce authorization.`,
      };
    },
  },
  {
    id: "active-jwt-sig-not-validated",
    title: "JWT signature is not verified (confirmed)",
    cwe: ["CWE-347"],
    owasp: "A02:2021 Cryptographic Failures",
    applies: (o) =>
      idempotent(o) && ok2xx(o.status) && bearerJwt(o) !== undefined,
    build: (o) => ({
      setHeaders: [["Authorization", `Bearer ${tamperJwtSig(bearerJwt(o)!)}`]],
    }),
    judge: (probe, original) => {
      if (probe.status !== original.status || !ok2xx(probe.status))
        return undefined;
      return {
        confidence: "high",
        evidence: `A JWT with a corrupted signature was still accepted (HTTP ${probe.status}) — the signature is not being verified.`,
      };
    },
  },
  {
    id: "active-jwt-alg-none",
    title: "JWT alg:none is accepted (confirmed)",
    cwe: ["CWE-347"],
    owasp: "A02:2021 Cryptographic Failures",
    applies: (o) =>
      idempotent(o) && ok2xx(o.status) && bearerJwt(o) !== undefined,
    build: (o) => ({
      setHeaders: [["Authorization", `Bearer ${algNoneToken(bearerJwt(o)!)}`]],
    }),
    judge: (probe, original) => {
      if (probe.status !== original.status || !ok2xx(probe.status))
        return undefined;
      return {
        confidence: "high",
        evidence: `An unsigned \`alg:none\` JWT was still accepted (HTTP ${probe.status}) — the server does not require a valid signature (auth bypass).`,
        notes: [
          "Forge any identity/role by editing claims and setting alg:none — no secret needed.",
        ],
      };
    },
  },

  // ===================================================================
  // INTRUSIVE payload probes — send attack-shaped values into params to
  // CONFIRM a vuln. Gated behind the payload-consent toggle (default off).
  // GET-based, scope-gated, deduped and bounded by the backend.
  // ===================================================================
  {
    id: "active-xss-reflected",
    title: "Reflected XSS (confirmed)",
    cwe: ["CWE-79"],
    owasp: "A03:2021 Injection",
    intrusive: true,
    applies: (o) => idempotent(o) && o.query.length > 0 && o.status < 500,
    // Only tag-breakout payloads (contain both `<` and `>`): a correctly-
    // escaping app that echoes a param into body TEXT reflects quote/attr-only
    // payloads verbatim too, so those can't confirm XSS without context.
    attempts: (o) =>
      injectEach(
        o,
        XSS_PAYLOADS.filter((p) => p.includes("<") && p.includes(">")).map(
          (p) => p.replace(/__RMG__/g, XSS_MARKER),
        ),
      ),
    judge: (probe, original, att) => {
      if (att?.marker === undefined || !probe.isHtml) return undefined;
      // Belt-and-suspenders: the reflected payload must be an actual tag.
      if (!(att.marker.includes("<") && att.marker.includes(">")))
        return undefined;
      // The exact payload must come back UNENCODED, and not already be present.
      if (!probe.resBody.includes(att.marker)) return undefined;
      if (original.resBody.includes(att.marker)) return undefined;
      // shortcut: doesn't detect reflection landing inside a raw-text element
      // (<textarea>/<title>/comment), where a tag is inert — lower-prob FP left.
      return {
        confidence: "high",
        evidence: `Payload reflected unencoded in the HTML response via \`${att.param}\` — reflected XSS.`,
      };
    },
  },
  {
    id: "active-path-traversal",
    title: "Path traversal / LFI (confirmed)",
    cwe: ["CWE-22"],
    owasp: "A01:2021 Broken Access Control",
    intrusive: true,
    applies: (o) => idempotent(o) && o.query.length > 0,
    attempts: (o) => injectEach(o, TRAVERSAL_PAYLOADS),
    judge: (probe, original, att) => {
      const hit = TRAVERSAL_SIGNATURES.some(
        (re) => reTest(re, probe.resBody) && !reTest(re, original.resBody),
      );
      if (!hit) return undefined;
      return {
        confidence: "high",
        evidence: `A system-file signature appeared after injecting a traversal payload into \`${att?.param}\` — path traversal / local file inclusion.`,
      };
    },
  },
  {
    id: "active-open-redirect",
    title: "Open redirect (confirmed)",
    cwe: ["CWE-601"],
    owasp: "A01:2021 Broken Access Control",
    intrusive: true,
    applies: (o) => idempotent(o) && o.query.some(redirectish),
    attempts: (o) =>
      injectEach(
        o,
        OPEN_REDIRECT_PAYLOADS.map((p) => p.replace(/__OOB__/g, OOB_HOST)),
        redirectish,
      ),
    judge: (probe, _original, att) => {
      if (!is3xx(probe.status)) return undefined;
      const loc = probe.resHeaders.get("location");
      if (loc === undefined || redirectHost(loc) !== OOB_HOST) return undefined;
      return {
        confidence: "high",
        evidence: `Redirect \`Location\` pointed to an attacker-controlled host after injecting \`${att?.param}\` — open redirect.`,
      };
    },
  },
  {
    id: "active-sqli-error",
    title: "SQL injection — error-based (confirmed)",
    cwe: ["CWE-89"],
    owasp: "A03:2021 Injection",
    intrusive: true,
    applies: (o) => idempotent(o) && o.query.length > 0,
    attempts: (o) => injectEach(o, SQLI_PAYLOADS),
    judge: (probe, original, att) => {
      const hit = SQL_ERROR_SIGNATURES.some(
        (re) => reTest(re, probe.resBody) && !reTest(re, original.resBody),
      );
      if (!hit) return undefined;
      return {
        confidence: "high",
        evidence: `A database error surfaced after injecting \`${att?.param}\` — error-based SQL injection.`,
      };
    },
  },
  {
    id: "active-ssti",
    title: "Server-side template injection (confirmed)",
    cwe: ["CWE-1336"],
    owasp: "A03:2021 Injection",
    intrusive: true,
    applies: (o) => idempotent(o) && o.query.length > 0,
    attempts: (o) => {
      const out: ProbeAttempt[] = [];
      const params = o.query.slice(0, PAYLOAD_PARAM_CAP);
      for (const s of SSTI_PROBES)
        for (const p of params) {
          if (out.length >= PAYLOAD_ATTEMPT_CAP) return out;
          out.push({
            mutation: {
              method: "GET",
              rawQuery: rawQueryWith(o, p.name, s.payload),
            },
            marker: s.payload,
            expect: s.expect,
            param: p.name,
          });
        }
      return out;
    },
    judge: (probe, original, att) => {
      if (att?.expect === undefined || att.marker === undefined)
        return undefined;
      // Evaluated result present, the raw expression NOT reflected, and the
      // result wasn't already on the page → the template engine ran it.
      if (!probe.resBody.includes(att.expect)) return undefined;
      if (probe.resBody.includes(att.marker)) return undefined;
      if (original.resBody.includes(att.expect)) return undefined;
      return {
        confidence: "high",
        evidence: `Template expression evaluated (\`${att.marker}\`→\`${att.expect}\`) in \`${att.param}\` — server-side template injection.`,
      };
    },
  },
];

/** Safe probes enabled by default once the Active master is on. */
export const defaultActiveEnabled = (): Set<string> =>
  new Set(ACTIVE_PROBES.map((p) => p.id));

/** Just the intrusive (payload) probe ids — gated behind payload consent. */
export const intrusiveProbeIds = (): Set<string> =>
  new Set(ACTIVE_PROBES.filter((p) => p.intrusive === true).map((p) => p.id));
