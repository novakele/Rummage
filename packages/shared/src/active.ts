/**
 * OPT-IN active probes. Pure trigger/build/judge logic; the backend does the
 * actual sending (and scope + dedupe + recursion guards). Everything here is
 * DEFAULT-OFF, idempotent, header-only, and restricted to GET/HEAD so a probe
 * can never change server state or replay a mutating body. A probe turns a
 * passive *candidate* into a confirmation with ONE extra request.
 *
 * Probes point only at a non-routable canary origin (`*.invalid`) so nothing
 * can ever be exfiltrated. See ACTIVE_CHECKS.md for the full catalog/roadmap.
 */
import { base64urlEncode, utf8Bytes } from "./crypto/bytes";
import { parseJwt } from "./crack";
import type { Confidence, Observed } from "./types";

/** A non-routable origin we use to prove arbitrary-origin trust. */
export const PROBE_ORIGIN = "https://rummage-probe.invalid";

/** Header-only, idempotent mutation the backend applies to a cloned GET/HEAD. */
export interface ProbeMutation {
  setHeaders?: [string, string][];
  removeHeaders?: string[];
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
  /** True if this exchange is worth one confirming probe. Cheap + conservative. */
  applies: (o: Observed) => boolean;
  /** The (pure) header mutation to apply to a clone of the original request. */
  build: (o: Observed) => ProbeMutation;
  /** Verdict from the probe's response (and the original, for comparison). */
  judge: (probe: Observed, original: Observed) => ActiveResult | undefined;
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
];

/** Probes enabled by default once the master Active toggle is on: all of them
 *  (the set is already the safe, idempotent, header-only subset). */
export const defaultActiveEnabled = (): Set<string> =>
  new Set(ACTIVE_PROBES.map((p) => p.id));
