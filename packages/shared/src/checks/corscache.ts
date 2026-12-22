/**
 * §2 CORS, §4 Caching, and §24b CORS. Same shape as headers.ts: one
 * `defineCheck` per CHECKS.md row, a cheap `when`, a small `run` that calls
 * `emit`. CORS checks compare the request `Origin` against the response
 * `Access-Control-Allow-Origin`/`-Credentials`; caching checks read
 * `Cache-Control`/`Pragma`/`Vary`. IDs match CHECKS.md.
 */
import { defineCheck } from "../define";
import { isLikelySessionCookie } from "../helpers";
import type { Check, Observed } from "../types";

const MISCONFIG = "A05:2021 Security Misconfiguration";
const ACCESS = "A01:2021 Broken Access Control";

// --- CORS helpers ---
const originOf = (o: Observed): string | undefined =>
  o.reqHeaders.get("origin");
const acaoOf = (o: Observed): string | undefined =>
  o.resHeaders.get("access-control-allow-origin");

/**
 * True when ACAO echoes a CROSS-origin request Origin verbatim (and isn't
 * `*`/`null`). Same-origin echo is a benign no-op, and a correct allowlist also
 * echoes the matched origin, so this is only a reflection *signal*.
 */
function reflectsOrigin(o: Observed): boolean {
  const origin = originOf(o);
  const acao = acaoOf(o);
  if (origin === undefined || acao === undefined) return false;
  const a = acao.trim();
  return (
    a === origin.trim() &&
    a !== "*" &&
    a.toLowerCase() !== "null" &&
    originHost(origin) !== o.host.toLowerCase()
  );
}

/** Host part of an origin ("https://a.b.test:8443/x" → "a.b.test"). */
function originHost(origin: string): string {
  let s = origin.trim();
  const scheme = s.indexOf("://");
  if (scheme !== -1) s = s.slice(scheme + 3);
  const slash = s.indexOf("/");
  if (slash !== -1) s = s.slice(0, slash);
  const colon = s.indexOf(":");
  if (colon !== -1) s = s.slice(0, colon);
  return s.toLowerCase();
}

/** Last two labels — a crude registrable-domain stand-in (good enough passively). */
function apex(host: string): string {
  const parts = host.split(".");
  return parts.length <= 2 ? host : parts.slice(-2).join(".");
}

const hasAcao = (o: Observed): boolean =>
  o.resHeaders.has("access-control-allow-origin");

// --- caching helpers ---
const cacheControl = (o: Observed): string =>
  (o.resHeaders.get("cache-control") ?? "").toLowerCase();

/** The server told caches not to store this (no-store/private/no-cache/Pragma). */
function notCacheable(o: Observed): boolean {
  const c = cacheControl(o);
  const pragma = (o.resHeaders.get("pragma") ?? "").toLowerCase();
  return (
    c.includes("no-store") ||
    c.includes("private") ||
    c.includes("no-cache") ||
    pragma.includes("no-cache")
  );
}

const isPublicCache = (o: Observed): boolean =>
  cacheControl(o).includes("public");

const is2xxBody = (o: Observed): boolean =>
  o.status >= 200 && o.status < 300 && o.resBody !== "";

/** Request looks authenticated — Authorization header or a session-ish cookie. */
function isAuthed(o: Observed): boolean {
  return (
    o.reqHeaders.has("authorization") ||
    o.reqCookies.some((c) => isLikelySessionCookie(c.name))
  );
}

/** Vary names Origin (or `*`), so a cache keys per-origin. */
function variesByOrigin(o: Observed): boolean {
  const v = (o.resHeaders.get("vary") ?? "").toLowerCase();
  return v.includes("origin") || v.trim() === "*";
}

const STATIC_EXT =
  /\.(css|js|mjs|json|png|jpe?g|gif|ico|svg|woff2?|ttf|map|txt|pdf)$/i;

export const corsCacheChecks: Check[] = [
  // ----- §2 CORS -----
  defineCheck(
    {
      id: "cors-acao-reflects-origin",
      title: "CORS reflects the request Origin",
      // Reflection ≠ proof from one request (correct allowlists echo too) → off by default.
      tier: "candidate",
      cwe: ["CWE-346"],
      owasp: ACCESS,
    },
    {
      when: hasAcao,
      run: ({ o, emit }) => {
        if (reflectsOrigin(o))
          emit({
            dedupe: "reflected",
            confidence: "high",
            title: `CORS reflects request Origin ${originHost(originOf(o) ?? "")}`,
            evidence: `\`Access-Control-Allow-Origin\` echoes the request \`Origin\` (${originHost(originOf(o) ?? "")}) verbatim.`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "cors-acao-wildcard",
      title: "CORS allows any origin (ACAO: *)",
      tier: "candidate",
      cwe: ["CWE-942"],
      owasp: MISCONFIG,
    },
    {
      when: hasAcao,
      run: ({ o, emit }) => {
        if ((acaoOf(o) ?? "").trim() === "*")
          emit({
            dedupe: "wildcard",
            confidence: "low",
            evidence:
              "`Access-Control-Allow-Origin: *` (fine for truly public assets, a finding for anything else).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "cors-acao-null",
      title: "CORS allows the null origin",
      tier: "confirmed",
      cwe: ["CWE-346"],
      owasp: ACCESS,
    },
    {
      when: hasAcao,
      run: ({ o, emit }) => {
        if ((acaoOf(o) ?? "").trim().toLowerCase() === "null")
          emit({
            dedupe: "null",
            confidence: "high",
            evidence:
              "`Access-Control-Allow-Origin: null` — any sandboxed iframe can obtain this origin.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "cors-credentials-reflected-origin",
      title: "CORS allows credentials with a reflected/null origin",
      tier: "confirmed",
      cwe: ["CWE-942"],
      owasp: ACCESS,
    },
    {
      when: hasAcao,
      run: ({ o, emit }) => {
        if (
          (o.resHeaders.get("access-control-allow-credentials") ?? "")
            .trim()
            .toLowerCase() !== "true"
        )
          return;
        const acaoLower = (acaoOf(o) ?? "").trim().toLowerCase();
        if (acaoLower === "null")
          emit({
            dedupe: "cred-null",
            confidence: "high",
            evidence:
              "`Access-Control-Allow-Credentials: true` with `Access-Control-Allow-Origin: null` — a `null` origin (sandboxed iframe, `data:`/`file:` document) can read authenticated responses.",
          });
        else if (reflectsOrigin(o))
          // A correct per-origin allowlist ALSO echoes the Origin, so one
          // request can't distinguish it from reflect-any → medium, not high.
          emit({
            dedupe: "cred-reflect",
            confidence: "medium",
            evidence:
              "`Access-Control-Allow-Credentials: true` while echoing the request `Origin`. If the server doesn't strictly allow-list origins, any site can read authenticated responses — but a correct allowlist echoes too, so confirm with the active CORS probe (a rogue Origin being reflected).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "cors-subdomain-trust",
      title: "CORS reflects a sibling subdomain origin",
      tier: "candidate",
      cwe: ["CWE-942"],
      owasp: MISCONFIG,
    },
    {
      when: hasAcao,
      // NOTE: a single pair can't prove *all* subdomains are trusted; this flags
      // one reflected sibling-subdomain origin, which usually means broad trust.
      run: ({ o, emit }) => {
        if (!reflectsOrigin(o)) return;
        const oh = originHost(originOf(o) ?? "");
        if (
          oh !== "" &&
          oh !== o.host.toLowerCase() &&
          apex(oh) === apex(o.host.toLowerCase())
        )
          emit({
            dedupe: "subdomain",
            confidence: "low",
            title: `CORS reflects sibling subdomain ${oh}`,
            evidence: `Reflected origin \`${oh}\` is a sibling subdomain of \`${o.host}\` — subdomain takeover becomes a CORS bypass.`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "cors-insecure-origin-trusted",
      title: "CORS trusts an http:// origin for an https resource",
      tier: "candidate",
      cwe: ["CWE-346"],
      owasp: MISCONFIG,
    },
    {
      when: (o) => o.tls && hasAcao(o),
      run: ({ o, emit }) => {
        const acao = (acaoOf(o) ?? "").trim();
        if (acao !== "*" && /^http:\/\//i.test(acao))
          emit({
            dedupe: "http-origin",
            confidence: "medium",
            title: `CORS trusts cleartext origin ${acao}`,
            evidence: `\`Access-Control-Allow-Origin: ${acao}\` trusts a cleartext origin from a TLS resource (MITM reads the response).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "cors-permissive-methods-headers",
      title: "Over-permissive CORS methods/headers",
      tier: "candidate",
      cwe: ["CWE-942"],
      owasp: MISCONFIG,
    },
    {
      when: (o) =>
        o.resHeaders.has("access-control-allow-methods") ||
        o.resHeaders.has("access-control-allow-headers"),
      run: ({ o, emit }) => {
        const methods = o.resHeaders.get("access-control-allow-methods") ?? "";
        const headers = o.resHeaders.get("access-control-allow-headers") ?? "";
        const which: string[] = [];
        if (methods.includes("*")) which.push("Access-Control-Allow-Methods");
        if (headers.includes("*")) which.push("Access-Control-Allow-Headers");
        if (which.length > 0)
          emit({
            dedupe: "wildcard",
            confidence: "low",
            title: `Over-permissive CORS: ${which.join(", ")} set to *`,
            evidence: `\`${which.join("` + `")}: *\` — all methods/headers allowed cross-origin.`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "cors-crossdomain-policy-wildcard",
      title: "Wildcard Flash/Silverlight cross-domain policy",
      tier: "confirmed",
      cwe: ["CWE-942"],
      owasp: MISCONFIG,
    },
    {
      when: (o) =>
        /\/(crossdomain|clientaccesspolicy)\.xml$/i.test(o.path) &&
        o.resBody !== "",
      run: ({ o, emit }) => {
        // crossdomain.xml: <allow-access-from domain="*"/>; clientaccesspolicy.xml: <domain uri="*"/>
        if (/(?:domain|uri)\s*=\s*"\*"/i.test(o.resBody))
          emit({
            dedupe: "wildcard",
            confidence: "high",
            title: `Wildcard cross-domain policy at ${o.path}`,
            evidence: `\`${o.path}\` allows any domain (\`*\`) — legacy Flash/Silverlight cross-origin read.`,
          });
      },
    },
  ),
  // ----- §4 Caching -----
  defineCheck(
    {
      id: "cache-sensitive-cacheable",
      title: "Authenticated response is cacheable",
      tier: "candidate",
      cwe: ["CWE-525"],
      owasp: "A04:2021 Insecure Design",
    },
    {
      when: (o) => isAuthed(o) && is2xxBody(o) && (o.isHtml || o.isJson),
      run: ({ o, emit }) => {
        if (notCacheable(o)) return;
        const pub = isPublicCache(o);
        emit({
          dedupe: pub ? "public" : "missing",
          confidence: pub ? "medium" : "low",
          evidence: pub
            ? "Authenticated response marked `Cache-Control: public` — shared caches may store private data."
            : "Authenticated response has no `no-store`/`private` — may be stored by a shared/browser cache.",
        });
      },
    },
  ),
  defineCheck(
    {
      id: "cache-deception-shape",
      title: "Web cache deception shape",
      tier: "candidate",
      cwe: ["CWE-525"],
      owasp: MISCONFIG,
    },
    {
      // NOTE: real exploitation needs a caching layer we can't see; this is the
      // passive shape — a dynamic HTML body served at a static-looking path.
      when: (o) => STATIC_EXT.test(o.path) && o.isHtml && o.resBody !== "",
      run: ({ o, emit }) => {
        if (notCacheable(o)) return;
        emit({
          dedupe: o.path,
          confidence: "low",
          title: `HTML served at static-looking path ${o.path}`,
          evidence: `HTML body served at static-looking path \`${o.path}\` without \`no-store\` — web-cache-deception shape.`,
        });
      },
    },
  ),
  defineCheck(
    {
      id: "cache-varying-param-no-vary",
      title: "Cacheable response to a query, no Vary",
      tier: "candidate",
      cwe: ["CWE-524"],
      owasp: MISCONFIG,
    },
    {
      // NOTE: can't confirm the response is user-specific from one pair; flags the
      // risky combo of an explicitly public response to a query with no Vary.
      when: (o) => o.query.length > 0 && is2xxBody(o),
      run: ({ o, emit }) => {
        if (isPublicCache(o) && !o.resHeaders.has("vary"))
          emit({
            dedupe: "no-vary",
            confidence: "low",
            evidence:
              "`Cache-Control: public` response to a query string with no `Vary` — per-user content may be served to others.",
          });
      },
    },
  ),
  // ----- §24b CORS -----
  defineCheck(
    {
      id: "cors-reflected-no-vary",
      title: "Reflected CORS origin without Vary (cache poisoning)",
      tier: "candidate",
      cwe: ["CWE-346"],
      owasp: MISCONFIG,
    },
    {
      when: hasAcao,
      run: ({ o, emit }) => {
        if (reflectsOrigin(o) && !variesByOrigin(o) && !notCacheable(o))
          emit({
            dedupe: "cache",
            confidence: "low",
            evidence:
              "Reflected `Access-Control-Allow-Origin` is cacheable with no `Vary: Origin` — a cache may serve one origin's ACAO to another.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "cors-private-network",
      title: "CORS allows Private Network Access",
      tier: "candidate",
      cwe: ["CWE-346"],
      owasp: MISCONFIG,
    },
    {
      when: (o) => o.resHeaders.has("access-control-allow-private-network"),
      run: ({ o, emit }) => {
        if (
          (o.resHeaders.get("access-control-allow-private-network") ?? "")
            .trim()
            .toLowerCase() === "true"
        )
          emit({
            dedupe: "pna",
            confidence: "medium",
            evidence:
              "`Access-Control-Allow-Private-Network: true` — a public site can reach this private/internal resource.",
          });
      },
    },
  ),
];
