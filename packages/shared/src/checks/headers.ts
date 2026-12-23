/**
 * §1 Response security headers & policy. Template family — copy this style for
 * the other families: one `defineCheck` per row, a cheap `when`, a small `run`
 * that calls `emit`. IDs match CHECKS.md.
 */
import { BYPASS_HOSTS, NEEDS_EVAL_HOSTS } from "../data/csp-bypass-hosts";
import { defineCheck } from "../define";
import type { Check, Observed } from "../types";

const html = (o: Observed): boolean => o.isHtml && o.resBody !== "";

/** Every valid CSP directive name (CSP3 + still-shipped deprecated ones). A
 * first token outside this set is a typo/unknown directive the browser drops. */
const VALID_DIRECTIVES: ReadonlySet<string> = new Set([
  "child-src",
  "connect-src",
  "default-src",
  "font-src",
  "frame-src",
  "img-src",
  "manifest-src",
  "media-src",
  "object-src",
  "prefetch-src",
  "script-src",
  "script-src-attr",
  "script-src-elem",
  "style-src",
  "style-src-attr",
  "style-src-elem",
  "worker-src",
  "fenced-frame-src",
  "base-uri",
  "sandbox",
  "plugin-types",
  "form-action",
  "frame-ancestors",
  "navigate-to",
  "report-to",
  "report-uri",
  "upgrade-insecure-requests",
  "block-all-mixed-content",
  "trusted-types",
  "require-trusted-types-for",
  "require-sri-for",
  "referrer",
  "reflected-xss",
  "webrtc",
  "disown-opener",
]);

/** A source expression that makes a fetch directive effectively wide open:
 * a bare `*`, a bare scheme (`https:`…), or a host-wildcard (`https://*`,
 * `//*`) — but NOT a subdomain wildcard like `https://*.cdn.example`. */
function isUntrustedSource(token: string): boolean {
  return (
    token === "*" ||
    /^(?:https?|data|blob|filesystem|mediastream):$/.test(token) ||
    /^(?:https?:)?\/\/\*(?:$|[:/])/.test(token)
  );
}

/** True if the token is a `*.`-prefixed subdomain wildcard (after any scheme). */
function isWildcardHost(token: string): boolean {
  return /(?:^|\/\/)\*\./.test(token);
}

/** Host of a CSP source expression, or undefined for a keyword/scheme/wildcard.
 * A leading `*.` is stripped, so `*.googleapis.com` → `googleapis.com`; pair
 * with isWildcardHost() to match it against a set of concrete subdomains. */
function sourceHost(token: string): string | undefined {
  if (token.startsWith("'")) return undefined; // 'self' etc.
  if (/^[a-z][a-z0-9+.-]*:$/.test(token)) return undefined; // bare scheme https:
  let t = token.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").replace(/^\/\//, "");
  t = t.replace(/^\*\./, "").split(/[/:]/)[0] ?? "";
  return t === "" || t === "*" || t.endsWith(":") ? undefined : t;
}

/** Lower-cased tokens of a CSP directive (script-src, with default-src fallback). */
function cspDirective(csp: string, name: string): string[] | undefined {
  for (const part of csp.split(";")) {
    const toks = part.trim().split(/\s+/);
    const dir = (toks[0] ?? "").toLowerCase();
    if (dir === name) return toks.slice(1).map((t) => t.toLowerCase());
  }
  return undefined;
}
function scriptSrc(csp: string): string[] | undefined {
  return cspDirective(csp, "script-src") ?? cspDirective(csp, "default-src");
}

export const headerChecks: Check[] = [
  defineCheck(
    {
      id: "csp-missing",
      title: "Missing Content-Security-Policy",
      tier: "confirmed",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: html,
      run: ({ o, emit }) => {
        if (!o.resHeaders.has("content-security-policy"))
          emit({
            dedupe: "html",
            confidence: "high",
            evidence: "No `Content-Security-Policy` on an HTML response.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "csp-report-only-only",
      title: "CSP is report-only (not enforced)",
      tier: "confirmed",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: html,
      run: ({ o, emit }) => {
        if (
          o.resHeaders.has("content-security-policy-report-only") &&
          !o.resHeaders.has("content-security-policy")
        )
          emit({
            dedupe: "ro",
            confidence: "high",
            evidence:
              "Only `Content-Security-Policy-Report-Only` is present; nothing is enforced.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "csp-unsafe-inline",
      title: "CSP allows 'unsafe-inline' scripts",
      tier: "confirmed",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const csp = o.resHeaders.get("content-security-policy");
        if (csp === undefined) return;
        const s = scriptSrc(csp);
        if (
          s &&
          s.includes("'unsafe-inline'") &&
          !s.some((t) => t.startsWith("'nonce-") || t.startsWith("'sha"))
        )
          emit({
            dedupe: "unsafe-inline",
            confidence: "high",
            evidence:
              "`script-src` allows `'unsafe-inline'` with no nonce/hash.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "csp-unsafe-eval",
      title: "CSP allows 'unsafe-eval'",
      tier: "confirmed",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const csp = o.resHeaders.get("content-security-policy");
        if (csp === undefined) return;
        if (scriptSrc(csp)?.includes("'unsafe-eval'") === true)
          emit({
            dedupe: "unsafe-eval",
            confidence: "high",
            evidence: "`script-src` allows `'unsafe-eval'`.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "csp-allowlisted-scripts",
      title: "CSP script-src allow-lists a known bypass host",
      tier: "confirmed",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const csp = o.resHeaders.get("content-security-policy");
        if (csp === undefined) return;
        const s = scriptSrc(csp);
        if (!s) return;
        const hasEval = s.includes("'unsafe-eval'");
        for (const tok of s) {
          const host = sourceHost(tok);
          if (host === undefined) continue;
          // A wildcard parent (`*.googleapis.com`) covers every listed
          // subdomain, so match it by suffix as well as exact host.
          const wild = isWildcardHost(tok);
          const inSet = (set: ReadonlySet<string>): boolean =>
            set.has(host) ||
            (wild && [...set].some((b) => b.endsWith("." + host)));
          const bypass =
            inSet(BYPASS_HOSTS) || (hasEval && inSet(NEEDS_EVAL_HOSTS));
          if (bypass)
            emit({
              dedupe: host,
              confidence: "high",
              evidence: `CSP \`script-src\` allow-lists \`${host}\`, which serves JSONP/Angular that can be abused to run arbitrary script despite the policy.`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "csp-malformed-syntax",
      title: "CSP contains an unknown directive",
      tier: "confirmed",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const csp = o.resHeaders.get("content-security-policy");
        if (csp === undefined) return;
        for (const part of csp.split(";")) {
          const name = (part.trim().split(/\s+/)[0] ?? "").toLowerCase();
          if (name !== "" && !VALID_DIRECTIVES.has(name))
            emit({
              dedupe: name,
              confidence: "high",
              evidence: `CSP has an unknown directive \`${name}\`; browsers ignore unrecognised directives, so its intended protection is absent (likely a typo).`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "csp-untrusted-script",
      title: "CSP script-src allows an untrusted wildcard/scheme",
      tier: "confirmed",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const csp = o.resHeaders.get("content-security-policy");
        if (csp === undefined) return;
        const s = scriptSrc(csp);
        if (!s) return;
        const bad = s.filter(isUntrustedSource);
        if (bad.length > 0)
          emit({
            dedupe: "untrusted-script",
            confidence: "high",
            evidence: `CSP \`script-src\` allows \`${bad.join("` `")}\`, letting script load from any origin.`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "csp-untrusted-style",
      // style injection is lower impact and inline style is often required, so
      // candidate (off by default) and only the wide-open sources.
      title: "CSP style-src allows an untrusted wildcard/scheme",
      tier: "candidate",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const csp = o.resHeaders.get("content-security-policy");
        if (csp === undefined) return;
        const s =
          cspDirective(csp, "style-src") ?? cspDirective(csp, "default-src");
        if (!s) return;
        const bad = s.filter(isUntrustedSource);
        if (bad.length > 0)
          emit({
            dedupe: "untrusted-style",
            confidence: "low",
            evidence: `CSP \`style-src\` allows \`${bad.join("` `")}\`, letting styles load from any origin.`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "clickjacking-missing",
      title: "No clickjacking protection",
      tier: "confirmed",
      cwe: ["CWE-1021"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: html,
      run: ({ o, emit }) => {
        const csp = o.resHeaders.get("content-security-policy") ?? "";
        const hasFA = /frame-ancestors/i.test(csp);
        if (!o.resHeaders.has("x-frame-options") && !hasFA)
          emit({
            dedupe: "html",
            confidence: "high",
            evidence:
              "HTML response has neither `X-Frame-Options` nor CSP `frame-ancestors`.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "xfo-weak",
      title: "Weak or invalid X-Frame-Options",
      tier: "confirmed",
      cwe: ["CWE-1021"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const v = o.resHeaders.get("x-frame-options");
        if (v === undefined) return;
        const u = v.trim().toUpperCase();
        if (u !== "DENY" && u !== "SAMEORIGIN")
          emit({
            dedupe: v,
            confidence: "high",
            title: `X-Frame-Options: ${v.trim()} is not DENY/SAMEORIGIN`,
            evidence: `\`X-Frame-Options: ${v}\` is not DENY/SAMEORIGIN (ALLOW-FROM is deprecated).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "xcto-missing",
      title: "Missing X-Content-Type-Options: nosniff",
      tier: "confirmed",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: html,
      run: ({ o, emit }) => {
        const v = o.resHeaders.get("x-content-type-options");
        if (v === undefined || v.trim().toLowerCase() !== "nosniff")
          emit({
            dedupe: "html",
            confidence: "high",
            evidence: "No `X-Content-Type-Options: nosniff`.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hsts-missing",
      title: "Missing HSTS on HTTPS",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) => o.tls,
      run: ({ o, emit }) => {
        if (!o.resHeaders.has("strict-transport-security"))
          emit({
            dedupe: "host",
            confidence: "high",
            evidence: "No `Strict-Transport-Security` on a TLS response.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hsts-weak",
      title: "Weak HSTS policy",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) => o.tls,
      run: ({ o, emit }) => {
        const v = o.resHeaders.get("strict-transport-security");
        if (v === undefined) return;
        const m = /max-age\s*=\s*(\d+)/i.exec(v);
        const age = m ? Number(m[1]) : 0;
        // Only the short/zero max-age is a real weakness; a missing
        // includeSubDomains is a common deliberate choice, not flagged here.
        if (age < 31536000)
          emit({
            dedupe: v,
            confidence: "high",
            title: `Weak HSTS — max-age ${age}s is below 1 year`,
            evidence: `Weak HSTS (\`${v}\`): max-age is below the recommended 31536000 (1 year).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hsts-over-http",
      title: "HSTS sent over plain HTTP (ignored)",
      tier: "info",
      cwe: ["CWE-319"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) => !o.tls,
      run: ({ o, emit }) => {
        if (o.resHeaders.has("strict-transport-security"))
          emit({
            dedupe: "host",
            confidence: "medium",
            evidence:
              "`Strict-Transport-Security` on an http:// response is ignored by browsers.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "referrer-policy-missing",
      title: "Missing or weak Referrer-Policy",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: html,
      run: ({ o, emit }) => {
        const v = o.resHeaders.get("referrer-policy");
        if (v === undefined)
          emit({
            dedupe: "missing",
            confidence: "low",
            evidence: "No `Referrer-Policy` on an HTML response.",
          });
        else if (/unsafe-url/i.test(v))
          emit({
            dedupe: v,
            confidence: "medium",
            title: `Referrer-Policy: ${v.trim()} leaks full URLs cross-origin`,
            evidence: `\`Referrer-Policy: ${v}\` leaks full URLs cross-origin.`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "permissions-policy-missing",
      title: "Missing Permissions-Policy",
      tier: "info",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: html,
      run: ({ o, emit }) => {
        if (
          !o.resHeaders.has("permissions-policy") &&
          !o.resHeaders.has("feature-policy")
        )
          emit({
            dedupe: "html",
            confidence: "low",
            evidence: "No `Permissions-Policy` on an HTML response.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "xss-protection-enabled",
      title: "X-XSS-Protection enabled (should be 0)",
      tier: "info",
      cwe: ["CWE-693"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const v = o.resHeaders.get("x-xss-protection");
        if (v !== undefined && /^\s*1/.test(v))
          emit({
            dedupe: v,
            confidence: "low",
            title: `X-XSS-Protection: ${v.trim()} enabled (should be 0)`,
            evidence: `\`X-XSS-Protection: ${v}\` — the legacy auditor can enable XS-Leaks; modern guidance is \`0\`.`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "content-type-missing",
      title: "Response has no Content-Type",
      tier: "confirmed",
      cwe: ["CWE-345"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        if (
          o.resBody !== "" &&
          o.mime === "" &&
          o.status >= 200 &&
          o.status < 300
        )
          emit({
            dedupe: "ct",
            confidence: "medium",
            evidence: "Response has a body but no `Content-Type`.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "content-type-mismatch",
      title: "Content-Type does not match the body (sniffable)",
      tier: "confirmed",
      cwe: ["CWE-436"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        if (o.resBody === "" || o.status < 200 || o.status >= 400) return;
        const head = o.resBody.slice(0, 256).trimStart().toLowerCase();
        // JSON that is actually markup: a JSON body never starts with `<`.
        if (o.mime === "application/json" && head.startsWith("<")) {
          emit({
            dedupe: "ctm-json",
            confidence: "medium",
            title: "Declared application/json but body is HTML",
            evidence:
              "Declared `application/json` but the body begins with markup (`<`). A JSON endpoint returning HTML can be sniffed/rendered as HTML (content-type confusion).",
          });
          return;
        }
        // An HTML document served under a non-HTML type → sniff-to-HTML (XSS if
        // `X-Content-Type-Options: nosniff` is absent).
        const looksHtml =
          head.startsWith("<!doctype html") ||
          head.startsWith("<html") ||
          head.startsWith("<script");
        if (
          looksHtml &&
          (o.mime === "text/plain" ||
            o.mime === "application/octet-stream" ||
            o.mime.startsWith("image/"))
        )
          emit({
            dedupe: "ctm-html",
            confidence: "medium",
            title: `Declared ${o.mime} but body is an HTML document`,
            evidence: `Declared \`${o.mime}\` but the body is an HTML document — browsers may sniff it as HTML (content-type confusion; XSS if \`X-Content-Type-Options: nosniff\` is absent).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "content-type-html-no-charset",
      title: "HTML response declares no charset",
      // Default-off: a missing charset is common and usually harmless (modern
      // browsers default to UTF-8); the risk is legacy charset-sniffing (UTF-7).
      tier: "candidate",
      cwe: ["CWE-116"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: html,
      run: ({ o, emit }) => {
        const ct = (o.resHeaders.get("content-type") ?? "").toLowerCase();
        if (ct.includes("charset=")) return;
        // No header charset: also accept a <meta charset> / http-equiv in the body.
        const headTag = o.resBody.slice(0, 2048).toLowerCase();
        if (
          /<meta\s+charset=/.test(headTag) ||
          /<meta\s+http-equiv=["']?content-type["']?[^>]*charset=/.test(headTag)
        )
          return;
        emit({
          dedupe: "ct-charset",
          confidence: "low",
          evidence:
            "`text/html` response declares no charset (neither header nor `<meta>`), allowing legacy charset sniffing.",
        });
      },
    },
  ),
];
