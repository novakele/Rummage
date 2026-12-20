/**
 * §24 Client-side & content (HTML/JS bodies), §24b modern response headers, and
 * §24b API-security heuristics. Same shape as headers.ts: one `defineCheck` per
 * CHECKS.md row, a cheap `when`, a small `run` that calls `emit`.
 *
 * Deliberately does NOT re-implement anything already in headers.ts (CSP family,
 * clickjacking/XFO, nosniff, HSTS, Referrer-Policy, Permissions-Policy *presence*,
 * X-XSS-Protection, Content-Type). These are the net-new rows only.
 *
 * Pure code: string/RegExp only — no network, no DOM, no Node globals.
 */
import { defineCheck } from "../define";
import { hashValue, isLikelySessionCookie } from "../helpers";
import type { Check, Observed } from "../types";

const A01 = "A01:2021 Broken Access Control";
const A02 = "A02:2021 Cryptographic Failures";
const A03 = "A03:2021 Injection";
const A04 = "A04:2021 Insecure Design";
const A05 = "A05:2021 Security Misconfiguration";
const A07 = "A07:2021 Identification and Authentication Failures";
const A08 = "A08:2021 Software and Data Integrity Failures";
const A09 = "A09:2021 Security Logging and Monitoring Failures";

// --- gates -----------------------------------------------------------------
const htmlBody = (o: Observed): boolean => o.isHtml && o.resBody !== "";
const codeBody = (o: Observed): boolean =>
  (o.isHtml || o.isJs) && o.resBody !== "";
const jsonBody = (o: Observed): boolean => o.isJson && o.resBody !== "";

// --- small tag/url helpers (no `new URL`, regex only) ----------------------
/** Host of an absolute or protocol-relative URL, lower-cased, port stripped. */
function urlHost(url: string): string | undefined {
  const m = /^(?:https?:)?\/\/([^/?#]+)/i.exec(url);
  if (m === null) return undefined;
  return (m[1] ?? "").toLowerCase().split(":")[0];
}
/** True for an absolute/protocol-relative URL whose host differs from `host`. */
function isCrossOrigin(url: string, host: string): boolean {
  const h = urlHost(url);
  return h !== undefined && h !== host.toLowerCase();
}
function eachTag(body: string, name: string, fn: (tag: string) => void): void {
  for (const m of body.matchAll(new RegExp(`<${name}\\b[^>]*>`, "gi")))
    fn(m[0] ?? "");
}
/** Value of an HTML attribute within a single tag string, or undefined. */
function attr(tag: string, name: string): string | undefined {
  const m = new RegExp(
    `\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`,
    "i",
  ).exec(tag);
  if (m === null) return undefined;
  return m[1] ?? m[2] ?? m[3] ?? "";
}
function hasAttr(tag: string, name: string): boolean {
  return new RegExp(`\\b${name}\\b`, "i").test(tag);
}

const BAD_SCRIPT_HOSTS = new Set([
  "polyfill.io",
  "cdn.polyfill.io",
  "polyfill.com",
  "bootcss.com",
  "cdn.bootcss.com",
  "staticfile.org",
  "cdn.staticfile.org",
]);

const DOM_SINK_RE =
  /document\.write(?:ln)?\s*\(|\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|dangerouslySetInnerHTML|\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*["'`]|setInterval\s*\(\s*["'`]/;
const DOM_SOURCE_RE =
  /location\.hash|location\.search|location\.href|document\.URL|document\.documentURI|document\.referrer|window\.name|location\[/;
const DOM_REDIRECT_SINK_RE =
  /\blocation\s*=|\blocation\.href\s*=|location\.assign\s*\(|location\.replace\s*\(|window\.open\s*\(/;

export const clientsideChecks: Check[] = [
  // ======================= §24 client-side =================================
  defineCheck(
    {
      id: "client-cdn-script-no-sri",
      title: "Cross-domain script include (no SRI)",
      tier: "candidate",
      cwe: ["CWE-829"],
      owasp: A08,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        eachTag(o.resBody, "script", (tag) => {
          const src = attr(tag, "src");
          if (
            src !== undefined &&
            isCrossOrigin(src, o.host) &&
            !hasAttr(tag, "integrity")
          )
            emit({
              dedupe: hashValue(urlHost(src) ?? src),
              confidence: "medium",
              evidence: `Cross-origin \`<script>\` from \`${urlHost(src) ?? src}\` has no \`integrity\` (SRI).`,
            });
        });
      },
    },
  ),
  defineCheck(
    {
      id: "client-sri-weak-hash",
      title: "SRI weak hash",
      tier: "info",
      cwe: ["CWE-328"],
      owasp: A08,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        if (/\bintegrity\s*=\s*["'](?:[^"']*\s)?(?:sha1|md5)-/i.test(o.resBody))
          emit({
            dedupe: "weak-sri",
            confidence: "low",
            evidence: "An `integrity` attribute uses a weak hash (sha1/md5).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "client-malicious-script-host",
      title: "Known-malicious/abandoned script host",
      tier: "confirmed",
      cwe: ["CWE-829"],
      owasp: A08,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        eachTag(o.resBody, "script", (tag) => {
          const src = attr(tag, "src");
          const h = src === undefined ? undefined : urlHost(src);
          if (h !== undefined && BAD_SCRIPT_HOSTS.has(h))
            emit({
              dedupe: h,
              confidence: "high",
              evidence: `Script loaded from \`${h}\`, a known-compromised/abandoned supply-chain host.`,
            });
        });
      },
    },
  ),
  defineCheck(
    {
      id: "client-target-blank-noopener",
      title: "Reverse tabnabbing",
      tier: "info",
      cwe: ["CWE-1022"],
      owasp: A05,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        eachTag(o.resBody, "a", (tag) => {
          const target = attr(tag, "target");
          if (target === undefined || target.toLowerCase() !== "_blank") return;
          const rel = (attr(tag, "rel") ?? "").toLowerCase();
          if (!/noopener|noreferrer/.test(rel))
            emit({
              dedupe: "tabnabbing",
              confidence: "low",
              evidence: '`target="_blank"` link without `rel="noopener"`.',
            });
        });
      },
    },
  ),
  defineCheck(
    {
      id: "client-dom-xss-sink",
      title: "DOM XSS sink present",
      tier: "candidate",
      cwe: ["CWE-79"],
      owasp: A03,
    },
    {
      when: codeBody,
      run: ({ o, emit }) => {
        const m = DOM_SINK_RE.exec(o.resBody);
        if (m !== null)
          emit({
            dedupe: "dom-sink",
            confidence: "low",
            evidence: `Dangerous DOM sink in served code (e.g. \`${(m[0] ?? "").trim()}\`).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "client-dom-xss-source-sink",
      title: "DOM XSS source→sink",
      tier: "candidate",
      cwe: ["CWE-79"],
      owasp: A03,
    },
    {
      when: codeBody,
      run: ({ o, emit }) => {
        if (DOM_SOURCE_RE.test(o.resBody) && DOM_SINK_RE.test(o.resBody))
          emit({
            dedupe: "src-sink",
            confidence: "low",
            // NOTE: co-presence, not data-flow — candidate/low on purpose.
            evidence:
              "A DOM XSS source (location/document.URL/name) and a sink both appear in served code.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "client-dom-open-redirect",
      title: "DOM open-redirect sink",
      tier: "candidate",
      cwe: ["CWE-601"],
      owasp: A01,
    },
    {
      when: codeBody,
      run: ({ o, emit }) => {
        if (
          DOM_SOURCE_RE.test(o.resBody) &&
          DOM_REDIRECT_SINK_RE.test(o.resBody)
        )
          emit({
            dedupe: "dom-redirect",
            confidence: "low",
            evidence:
              "A navigation sink (`location=`/`location.assign`) is fed near a URL-derived source.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "client-postmessage-wildcard",
      title: "postMessage to wildcard target",
      tier: "candidate",
      cwe: ["CWE-345"],
      owasp: A05,
    },
    {
      when: codeBody,
      run: ({ o, emit }) => {
        if (/\.postMessage\s*\([^)]*,\s*['"]\*['"]\s*\)/.test(o.resBody))
          emit({
            dedupe: "pm-wildcard",
            confidence: "medium",
            evidence: "`postMessage(data, '*')` — any origin can receive it.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "client-postmessage-no-origin",
      title: "postMessage without origin check",
      tier: "candidate",
      cwe: ["CWE-345"],
      owasp: A08,
    },
    {
      when: codeBody,
      run: ({ o, emit }) => {
        if (
          /addEventListener\s*\(\s*['"]message['"]/.test(o.resBody) &&
          !/\.origin\b/.test(o.resBody)
        )
          emit({
            dedupe: "pm-no-origin",
            confidence: "low",
            evidence:
              "A `message` listener is registered with no `.origin` check in the served code.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "client-js-uri-sink",
      title: "`javascript:`/`data:` sink",
      tier: "candidate",
      cwe: ["CWE-79"],
      owasp: A03,
    },
    {
      when: codeBody,
      run: ({ o, emit }) => {
        if (
          /(?:href|src)\s*=\s*["']?\s*(?:javascript:|data:text\/html)/i.test(
            o.resBody,
          )
        )
          emit({
            dedupe: "js-uri",
            confidence: "low",
            evidence:
              "`href`/`src` set to a `javascript:`/`data:text/html` URI.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "client-inline-event-handler",
      title: "Inline event handler in HTML",
      tier: "info",
      cwe: ["CWE-79"],
      owasp: A03,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        // NOTE: not a distinct CHECKS.md row — the §24 "inline event handlers"
        // surface item; info/noisy, default-off.
        if (
          /\son(?:click|error|load|mouseover|mouseout|submit|focus|blur|change|input|keydown|keyup|keypress|dblclick|contextmenu)\s*=\s*["']/i.test(
            o.resBody,
          )
        )
          emit({
            dedupe: "inline-handler",
            confidence: "low",
            evidence:
              "Inline event-handler attribute (e.g. `onclick=`) in served HTML.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "client-storage-token",
      title: "Browser storage of token/PII",
      tier: "candidate",
      cwe: ["CWE-922"],
      owasp: A07,
    },
    {
      when: codeBody,
      run: ({ o, emit }) => {
        const re =
          /(?:local|session)Storage\.(?:setItem\s*\(\s*["']([^"']+)["']|([A-Za-z_$][\w$]*)\s*=)/gi;
        for (const m of o.resBody.matchAll(re)) {
          const key = m[1] ?? m[2] ?? "";
          if (
            /token|jwt|auth|secret|session|password|passwd|apikey|api[_-]?key|credential|access[_-]?key|bearer/i.test(
              key,
            )
          ) {
            emit({
              dedupe: hashValue(key.toLowerCase()),
              confidence: "low",
              evidence: `Token-like value stored in web storage under key \`${key}\`.`,
            });
            break;
          }
        }
      },
    },
  ),
  defineCheck(
    {
      id: "client-iframe-no-sandbox",
      title: "Insecure iframe (no sandbox)",
      tier: "candidate",
      cwe: ["CWE-1021"],
      owasp: A05,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        eachTag(o.resBody, "iframe", (tag) => {
          const src = attr(tag, "src");
          if (
            src !== undefined &&
            isCrossOrigin(src, o.host) &&
            !hasAttr(tag, "sandbox")
          )
            emit({
              dedupe: hashValue(urlHost(src) ?? src),
              confidence: "low",
              evidence: `Cross-origin \`<iframe>\` from \`${urlHost(src) ?? src}\` without \`sandbox\`.`,
            });
        });
      },
    },
  ),
  defineCheck(
    {
      id: "client-mixed-content",
      title: "Mixed content",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: A02,
    },
    {
      when: (o) => o.tls && htmlBody(o),
      run: ({ o, emit }) => {
        const m = /(?:src|href)\s*=\s*["']?(http:\/\/[^"'\s>]+)/i.exec(
          o.resBody,
        );
        if (m !== null)
          emit({
            dedupe: "mixed",
            confidence: "high",
            evidence: `HTTPS page references an \`http://\` subresource (\`${urlHost(m[1] ?? "") ?? m[1]}\`).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "client-form-action-http",
      title: "Form posts to http://",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: A02,
    },
    {
      when: (o) => o.tls && htmlBody(o),
      run: ({ o, emit }) => {
        eachTag(o.resBody, "form", (tag) => {
          const action = attr(tag, "action");
          if (action !== undefined && /^http:\/\//i.test(action))
            emit({
              dedupe: "form-http",
              confidence: "high",
              evidence: `\`<form action="${urlHost(action) ?? action}">\` submits over cleartext http.`,
            });
        });
      },
    },
  ),
  defineCheck(
    {
      id: "client-sensitive-form-get",
      title: "Sensitive form via GET",
      tier: "candidate",
      cwe: ["CWE-598"],
      owasp: A04,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        if (
          /<form\b[^>]*\bmethod\s*=\s*["']?get\b/i.test(o.resBody) &&
          /<input\b[^>]*\btype\s*=\s*["']?password/i.test(o.resBody)
        )
          emit({
            dedupe: "form-get-pw",
            confidence: "low",
            evidence:
              "A `<form method=get>` carries a password input (values land in URL/history/logs).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "client-password-autocomplete",
      title: "Password field autocomplete on",
      tier: "info",
      cwe: ["CWE-522"],
      owasp: A07,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        eachTag(o.resBody, "input", (tag) => {
          if (
            /type\s*=\s*["']?password/i.test(tag) &&
            /\bautocomplete\s*=\s*["']?on\b/i.test(tag)
          )
            emit({
              dedupe: "pw-autocomplete",
              confidence: "low",
              // NOTE: #68 — browsers largely ignore this; info only.
              evidence: 'Password input with `autocomplete="on"`.',
            });
        });
      },
    },
  ),
  defineCheck(
    {
      id: "client-hidden-sensitive-field",
      title: "Hidden input carrying a sensitive value",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        // NOTE: not a CHECKS.md row — §24 adversarial add. Excludes csrf/anti-
        // forgery tokens (expected hidden) to cut FP.
        eachTag(o.resBody, "input", (tag) => {
          if (!/type\s*=\s*["']?hidden/i.test(tag)) return;
          const name = (attr(tag, "name") ?? "").toLowerCase();
          const value = attr(tag, "value") ?? "";
          if (/csrf|xsrf|authenticity|nonce|anti.?forgery/.test(name)) return;
          if (
            value !== "" &&
            /password|passwd|secret|apikey|api[_-]?key|private[_-]?key|ssn|card[_-]?number/.test(
              name,
            )
          )
            emit({
              dedupe: hashValue(name),
              confidence: "low",
              evidence: `Hidden form field \`${name}\` carries a sensitive-looking value.`,
            });
        });
      },
    },
  ),
  defineCheck(
    {
      id: "client-html-comment-secret",
      title: "HTML/JS comment with sensitive info",
      tier: "candidate",
      cwe: ["CWE-615"],
      owasp: A05,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        for (const m of o.resBody.matchAll(/<!--([\s\S]*?)-->/g)) {
          const inner = m[1] ?? "";
          const hit =
            /password|passwd|secret|api[_-]?key|access[_-]?key|private key|BEGIN [A-Z ]*PRIVATE KEY|credentials?|AKIA[0-9A-Z]{16}/i.exec(
              inner,
            );
          if (hit !== null) {
            emit({
              dedupe: hashValue(inner),
              confidence: "low",
              // Keyword only — never echo the comment body (may be the secret).
              evidence: `HTML comment mentions a credential keyword (\`${(hit[0] ?? "").toLowerCase()}\`).`,
            });
            break;
          }
        }
      },
    },
  ),
  defineCheck(
    {
      id: "client-importmap-external",
      title: "Import map → untrusted cross-origin module",
      tier: "candidate",
      cwe: ["CWE-829"],
      owasp: A08,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        const m =
          /<script\b[^>]*type\s*=\s*["']importmap["'][^>]*>([\s\S]*?)<\/script>/i.exec(
            o.resBody,
          );
        if (m === null) return;
        const urlMatch = /["'](https?:\/\/[^"']+)["']/i.exec(m[1] ?? "");
        if (urlMatch !== null && isCrossOrigin(urlMatch[1] ?? "", o.host))
          emit({
            dedupe: hashValue(urlHost(urlMatch[1] ?? "") ?? ""),
            confidence: "low",
            evidence: `Import map maps a module to cross-origin \`${urlHost(urlMatch[1] ?? "") ?? ""}\` (no SRI possible).`,
          });
      },
    },
  ),

  // ==================== §24b modern response headers =======================
  defineCheck(
    {
      id: "hdr-cross-origin-isolation-missing",
      title: "Missing COOP/COEP/CORP",
      tier: "info",
      cwe: ["CWE-693"],
      owasp: A05,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        if (!o.resHeaders.has("cross-origin-opener-policy"))
          emit({
            dedupe: "html",
            confidence: "low",
            evidence:
              "No `Cross-Origin-Opener-Policy` (site is not cross-origin isolated; see also COEP/CORP).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hdr-obsolete-security-header",
      title: "Obsolete/edge hardening headers",
      tier: "info",
      cwe: ["CWE-16", "CWE-693"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        if (o.resHeaders.has("expect-ct"))
          emit({
            dedupe: "expect-ct",
            confidence: "low",
            evidence: "`Expect-CT` is obsolete and ignored by modern browsers.",
          });
        if (
          o.resHeaders.has("public-key-pins") ||
          o.resHeaders.has("public-key-pins-report-only")
        )
          emit({
            dedupe: "pkp",
            confidence: "low",
            evidence:
              "`Public-Key-Pins` (HPKP) is obsolete and removed from browsers.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hdr-timing-allow-origin-wildcard",
      title: "`Timing-Allow-Origin: *`",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        if (o.resHeaders.get("timing-allow-origin")?.trim() === "*")
          emit({
            dedupe: "tao",
            confidence: "low",
            evidence:
              "`Timing-Allow-Origin: *` exposes resource timing cross-origin (XS-Leaks).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hdr-permissions-policy-wildcard",
      title: "Permissions-Policy grants sensitive feature to `*`",
      tier: "info",
      cwe: ["CWE-693"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        const v = o.resHeaders.get("permissions-policy");
        if (v === undefined) return;
        const m =
          /(geolocation|camera|microphone|payment|usb|midi|magnetometer|accelerometer|gyroscope)\s*=\s*\*/i.exec(
            v,
          );
        if (m !== null)
          emit({
            dedupe: hashValue((m[1] ?? "").toLowerCase()),
            confidence: "low",
            evidence: `\`Permissions-Policy\` grants \`${(m[1] ?? "").toLowerCase()}\` to all origins (\`*\`).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hdr-csp-meta-only",
      title: "CSP delivered via `<meta>` only",
      tier: "info",
      cwe: ["CWE-693"],
      owasp: A05,
    },
    {
      when: htmlBody,
      run: ({ o, emit }) => {
        if (
          !o.resHeaders.has("content-security-policy") &&
          /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy/i.test(
            o.resBody,
          )
        )
          emit({
            dedupe: "meta-csp",
            confidence: "medium",
            evidence:
              "CSP is set via `<meta>` only — `frame-ancestors`, `report-uri` and `sandbox` are silently ignored.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hdr-csp-missing-form-action",
      title: "CSP missing `form-action`",
      tier: "candidate",
      cwe: ["CWE-693"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        const csp = o.resHeaders.get("content-security-policy");
        // form-action does NOT fall back to default-src, so this is a real gap.
        if (csp !== undefined && !/form-action/i.test(csp))
          emit({
            dedupe: "no-form-action",
            confidence: "low",
            evidence:
              "CSP has no `form-action` directive (not covered by default-src) — form-hijack risk.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hdr-csp-missing-trusted-types",
      title: "CSP missing Trusted-Types",
      tier: "info",
      cwe: ["CWE-79"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        const csp = o.resHeaders.get("content-security-policy");
        if (csp !== undefined && !/require-trusted-types-for/i.test(csp))
          emit({
            dedupe: "no-tt",
            confidence: "low",
            evidence:
              "CSP has no `require-trusted-types-for 'script'` (no DOM-XSS sink hardening).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hdr-clear-site-data-logout",
      title: "Clear-Site-Data absent on logout",
      tier: "candidate",
      cwe: ["CWE-613"],
      owasp: A05,
    },
    {
      when: (o) =>
        /logout|signout|sign-out|log-out/i.test(o.path) &&
        o.status >= 200 &&
        o.status < 400,
      run: ({ o, emit }) => {
        if (!o.resHeaders.has("clear-site-data"))
          emit({
            dedupe: "no-csd",
            confidence: "low",
            evidence:
              "Logout response has no `Clear-Site-Data` to purge cookies/storage.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hdr-server-timing-leak",
      title: "Server-Timing backend leak",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        const v = o.resHeaders.get("server-timing");
        if (
          v !== undefined &&
          /\b(db|sql|cache|backend|render|app|redis|mongo)\b/i.test(v)
        )
          emit({
            dedupe: "server-timing",
            confidence: "low",
            evidence:
              "`Server-Timing` exposes backend/DB/cache metric names or timings.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "hdr-sensitive-cacheable",
      title: "Sensitive/authenticated response cacheable",
      tier: "candidate",
      cwe: ["CWE-525"],
      owasp: A04,
    },
    {
      when: (o) => (o.isHtml || o.isJson) && o.resBody !== "",
      run: ({ o, emit }) => {
        const authed =
          o.reqHeaders.has("authorization") ||
          o.setCookies.some((c) => isLikelySessionCookie(c.name));
        if (!authed) return;
        const cc = o.resHeaders.get("cache-control");
        if (cc === undefined || (!/no-store/i.test(cc) && !/private/i.test(cc)))
          emit({
            dedupe: "cacheable",
            confidence: "low",
            evidence:
              "Authenticated response lacks `Cache-Control: no-store`/`private` — may be cached by shared caches.",
          });
      },
    },
  ),

  // ==================== §24b API security (OWASP API) ======================
  defineCheck(
    {
      id: "api-no-rate-limit-headers",
      title: "Missing rate-limit headers on API family",
      tier: "info",
      cwe: ["CWE-770"],
      owasp: A04,
    },
    {
      when: jsonBody,
      run: ({ o, emit }) => {
        const names = [
          "ratelimit-limit",
          "ratelimit",
          "x-ratelimit-limit",
          "x-rate-limit-limit",
          "retry-after",
        ];
        if (!names.some((n) => o.resHeaders.has(n)))
          emit({
            dedupe: "host",
            confidence: "low",
            evidence:
              "JSON API response advertises no rate-limit headers (`RateLimit-*`/`Retry-After`).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "api-verbose-error",
      title: "Verbose error message in API response",
      tier: "candidate",
      cwe: ["CWE-209"],
      owasp: A05,
    },
    {
      when: (o) => jsonBody(o) && o.status >= 400,
      run: ({ o, emit }) => {
        if (
          /"stack"\s*:|Traceback \(most recent|Exception in|SQLSTATE\[|\.(?:java|py|rb|php|go):\d+/i.test(
            o.resBody,
          )
        )
          emit({
            dedupe: "verbose-error",
            confidence: "medium",
            evidence:
              "API error body contains a stack trace / internal exception detail.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "api-mass-assignment-surface",
      title: "Mass-assignment param",
      tier: "candidate",
      cwe: ["CWE-915"],
      owasp: A08,
    },
    {
      when: (o) =>
        (o.method === "POST" || o.method === "PUT" || o.method === "PATCH") &&
        o.reqBody.includes("{"),
      run: ({ o, emit }) => {
        const m =
          /"(role|isAdmin|is_admin|permissions|account_id|accountId|verified|price|balance|isActive|is_active|owner_id)"\s*:/i.exec(
            o.reqBody,
          );
        if (m !== null)
          emit({
            dedupe: hashValue((m[1] ?? "").toLowerCase()),
            confidence: "low",
            evidence: `Client request body carries a privileged field \`${m[1] ?? ""}\` (mass-assignment surface).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "api-excessive-data-exposure",
      title: "Excessive data exposure / BOPLA fields",
      tier: "candidate",
      cwe: ["CWE-213"],
      owasp: A01,
    },
    {
      when: jsonBody,
      run: ({ o, emit }) => {
        const field =
          /"(password|password_hash|passwordHash|is_admin|isAdmin|salt|ssn|secret|api_key|apikey|privateKey|private_key|credit_card|creditcard)"\s*:/i.exec(
            o.resBody,
          );
        const hash = /\$2[aby]\$\d{2}\$|\$argon2[a-z]*\$/.test(o.resBody);
        if (field !== null)
          emit({
            dedupe: hashValue((field[1] ?? "").toLowerCase()),
            confidence: "low",
            evidence: `JSON response exposes a sensitive field \`${field[1] ?? ""}\` (excessive data exposure).`,
          });
        else if (hash)
          emit({
            dedupe: "pw-hash",
            confidence: "medium",
            evidence: "JSON response contains a bcrypt/argon2 password hash.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "api-unauth-sensitive-shape",
      title: "Unauthenticated identity/user endpoint",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: A01,
    },
    {
      when: (o) =>
        jsonBody(o) &&
        o.status >= 200 &&
        o.status < 300 &&
        !o.reqHeaders.has("authorization") &&
        !o.reqHeaders.has("cookie"),
      run: ({ o, emit }) => {
        const scim = o.mime === "application/scim+json";
        const userList =
          /"(users|accounts|members)"\s*:\s*\[/i.test(o.resBody) &&
          /"email"\s*:/i.test(o.resBody);
        if (scim || userList)
          emit({
            dedupe: scim ? "scim" : "user-list",
            confidence: "low",
            evidence: scim
              ? "`application/scim+json` identity endpoint served without auth."
              : "Unauthenticated JSON response returns a list of users/accounts with emails.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "api-bola-id-in-path",
      title: "IDOR/BOLA id",
      tier: "candidate",
      cwe: ["CWE-639"],
      owasp: A01,
    },
    {
      when: (o) =>
        jsonBody(o) &&
        (o.reqHeaders.has("authorization") || o.reqHeaders.has("cookie")),
      run: ({ o, emit }) => {
        const m =
          /\/(\d{3,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\/|$)/i.exec(
            o.path,
          );
        if (m !== null)
          emit({
            dedupe: "bola",
            confidence: "low",
            // NOTE: surface only — confirmation needs cross-role diffing (§25).
            evidence: `Authenticated API path exposes a direct object id (\`${m[1] ?? ""}\`) — BOLA surface.`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "api-version-in-path",
      title: "API version sprawl / internal endpoints",
      tier: "info",
      cwe: ["CWE-1059"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        const m = /(?:^|\/)(v\d+|internal|beta|alpha)(?:\/|$)/i.exec(o.path);
        if (m !== null)
          emit({
            dedupe: hashValue((m[1] ?? "").toLowerCase()),
            confidence: "low",
            evidence: `API version/stage segment \`${m[1] ?? ""}\` in the path.`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "api-deprecation-sunset",
      title: "Deprecation/Sunset header on live endpoint",
      tier: "info",
      cwe: ["CWE-477"],
      owasp: A09,
    },
    {
      run: ({ o, emit }) => {
        if (o.resHeaders.has("deprecation") || o.resHeaders.has("sunset"))
          emit({
            dedupe: "deprecated",
            confidence: "low",
            evidence:
              "Endpoint advertises `Deprecation`/`Sunset` but is still serving.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "api-wp-user-enum",
      title: "WordPress REST user enumeration",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: A01,
    },
    {
      when: jsonBody,
      run: ({ o, emit }) => {
        if (
          /\/wp-json\/wp\/v2\/users/i.test(o.path) &&
          /"slug"\s*:/i.test(o.resBody)
        )
          emit({
            dedupe: "wp-users",
            confidence: "medium",
            evidence:
              "`/wp-json/wp/v2/users` returns id/name/slug — user enumeration.",
          });
      },
    },
  ),
];
