/**
 * §21 GraphQL, §22 JSONP/XSSI, §23 CSRF, plus the §24b "GraphQL / dev consoles"
 * subsection. Same shape as headers.ts: one `defineCheck` per CHECKS.md row, a
 * cheap `when`, a small `run` that calls `emit`. Pure — no network/DOM/Node.
 */
import { defineCheck } from "../define";
import { hashValue, hasTextBody, isLikelySessionCookie } from "../helpers";
import type { Check, Observed } from "../types";

// ---------------------------------------------------------------------------
// GraphQL helpers
// ---------------------------------------------------------------------------

/** Path that names a GraphQL endpoint (/graphql, /api/graphql, /graphql/…). */
const GQL_PATH = /(^|\/)graphql\b/i;

/** Request body that is a GraphQL operation (object or batch array with "query"). */
function isGqlReqBody(o: Observed): boolean {
  return /^\s*[[{][\s\S]*"query"\s*:/.test(o.reqBody);
}

function isGqlRequest(o: Observed): boolean {
  return GQL_PATH.test(o.path) || isGqlReqBody(o);
}

/** Pull the GraphQL operation text out of a JSON wrapper, else use the raw body. */
function gqlQueryText(body: string): string {
  const m = /"query"\s*:\s*"((?:\\.|[^"\\])*)"/.exec(body);
  const raw = m?.[1];
  if (raw !== undefined)
    return raw
      .replace(/\\n/g, " ")
      .replace(/\\t/g, " ")
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, "\\")
      .replace(/\\\//g, "/");
  return body;
}

function maxBraceDepth(s: string): number {
  let d = 0;
  let max = 0;
  for (const ch of s) {
    if (ch === "{") {
      d++;
      if (d > max) max = d;
    } else if (ch === "}" && d > 0) d--;
  }
  return max;
}

// ---------------------------------------------------------------------------
// CSRF helpers
// ---------------------------------------------------------------------------

const STATE_CHANGING = new Set(["POST", "PUT", "DELETE", "PATCH"]);

/** Names that carry an anti-CSRF token, in a body (form field or JSON key). */
const CSRF_TOKEN_BODY =
  /(?:^|[&{\s",])["']?(?:_?csrf(?:[-_]?token)?|xsrf(?:[-_]?token)?|_token|authenticity_token|csrfmiddlewaretoken|__?requestverificationtoken|anti[-_]?csrf(?:[-_]?token)?)["']?\s*[=:]/i;

/** Names that carry an anti-CSRF token in the query string. */
const CSRF_TOKEN_NAME =
  /^(?:_?csrf(?:[-_]?token)?|xsrf(?:[-_]?token)?|_token|authenticity_token|csrfmiddlewaretoken|__?requestverificationtoken|anti[-_]?csrf(?:[-_]?token)?)$/i;

/** Request headers that defeat classic CSRF (token header, or a custom XHR header). */
const CSRF_HEADERS = [
  "x-csrf-token",
  "x-xsrf-token",
  "x-csrftoken",
  "csrf-token",
  "xsrf-token",
  "anti-csrf-token",
  "requestverificationtoken",
  "__requestverificationtoken",
  "x-requested-with",
];

export const graphqlJsonpChecks: Check[] = [
  // ===================================================================== §21
  defineCheck(
    {
      id: "graphql-endpoint",
      title: "GraphQL endpoint detected",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: isGqlRequest,
      run: ({ emit }) =>
        emit({
          dedupe: "host",
          confidence: "low",
          evidence:
            'Request matches a GraphQL endpoint (`/graphql` path or `{"query":` body).',
        }),
    },
  ),
  defineCheck(
    {
      id: "graphql-introspection-enabled",
      title: "GraphQL introspection enabled",
      tier: "confirmed",
      cwe: ["CWE-200"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) => hasTextBody(o),
      run: ({ o, emit }) => {
        const b = o.resBody;
        const schema =
          /"__schema"\s*:\s*\{/.test(b) && /"(queryType|types)"\s*:/.test(b);
        const type = /"__type"\s*:\s*\{/.test(b) && /"fields"\s*:\s*\[/.test(b);
        if (schema || type)
          emit({
            dedupe: "host",
            confidence: "high",
            evidence:
              "GraphQL introspection response exposes the schema (`__schema`/`__type`).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "graphql-field-suggestions",
      title: "GraphQL field-suggestion leakage",
      tier: "confirmed",
      cwe: ["CWE-200"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) => hasTextBody(o) && /"errors"\s*:\s*\[/.test(o.resBody),
      run: ({ o, emit }) => {
        // Canonical GraphQL form: "Did you mean" alone is a generic spellcheck
        // phrase used by many search/validation APIs with an errors[] envelope.
        if (/Cannot query field[\s\S]{0,120}Did you mean/i.test(o.resBody))
          emit({
            dedupe: "host",
            confidence: "high",
            evidence:
              "GraphQL error leaks field names (`Did you mean …`) — introspection-like schema disclosure.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "graphql-verbose-errors",
      title: "Verbose GraphQL errors",
      tier: "confirmed",
      cwe: ["CWE-209"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      // Scope to GraphQL error payloads (errors[] with locations is the signature).
      when: (o) =>
        hasTextBody(o) &&
        /"errors"\s*:\s*\[/.test(o.resBody) &&
        /"locations"\s*:/.test(o.resBody),
      run: ({ o, emit }) => {
        const b = o.resBody;
        const leak =
          /"(stacktrace|stackTrace)"\s*:/.test(b) ||
          /"exception"\s*:\s*\{/.test(b) ||
          /\bat [\w$.<>]+ \(/.test(b) ||
          /\b[\w/.-]+\.(?:java|rb|py|js|ts|go|php):\d+/.test(b);
        if (leak)
          emit({
            dedupe: "host",
            confidence: "high",
            evidence:
              "GraphQL `errors[]` leaks resolver paths / stack frames / DB internals.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "graphql-batching",
      title: "GraphQL query batching enabled",
      tier: "candidate",
      cwe: ["CWE-770"],
      owasp: "A04:2021 Insecure Design",
    },
    {
      // NOTE: only visible when a batched request is actually observed.
      when: (o) => o.reqBody !== "",
      run: ({ o, emit }) => {
        if (/^\s*\[\s*\{/.test(o.reqBody) && /"query"\s*:/.test(o.reqBody))
          emit({
            dedupe: "host",
            confidence: "medium",
            evidence:
              "Request is a JSON array of GraphQL operations (batching accepted).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "graphql-alias-batching",
      title: "GraphQL alias-based batching",
      tier: "candidate",
      cwe: ["CWE-770"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      // NOTE: heuristic — repeated aliases of one field in a single query.
      when: isGqlRequest,
      run: ({ o, emit }) => {
        const q = gqlQueryText(o.reqBody);
        const re = /\b[A-Za-z_]\w*\s*:\s*([A-Za-z_]\w*)\s*[({]/g;
        const counts = new Map<string, number>();
        for (let m = re.exec(q); m !== null; m = re.exec(q)) {
          const f = m[1]!;
          counts.set(f, (counts.get(f) ?? 0) + 1);
        }
        if ([...counts.values()].some((n) => n >= 3))
          emit({
            dedupe: "host",
            confidence: "low",
            evidence:
              "Single GraphQL query aliases one field many times (rate-limit/brute-force bypass shape).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "graphql-deep-query",
      title: "Deeply nested GraphQL query (DoS shape)",
      tier: "candidate",
      cwe: ["CWE-770"],
      owasp: "A04:2021 Insecure Design",
    },
    {
      // NOTE: heuristic — brace nesting depth, not a real complexity analysis.
      when: isGqlRequest,
      run: ({ o, emit }) => {
        if (maxBraceDepth(gqlQueryText(o.reqBody)) >= 12)
          emit({
            dedupe: "host",
            confidence: "low",
            evidence:
              "GraphQL query is deeply nested (no apparent depth limit) — DoS shape.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "graphql-get-based",
      title: "GraphQL served over GET (CSRF surface)",
      tier: "candidate",
      cwe: ["CWE-352"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: (o) => o.method === "GET" && GQL_PATH.test(o.path),
      run: ({ o, emit }) => {
        const q = o.query.find((p) => p.name === "query");
        if (q && /\b(query|mutation|subscription)\b|^\s*\{/.test(q.value))
          emit({
            dedupe: "host",
            confidence: "medium",
            evidence:
              "GraphQL operation accepted via GET `?query=` — reachable in a cross-site request.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "graphql-unauth-mutation",
      title: "GraphQL mutation succeeds without auth",
      tier: "candidate",
      cwe: ["CWE-862"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      // NOTE: only fires on an observed mutation request with a 2xx response.
      when: (o) => isGqlRequest(o) && o.status >= 200 && o.status < 300,
      run: ({ o, emit }) => {
        const authed =
          o.reqHeaders.has("authorization") ||
          o.reqCookies.some((c) => isLikelySessionCookie(c.name));
        if (!authed && /\bmutation\b/.test(gqlQueryText(o.reqBody)))
          emit({
            dedupe: "host",
            confidence: "low",
            evidence:
              "GraphQL `mutation` returned 2xx with no Authorization header or session cookie (possible missing authz).",
          });
      },
    },
  ),
  // ============================================ §24b GraphQL / dev consoles
  defineCheck(
    {
      id: "graphql-ide-exposed",
      title: "GraphQL IDE / dev console exposed",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) => o.isHtml && o.resBody !== "",
      run: ({ o, emit }) => {
        const b = o.resBody;
        const tool =
          (/GraphiQL/.test(b) && "GraphiQL") ||
          (/GraphQL Playground/i.test(b) && "GraphQL Playground") ||
          (/Apollo Sandbox|embedded-sandbox|embeddable-sandbox/i.test(b) &&
            "Apollo Sandbox") ||
          (/\bAltair\b/.test(b) && "Altair") ||
          (/graphql-voyager|GraphQL Voyager/i.test(b) && "GraphQL Voyager");
        if (tool !== false)
          emit({
            dedupe: tool,
            confidence: "medium",
            title: `GraphQL IDE exposed (${tool})`,
            evidence: `${tool} IDE HTML is served — an interactive query console is reachable.`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "graphql-apollo-tracing",
      title: "Apollo tracing exposed in response",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) => hasTextBody(o) && /"extensions"\s*:/.test(o.resBody),
      run: ({ o, emit }) => {
        if (/"tracing"\s*:\s*\{/.test(o.resBody))
          emit({
            dedupe: "host",
            confidence: "low",
            evidence:
              "Response `extensions.tracing` exposes per-resolver timings and field paths.",
          });
      },
    },
  ),
  // ===================================================================== §22
  defineCheck(
    {
      id: "jsonp-endpoint",
      title: "JSONP endpoint exposes data",
      tier: "confirmed",
      cwe: ["CWE-942"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) => o.isJs && o.resBody !== "",
      run: ({ o, emit }) => {
        for (const p of o.query) {
          if (
            !/^(?:callback|jsonp|cb|jsoncallback|callbackname)$/i.test(p.name)
          )
            continue;
          // Classic JSONP: a valid JS-identifier callback wrapping the body.
          if (!/^[A-Za-z_$][\w$.]*$/.test(p.value)) continue;
          let b = o.resBody.replace(/^[\s;]*/, "");
          if (b.startsWith("/**/")) b = b.slice(4);
          if (b.startsWith(p.value + "(")) {
            emit({
              dedupe: hashValue(o.path),
              confidence: "high",
              title: `JSONP endpoint via '${p.name}' at ${o.path}`,
              evidence: `Response wraps data in the reflected \`${p.name}\` parameter (\`fn(…)\`) — classic JSONP, loadable cross-origin.`,
            });
            return;
          }
        }
      },
    },
  ),
  defineCheck(
    {
      id: "jsonp-callback-xss",
      title: "JSONP callback reflected unvalidated (XSS)",
      tier: "candidate",
      cwe: ["CWE-79"],
      owasp: "A03:2021 Injection",
    },
    {
      when: (o) => o.isJs && o.resBody !== "",
      run: ({ o, emit }) => {
        for (const p of o.query) {
          if (
            !/^(?:callback|jsonp|cb|jsoncallback|callbackname)$/i.test(p.name)
          )
            continue;
          // Unsafe chars in the callback name that are echoed back ⇒ no validation.
          if (/[^\w$.]/.test(p.value) && o.resBody.includes(p.value))
            emit({
              dedupe: hashValue(o.path),
              confidence: "medium",
              title: `JSONP callback '${p.name}' reflected unvalidated (XSS)`,
              evidence: `JSONP \`${p.name}\` value with unsafe characters is reflected into the JS body unvalidated (XSS).`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "jsonp-xssi-no-guard",
      title: "Sensitive JSON array lacks anti-XSSI guard",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: (o) => o.isJson,
      run: ({ o, emit }) => {
        // An anti-XSSI prefix neutralises script inclusion → safe.
        if (/^\s*(?:\)\]\}'?|while\s*\(1\)|for\s*\(;;\))/.test(o.resBody))
          return;
        // Only a top-level JSON array is script-includable cross-origin.
        if (!/^\s*\[/.test(o.resBody)) return;
        const sensitive =
          /"(?:email|token|password|secret|api[_-]?key|ssn|session|auth|username|phone)"\s*:/i.test(
            o.resBody,
          );
        if (sensitive)
          emit({
            dedupe: hashValue(o.path),
            confidence: "low",
            title: `Sensitive JSON array lacks anti-XSSI guard at ${o.path}`,
            evidence:
              "Top-level JSON array with sensitive fields and no anti-XSSI prefix (`)]}'`/`while(1)`) — script-includable cross-origin.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "jsonp-json-wrong-type",
      title: "JSON served as sniffable text/html",
      tier: "confirmed",
      cwe: ["CWE-79", "CWE-16"],
      owasp: "A03:2021 Injection",
    },
    {
      when: (o) => o.mime === "text/html" && o.resBody !== "",
      run: ({ o, emit }) => {
        const b = o.resBody;
        const jsonish = /^\s*[[{]/.test(b) && /[{,[]\s*"[^"]+"\s*[:,]/.test(b);
        const htmlish = /<(?:html|!doctype|script|body|head)\b/i.test(b);
        const nosniff =
          (o.resHeaders.get("x-content-type-options") ?? "")
            .trim()
            .toLowerCase() === "nosniff";
        if (jsonish && !htmlish && !nosniff)
          emit({
            dedupe: hashValue(o.path),
            confidence: "medium",
            title: `JSON served as sniffable text/html at ${o.path}`,
            evidence:
              "JSON body served as `text/html` without `nosniff` — browser may sniff it as markup (XSS).",
          });
      },
    },
  ),
  // ===================================================================== §23
  defineCheck(
    {
      id: "csrf-missing-token",
      title: "State-changing request lacks anti-CSRF defenses",
      tier: "candidate",
      cwe: ["CWE-352"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      // NOTE: PATCH included alongside POST/PUT/DELETE as state-changing.
      when: (o) => STATE_CHANGING.has(o.method),
      run: ({ o, emit }) => {
        // Session-bound: carries a session cookie, NOT header-based auth (not ambient).
        if (o.reqHeaders.has("authorization")) return;
        if (!o.reqCookies.some((c) => isLikelySessionCookie(c.name))) return;
        // Has an anti-CSRF token in a header?
        if (CSRF_HEADERS.some((h) => o.reqHeaders.has(h))) return;
        // Has an anti-CSRF token in the body?
        if (CSRF_TOKEN_BODY.test(o.reqBody)) return;
        // Precision gate: only fire when we can SEE a weak session cookie being
        // set in THIS response (SameSite=None/unset). Without that we can't tell
        // the request isn't already protected by a SameSite=Lax/Strict cookie
        // set earlier, so a blind guess is the dominant FP source — skip it.
        const sessionSet = o.setCookies.find((c) =>
          isLikelySessionCookie(c.name),
        );
        if (sessionSet === undefined) return;
        const ss = sessionSet.sameSite;
        if (ss === "strict" || ss === "lax") return;
        emit({
          dedupe: hashValue(o.method + " " + o.path),
          confidence: "medium",
          title: `State-changing ${o.method} ${o.path} lacks anti-CSRF defenses`,
          evidence: `State-changing \`${o.method}\` sets a session cookie without SameSite=Strict/Lax and carries no anti-CSRF token (body/header).`,
        });
      },
    },
  ),
  defineCheck(
    {
      id: "csrf-token-in-url",
      title: "Anti-CSRF token in URL",
      tier: "confirmed",
      cwe: ["CWE-352"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: (o) => o.query.length > 0,
      run: ({ o, emit }) => {
        const hit = o.query.find((p) => CSRF_TOKEN_NAME.test(p.name));
        if (hit)
          emit({
            dedupe: hit.name.toLowerCase(),
            confidence: "high",
            title: `Anti-CSRF token '${hit.name}' carried in URL`,
            evidence: `Anti-CSRF token \`${hit.name}\` carried in the URL query — leaks via Referer, logs and history.`,
          });
      },
    },
  ),
];
