/**
 * §5 Transport & cleartext and §6 Authentication & credentials in transit.
 * Same shape as headers.ts: one `defineCheck` per CHECKS.md row, a cheap `when`,
 * a small `run` that calls `emit`. Everything is pure (no network/Node/DOM).
 *
 * Redaction rule: evidence NEVER echoes a credential value — it names the
 * location/parameter instead (e.g. "parameter `password`", "user:***@host").
 */
import { defineCheck } from "../define";
import { hasTextBody } from "../helpers";
import type { Check, Observed } from "../types";

const html = (o: Observed): boolean => o.isHtml && o.resBody !== "";

/** Password-ish request parameter names. */
// `pass` omitted: too often benign (`?pass=true`, boarding-pass id, pass/fail filter).
const PW_NAMES =
  /^(?:password|passwd|pwd|passwort|mot_de_passe|user_password|current_password|new_password|j_password)$/i;

/** First password-ish query parameter name with a non-empty value, if any. */
function pwQueryName(o: Observed): string | undefined {
  for (const q of o.query)
    if (PW_NAMES.test(q.name) && q.value !== "") return q.name;
  return undefined;
}

/** The submitted password value (query first, then a form/JSON body), if any. */
function submittedPassword(o: Observed): string | undefined {
  for (const q of o.query)
    if (PW_NAMES.test(q.name) && q.value !== "") return q.value;
  // `password=…`, `"password":"…"`, `pwd:…` — one decoded layer only.
  const m =
    /(?:^|[^a-z0-9_])(?:password|passwd|pwd|pass)["']?\s*[=:]\s*["']?([^&"'}\s]+)/i.exec(
      o.reqBody,
    );
  const v = m?.[1];
  return v !== undefined && v !== "" ? v : undefined;
}

/** Lower-cased scheme token of the `Authorization` request header ("" if none). */
function authScheme(o: Observed): string {
  const h = (o.reqHeaders.get("authorization") ?? "").trim();
  return (h.split(/\s+/)[0] ?? "").toLowerCase();
}

/** `<form action=…>` targets in an HTML body. */
function formActions(body: string): string[] {
  const out: string[] = [];
  for (const m of body.matchAll(
    /<form\b[^>]*?\baction\s*=\s*["']?([^"'>\s]+)/gi,
  )) {
    const a = m[1];
    if (a !== undefined && a !== "") out.push(a);
  }
  return out;
}

/** Lower-cased URI scheme of an absolute action ("http"/"https"/…), else undefined. */
function actionScheme(action: string): string | undefined {
  const m = /^([a-z][a-z0-9+.-]*):\/\//i.exec(action);
  return m ? (m[1] ?? "").toLowerCase() : undefined;
}

/** Lower-cased host (port stripped) of an absolute action, else undefined (relative). */
function actionHost(action: string): string | undefined {
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]+)/i.exec(action);
  if (!m) return undefined;
  return (m[1] ?? "").replace(/:\d+$/, "").toLowerCase();
}

export const transportAuthChecks: Check[] = [
  // ---- §5 Transport & cleartext ----
  defineCheck(
    {
      id: "transport-cleartext",
      title: "Resource served over cleartext HTTP",
      tier: "candidate",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) => !o.tls,
      run: ({ emit }) =>
        emit({
          dedupe: "host",
          confidence: "low",
          evidence:
            "Response served over cleartext HTTP (amplifies any secret/PII on this host).",
        }),
    },
  ),
  defineCheck(
    {
      id: "transport-mixed-content",
      title: "Mixed content on an HTTPS page",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) => o.tls && html(o),
      run: ({ o, emit }) => {
        // Tags that fetch a sub-resource via src/data — always mixed content.
        const subresource =
          /<(?:script|img|iframe|audio|video|source|embed|object|track)\b[^>]*?\b(?:src|data)\s*=\s*["']?http:\/\//i.test(
            o.resBody,
          );
        // <link href=http://> is mixed content ONLY for fetched rels; metadata
        // links (canonical, alternate, dns-prefetch, preconnect…) are not.
        const link =
          !subresource &&
          (o.resBody.match(/<link\b[^>]*>/gi) ?? []).some(
            (tag) =>
              /\bhref\s*=\s*["']?http:\/\//i.test(tag) &&
              /\brel\s*=\s*["']?(?:stylesheet|icon|shortcut icon|apple-touch-icon|mask-icon|preload|prefetch|manifest)\b/i.test(
                tag,
              ),
          );
        if (subresource || link)
          emit({
            dedupe: "mixed",
            confidence: "high",
            evidence:
              "HTTPS page references an `http://` sub-resource (script/style/frame/img — mixed content).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "transport-form-action-http",
      title: "Form posts to http:// from an HTTPS page",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) => o.tls && html(o),
      run: ({ o, emit }) => {
        if (formActions(o.resBody).some((a) => actionScheme(a) === "http"))
          emit({
            dedupe: "form-http",
            confidence: "high",
            evidence:
              "`<form>` on an HTTPS page submits to an `http://` action (scheme downgrade).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "transport-form-action-cross-origin",
      title: "Form posts cross-origin",
      tier: "candidate",
      cwe: ["CWE-346"],
      owasp: "A04:2021 Insecure Design",
    },
    {
      when: html,
      run: ({ o, emit }) => {
        const host = o.host.toLowerCase();
        for (const a of formActions(o.resBody)) {
          const h = actionHost(a);
          if (h !== undefined && h !== host) {
            emit({
              dedupe: h,
              confidence: "low",
              title: `Form submits cross-origin to ${h}`,
              evidence: `\`<form>\` submits cross-origin to \`${h}\`.`,
            });
            return;
          }
        }
      },
    },
  ),
  defineCheck(
    {
      id: "transport-insecure-websocket",
      title: "Insecure WebSocket (ws://) referenced",
      tier: "candidate",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasTextBody,
      run: ({ o, emit }) => {
        if (/\bws:\/\//i.test(o.resBody))
          emit({
            dedupe: "ws",
            confidence: "low",
            evidence: "Body references an insecure `ws://` WebSocket URL.",
          });
      },
    },
  ),

  // ---- §6 Authentication & credentials in transit ----
  defineCheck(
    {
      id: "auth-password-over-http",
      title: "Password submitted over HTTP",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) => !o.tls,
      run: ({ o, emit }) => {
        if (submittedPassword(o) !== undefined)
          emit({
            dedupe: "pw-http",
            confidence: "high",
            evidence: "A password field was submitted over cleartext HTTP.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "auth-basic-over-http",
      title: "Basic/Digest auth over HTTP",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) => !o.tls,
      run: ({ o, emit }) => {
        const s = authScheme(o);
        const w = (o.resHeaders.get("www-authenticate") ?? "").toLowerCase();
        if (
          s === "basic" ||
          s === "digest" ||
          w.startsWith("basic") ||
          w.startsWith("digest")
        )
          emit({
            dedupe: "basic-http",
            confidence: "high",
            evidence:
              "HTTP Basic/Digest authentication over cleartext HTTP (Authorization/WWW-Authenticate present).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "auth-bearer-over-http",
      title: "Bearer token over HTTP",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) => !o.tls,
      run: ({ o, emit }) => {
        if (authScheme(o) === "bearer")
          emit({
            dedupe: "bearer-http",
            confidence: "high",
            evidence: "`Authorization: Bearer` token sent over cleartext HTTP.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "auth-credentials-in-url",
      title: "Credentials in URL query string",
      tier: "confirmed",
      cwe: ["CWE-598"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      // NOTE: scoped to password-family params; token/apikey/session params in the
      // URL are owned by §9/§11/§3 (#43/#107/#123) to avoid duplicate findings.
      run: ({ o, emit }) => {
        const name = pwQueryName(o);
        if (name !== undefined)
          emit({
            dedupe: name,
            confidence: "high",
            title: `Credential parameter '${name}' in URL query`,
            evidence: `Credential parameter \`${name}\` present in the URL query string (logged/cached/Referer-leaked).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "auth-userinfo-in-url",
      title: "Userinfo credentials in URL",
      tier: "confirmed",
      cwe: ["CWE-522"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      run: ({ o, emit }) => {
        // scheme://user:pass@host — colon + '@' inside the authority (before any path).
        // First class excludes ':' so a long ':' run can't make the two classes
        // backtrack O(n²) against each other when there's no '@'.
        if (/:\/\/[^/?#@\s:]*:[^/?#@\s]*@/.test(o.url))
          emit({
            dedupe: "userinfo",
            confidence: "high",
            evidence: "URL embeds `user:***@host` credentials (userinfo).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "auth-password-in-get",
      title: "Password submitted via GET",
      tier: "confirmed",
      cwe: ["CWE-598"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) => o.method === "GET",
      run: ({ o, emit }) => {
        if (submittedPassword(o) !== undefined)
          emit({
            dedupe: "pw-get",
            confidence: "high",
            evidence:
              "Password parameter submitted via GET (ends up in logs, cache and Referer).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "auth-password-reflected",
      title: "Submitted password reflected in response",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: "A04:2021 Insecure Design",
    },
    {
      when: hasTextBody,
      run: ({ o, emit }) => {
        const pw = submittedPassword(o);
        if (pw !== undefined && pw.length >= 4 && o.resBody.includes(pw))
          emit({
            dedupe: "pw-reflect",
            confidence: "medium",
            evidence:
              "A submitted password value is reflected in the response body.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "auth-password-autocomplete",
      title: "Password field with autocomplete enabled",
      tier: "info",
      cwe: ["CWE-522"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      // NOTE: near-obsolete (browsers ignore it; password managers need it) — info-only.
      when: html,
      run: ({ o, emit }) => {
        for (const m of o.resBody.matchAll(/<input\b[^>]*>/gi)) {
          const tag = m[0] ?? "";
          if (
            /type\s*=\s*["']?password/i.test(tag) &&
            !/autocomplete\s*=\s*["']?(?:off|new-password|current-password)/i.test(
              tag,
            )
          ) {
            emit({
              dedupe: "autocomplete",
              confidence: "low",
              evidence:
                "A password `<input>` does not set `autocomplete=off` (browsers largely ignore this).",
            });
            return;
          }
        }
      },
    },
  ),
  defineCheck(
    {
      id: "auth-form-scheme-mismatch",
      title: "Form action scheme mismatch (HTTP→HTTPS)",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      // Complement of transport-form-action-http (that covers HTTPS→http downgrade):
      // here an http:// page posts to an https:// action — a page/form scheme mismatch.
      when: (o) => !o.tls && html(o),
      run: ({ o, emit }) => {
        if (formActions(o.resBody).some((a) => actionScheme(a) === "https"))
          emit({
            dedupe: "scheme-mismatch",
            confidence: "high",
            evidence:
              "`<form>` on an HTTP page submits to an `https://` action (page/form scheme mismatch).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "auth-basic-auth-over-tls",
      title: "HTTP Basic auth in use (even over TLS)",
      tier: "info",
      cwe: ["CWE-522"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: (o) => o.tls,
      run: ({ o, emit }) => {
        if (authScheme(o) === "basic")
          emit({
            dedupe: "basic-tls",
            confidence: "low",
            evidence:
              "HTTP Basic auth header present (credentials base64-replayed on every request; base64 ≠ encryption).",
          });
      },
    },
  ),
];
