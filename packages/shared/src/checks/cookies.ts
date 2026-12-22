/**
 * §3 Cookies & sessions. Same shape as headers.ts: one `defineCheck` per
 * CHECKS.md row, a cheap `when`, a small `run` that calls `emit`. Everything is a
 * pure function of the observed pair — Rummage sends nothing.
 */
import { defineCheck } from "../define";
import { isLikelySessionCookie, RFC1918_RE } from "../helpers";
import type { Check, Observed } from "../types";

const hasSetCookies = (o: Observed): boolean => o.setCookies.length > 0;

/** decodeURIComponent that never throws (+ treated as space, like a form value). */
function dec(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

/** Domain attribute without a leading dot. */
function stripDot(d: string): string {
  return d.startsWith(".") ? d.slice(1) : d;
}

/** Unambiguous session-id parameter names (#43/#44): framework-specific, so a
 *  hit is high-confidence regardless of value shape. */
const URL_SESSION_NAMES = new Set([
  "jsessionid",
  "phpsessid",
  "cfid",
  "cftoken",
  "asp.net_sessionid",
  ".aspxauth",
]);
/** Ambiguous names (`sid`/`sessionid`) — also used for benign ids (sort ids,
 *  page ids). Only treat as a leak when the VALUE looks like a real session
 *  token, which kills the dominant FP source. */
const AMBIGUOUS_SESSION_NAMES = new Set(["sid", "sessionid"]);
/** A session-token-shaped value: long + opaque (hex/base64url/alnum), not a
 *  short int or word. 16 chars is the floor for any real session id. */
const SESSION_TOKEN_RE = /^[A-Za-z0-9%._-]{16,}$/;
const looksLikeSessionToken = (v: string): boolean => SESSION_TOKEN_RE.test(v);
const REFERER_SESSION_RE =
  /[?&;](?:jsessionid|phpsessid|cfid|cftoken|asp\.net_sessionid)=/i;
/** Ambiguous name in Referer, but only with a token-shaped value. */
const REFERER_AMBIG_RE =
  /[?&;](?:sid|sessionid)=([A-Za-z0-9%._-]{16,})(?:[&;]|$)/i;

/** Decode an F5 BIG-IP persistence cookie value → "ip:port", or undefined (#48). */
const BIGIP_RE = /^(\d+)\.(\d{1,5})\.0000$/;
function decodeBigIp(value: string): string | undefined {
  const m = BIGIP_RE.exec(value);
  if (!m) return undefined;
  const ipDec = Number(m[1]);
  const portDec = Number(m[2]);
  if (!Number.isFinite(ipDec) || !Number.isFinite(portDec)) return undefined;
  if (ipDec < 0 || ipDec > 4294967295 || portDec < 0 || portDec > 65535)
    return undefined;
  const o1 = ipDec % 256;
  const o2 = Math.floor(ipDec / 256) % 256;
  const o3 = Math.floor(ipDec / 65536) % 256;
  const o4 = Math.floor(ipDec / 16777216) % 256;
  const port = (portDec % 256) * 256 + (Math.floor(portDec / 256) % 256);
  return `${o1}.${o2}.${o3}.${o4}:${port}`;
}

/** Every value the client supplied this request (query + form body), decoded. */
function requestValues(o: Observed): Set<string> {
  const vals = new Set<string>();
  for (const q of o.query) if (q.value) vals.add(q.value);
  for (const pair of o.reqBody.split(/[&\n]/)) {
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const v = dec(pair.slice(eq + 1).trim());
    if (v) vals.add(v);
  }
  return vals;
}

const PW_RE =
  /(?:password|passwd|passphrase|pwd|user_password|new_password)["']?\s*[:=]\s*["']?([^"',&}\s]+)/gi;
/** Password-looking values the client submitted (form/JSON body + query). */
function submittedPasswords(o: Observed): string[] {
  const out: string[] = [];
  for (const m of o.reqBody.matchAll(PW_RE)) {
    if (m[1] === undefined || m[1] === "") continue;
    const v = dec(m[1]);
    // >=8: a short value is a substring of benign cookies ("pass" in "compass").
    if (v.length >= 8) out.push(v);
  }
  for (const q of o.query) {
    if (
      /^(?:password|passwd|passphrase|pwd|user_password|new_password)$/i.test(
        q.name,
      ) &&
      q.value.length >= 8
    )
      out.push(q.value);
  }
  return out;
}

const A05 = "A05:2021 Security Misconfiguration";
const A07 = "A07:2021 Identification and Authentication Failures";

export const cookiesChecks: Check[] = [
  defineCheck(
    {
      id: "cookie-session-no-httponly",
      title: "Session cookie missing HttpOnly",
      tier: "confirmed",
      cwe: ["CWE-1004"],
      owasp: A05,
    },
    {
      when: hasSetCookies,
      run: ({ o, emit }) => {
        for (const c of o.setCookies)
          if (isLikelySessionCookie(c.name) && !c.httpOnly)
            emit({
              dedupe: c.name,
              confidence: "high",
              title: `Session cookie '${c.name}' set without HttpOnly`,
              evidence: `Session cookie \`${c.name}\` is set without HttpOnly (readable from JavaScript).`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-session-no-secure",
      title: "Session cookie missing Secure over HTTPS",
      tier: "confirmed",
      cwe: ["CWE-614"],
      owasp: A05,
    },
    {
      // NOTE: scoped to session-ish cookies to keep this confirmed/low-FP;
      // flagging every non-Secure cookie would be noisy hygiene, not a finding.
      when: (o) => o.tls && o.setCookies.length > 0,
      run: ({ o, emit }) => {
        for (const c of o.setCookies)
          if (isLikelySessionCookie(c.name) && !c.secure)
            emit({
              dedupe: c.name,
              confidence: "high",
              title: `Session cookie '${c.name}' set without Secure over HTTPS`,
              evidence: `Session cookie \`${c.name}\` is set over HTTPS without the Secure attribute.`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-no-samesite",
      title: "Session cookie missing SameSite",
      tier: "candidate",
      cwe: ["CWE-1275"],
      owasp: A05,
    },
    {
      when: hasSetCookies,
      run: ({ o, emit }) => {
        for (const c of o.setCookies)
          if (isLikelySessionCookie(c.name) && c.sameSite === undefined)
            emit({
              dedupe: c.name,
              confidence: "medium",
              title: `Session cookie '${c.name}' set without SameSite`,
              evidence: `Session cookie \`${c.name}\` has no SameSite attribute (browser default varies).`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-samesite-none-insecure",
      title: "Cookie SameSite=None without Secure",
      tier: "confirmed",
      cwe: ["CWE-1275"],
      owasp: A05,
    },
    {
      when: hasSetCookies,
      run: ({ o, emit }) => {
        for (const c of o.setCookies)
          if (c.sameSite === "none" && !c.secure)
            emit({
              dedupe: c.name,
              confidence: "high",
              title: `Cookie '${c.name}' is SameSite=None without Secure`,
              evidence: `Cookie \`${c.name}\` is SameSite=None without Secure (rejected by modern browsers).`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-samesite-invalid",
      title: "Cookie has an invalid SameSite value",
      tier: "confirmed",
      cwe: ["CWE-1275"],
      owasp: A05,
    },
    {
      when: hasSetCookies,
      run: ({ o, emit }) => {
        for (const c of o.setCookies) {
          const v = c.sameSite;
          // "" = bare `SameSite` attribute (no value); not an invalid value.
          if (
            v !== undefined &&
            v !== "" &&
            v !== "strict" &&
            v !== "lax" &&
            v !== "none"
          )
            emit({
              dedupe: c.name,
              confidence: "high",
              title: `Cookie '${c.name}' has invalid SameSite=${v}`,
              evidence: `Cookie \`${c.name}\` has \`SameSite=${v}\` (not Strict/Lax/None; treated as default).`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-prefix-misuse",
      title: "__Host-/__Secure- cookie prefix misuse",
      tier: "confirmed",
      cwe: ["CWE-565"],
      owasp: A05,
    },
    {
      when: hasSetCookies,
      run: ({ o, emit }) => {
        for (const c of o.setCookies) {
          const n = c.name.toLowerCase();
          if (n.startsWith("__host-")) {
            const why = !c.secure
              ? "lacks Secure"
              : c.domain !== undefined
                ? "sets Domain (forbidden)"
                : c.path !== "/"
                  ? "Path is not `/`"
                  : undefined;
            if (why !== undefined)
              emit({
                dedupe: c.name,
                confidence: "high",
                title: `Cookie '${c.name}' breaks __Host- prefix rules`,
                evidence: `Cookie \`${c.name}\` uses the __Host- prefix but ${why}; the prefix is not enforced.`,
              });
          } else if (n.startsWith("__secure-") && !c.secure) {
            emit({
              dedupe: c.name,
              confidence: "high",
              title: `Cookie '${c.name}' breaks __Secure- prefix rules`,
              evidence: `Cookie \`${c.name}\` uses the __Secure- prefix but lacks the Secure attribute; the prefix is not enforced.`,
            });
          }
        }
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-broad-scope",
      title: "Session cookie scoped to a parent domain",
      tier: "candidate",
      cwe: ["CWE-565"],
      owasp: A05,
    },
    {
      when: hasSetCookies,
      run: ({ o, emit }) => {
        for (const c of o.setCookies) {
          if (!isLikelySessionCookie(c.name) || c.domain === undefined)
            continue;
          const leadingDot = c.domain.startsWith(".");
          const norm = stripDot(c.domain).toLowerCase();
          const broaderThanHost =
            norm !== o.host.toLowerCase() &&
            o.host.toLowerCase().endsWith("." + norm);
          if (leadingDot || broaderThanHost)
            emit({
              dedupe: c.name,
              confidence: "medium",
              title: `Session cookie '${c.name}' scoped to parent domain ${c.domain}`,
              evidence: `Session cookie \`${c.name}\` is scoped to \`Domain=${c.domain}\`, broader than the host that set it.`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-session-id-in-url",
      title: "Session ID in the URL",
      tier: "confirmed",
      cwe: ["CWE-598"],
      owasp: A07,
    },
    {
      when: (o) => o.query.length > 0 || o.path.includes(";"),
      run: ({ o, emit }) => {
        for (const q of o.query) {
          const name = q.name.toLowerCase();
          const ambiguous = AMBIGUOUS_SESSION_NAMES.has(name);
          // Ambiguous names only count when the value is token-shaped.
          if (ambiguous && !looksLikeSessionToken(q.value)) continue;
          if (URL_SESSION_NAMES.has(name) || ambiguous)
            emit({
              dedupe: "url",
              confidence: ambiguous ? "medium" : "high",
              title: `Session id '${q.name}' carried in the URL query`,
              evidence: `Session id \`${q.name}\` is carried in the URL query string (logged, cached, Referer-leaked).`,
            });
        }
        if (/;\s*jsessionid=/i.test(o.path))
          emit({
            dedupe: "path",
            confidence: "high",
            title: "jsessionid carried in the URL path",
            evidence:
              "A `jsessionid` is carried in the URL path (matrix parameter).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-session-id-in-referer",
      title: "Session ID leaked in Referer",
      tier: "confirmed",
      cwe: ["CWE-598"],
      owasp: A07,
    },
    {
      when: (o) => o.reqHeaders.has("referer"),
      run: ({ o, emit }) => {
        const ref = o.reqHeaders.get("referer");
        if (ref === undefined) return;
        if (REFERER_SESSION_RE.test(ref))
          emit({
            dedupe: "host",
            confidence: "high",
            evidence:
              "A session id is carried in the outbound `Referer` header.",
          });
        else if (REFERER_AMBIG_RE.test(ref))
          emit({
            dedupe: "host",
            confidence: "medium",
            evidence:
              "A session-id-shaped value is carried in the outbound `Referer` header.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-persistent-session",
      title: "Persistent / long-lived session cookie",
      tier: "candidate",
      cwe: ["CWE-613"],
      owasp: A07,
    },
    {
      // NOTE: Expires strings aren't date-parsed (no Date global); any Expires on
      // a session cookie is flagged as persistent, and large Max-Age as long-lived.
      when: hasSetCookies,
      run: ({ o, emit }) => {
        for (const c of o.setCookies) {
          if (!isLikelySessionCookie(c.name)) continue;
          const maxed = c.maxAge !== undefined && c.maxAge > 0;
          const hasExpiry = c.maxAge === undefined && c.expires !== undefined;
          if (!maxed && !hasExpiry) continue;
          const longLived = c.maxAge !== undefined && c.maxAge > 604800;
          emit({
            dedupe: c.name,
            confidence: longLived ? "medium" : "low",
            title: `Session cookie '${c.name}' persists to disk`,
            evidence: maxed
              ? `Session cookie \`${c.name}\` persists to disk (Max-Age=${c.maxAge}s).`
              : `Session cookie \`${c.name}\` persists to disk (has an Expires date).`,
          });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-reflected-input",
      title: "Cookie value reflected from request input",
      tier: "candidate",
      cwe: ["CWE-565"],
      owasp: "A03:2021 Injection",
    },
    {
      when: (o) =>
        o.setCookies.length > 0 && (o.query.length > 0 || o.reqBody !== ""),
      run: ({ o, emit }) => {
        const vals = requestValues(o);
        for (const c of o.setCookies)
          if (c.value.length >= 6 && vals.has(c.value))
            emit({
              dedupe: c.name,
              confidence: "medium",
              title: `Cookie '${c.name}' value reflected from request input`,
              evidence: `Cookie \`${c.name}\` value is taken verbatim from a request parameter (cookie-injection candidate).`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-password-value",
      title: "Submitted password stored in a cookie",
      tier: "confirmed",
      cwe: ["CWE-312"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) =>
        (o.setCookies.length > 0 || o.reqCookies.length > 0) &&
        (o.reqBody !== "" || o.query.length > 0),
      run: ({ o, emit }) => {
        const pws = submittedPasswords(o);
        if (pws.length === 0) return;
        for (const c of [...o.setCookies, ...o.reqCookies]) {
          if (c.value === "") continue;
          if (pws.some((p) => c.value.includes(p)))
            emit({
              dedupe: c.name,
              confidence: "high",
              title: `Submitted password stored in cookie '${c.name}'`,
              evidence: `A submitted password value appears inside cookie \`${c.name}\`.`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-bigip-internal-ip",
      title: "F5 BIG-IP cookie leaks a backend IP:port",
      tier: "confirmed",
      cwe: ["CWE-311"],
      owasp: A05,
    },
    {
      when: hasSetCookies,
      run: ({ o, emit }) => {
        for (const c of o.setCookies) {
          if (!c.name.toLowerCase().startsWith("bigipserver")) continue;
          const decoded = decodeBigIp(c.value);
          if (decoded === undefined) continue;
          const ip = decoded.split(":")[0] ?? "";
          const internal = RFC1918_RE.test(ip);
          emit({
            // Key on the decoded backend: the point is enumerating every backend
            // the LB rotates through; keying on the cookie name hid all but one.
            dedupe: `${c.name}:${decoded}`,
            confidence: "high",
            title: `BIG-IP cookie '${c.name}' leaks backend ${decoded}`,
            evidence: `BIG-IP cookie \`${c.name}\` decodes to backend ${decoded}${internal ? " (internal/private)" : ""}.`,
          });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-session-fixation",
      title: "Session ID not rotated (fixation tell)",
      tier: "candidate",
      cwe: ["CWE-384"],
      owasp: A07,
    },
    {
      // NOTE: a within-pair tell only — the server re-sets the client's existing
      // session id to the same value. Confirming fixation needs pre/post-auth
      // diffing (an auth-state mode), which a single passive pair cannot do.
      when: (o) => o.setCookies.length > 0 && o.reqCookies.length > 0,
      run: ({ o, emit }) => {
        for (const c of o.setCookies) {
          if (!isLikelySessionCookie(c.name) || c.value === "") continue;
          if (
            o.reqCookies.some((r) => r.name === c.name && r.value === c.value)
          )
            emit({
              dedupe: c.name,
              confidence: "low",
              title: `Session cookie '${c.name}' not rotated (fixation tell)`,
              evidence: `Session cookie \`${c.name}\` is re-set to the same value the client already held (no rotation).`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-predictable-session-id",
      title: "Low-entropy / predictable session ID",
      tier: "candidate",
      cwe: ["CWE-330"],
      owasp: A07,
    },
    {
      // NOTE: single-sample heuristic (short or purely numeric). Real
      // sequentiality/entropy analysis needs many samples across history.
      when: hasSetCookies,
      run: ({ o, emit }) => {
        for (const c of o.setCookies) {
          if (!isLikelySessionCookie(c.name) || c.value === "") continue;
          if (/^\d+$/.test(c.value) || c.value.length <= 8)
            emit({
              dedupe: c.name,
              confidence: "low",
              title: `Session cookie '${c.name}' value may be predictable`,
              evidence: `Session cookie \`${c.name}\` has a short or purely numeric value that may be guessable.`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "cookie-cross-site-sent",
      title: "Session cookie sent on a cross-site request",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      // NOTE: uses the browser's own `Sec-Fetch-Site: cross-site` signal on a
      // request that carries a session cookie — a passive, single-pair stand-in
      // for origin-A-cookie-to-host-B tracking (which the ctx API can't model).
      when: (o) =>
        o.reqCookies.length > 0 && o.reqHeaders.has("sec-fetch-site"),
      run: ({ o, emit }) => {
        if (o.reqHeaders.get("sec-fetch-site")?.toLowerCase() !== "cross-site")
          return;
        if (o.reqCookies.some((c) => isLikelySessionCookie(c.name)))
          emit({
            dedupe: "host",
            confidence: "low",
            evidence:
              "A session cookie is sent on a cross-site request (Sec-Fetch-Site: cross-site).",
          });
      },
    },
  ),
];
