/**
 * §9 OAuth 2.0 / OIDC + §10 SAML — passive checks over a single request/response.
 *
 * OAuth tells live in the front channel: the /authorize request query, the
 * fragment of a redirect, and the `Location` of a redirect response. SAML tells
 * live in a base64 `SAMLResponse`/`SAMLRequest` (POST binding only — a deflated
 * redirect-binding blob is not inspectable without zlib, so we skip it). We reuse
 * `decodeToken` for the base64 and `parseJwt` for an OIDC `id_token`; evidence is
 * redaction-safe (param / attribute / claim NAMES, never secret values).
 */
import { decodeToken } from "../decode";
import { defineCheck } from "../define";
import { shortHash } from "../hash";
import type { Check, Observed } from "../types";

import { parseJwt } from "./jwt";

type Pair = [string, string];

function decU(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function parsePairs(qs: string): Pair[] {
  const out: Pair[] = [];
  for (const p of qs.split("&")) {
    if (p === "") continue;
    const i = p.indexOf("=");
    const n = i < 0 ? p : p.slice(0, i);
    const v = i < 0 ? "" : p.slice(i + 1);
    out.push([decU(n).toLowerCase(), decU(v)]);
  }
  return out;
}

const fragOf = (s: string): string => {
  const h = s.indexOf("#");
  return h < 0 ? "" : s.slice(h + 1);
};
const queryOf = (s: string): string => {
  const q = s.indexOf("?");
  if (q < 0) return "";
  const r = s.slice(q + 1);
  const h = r.indexOf("#");
  return h < 0 ? r : r.slice(0, h);
};

const fcGet = (fc: Pair[], n: string): string | undefined =>
  fc.find(([k]) => k === n)?.[1];
const fcHas = (fc: Pair[], n: string): boolean => fc.some(([k]) => k === n);

/** Front-channel params: request query + redirect Location query + fragments. */
function frontChannel(o: Observed): Pair[] {
  const out: Pair[] = o.query.map((q): Pair => [q.name.toLowerCase(), q.value]);
  const loc = o.resHeaders.get("location");
  if (loc !== undefined) {
    out.push(...parsePairs(queryOf(loc)));
    out.push(...parsePairs(fragOf(loc)));
  }
  out.push(...parsePairs(fragOf(o.url)));
  return out;
}

/** Only the URL-fragment params (request URL + redirect Location fragment). */
function fragmentParams(o: Observed): Pair[] {
  const out = parsePairs(fragOf(o.url));
  const loc = o.resHeaders.get("location");
  if (loc !== undefined) out.push(...parsePairs(fragOf(loc)));
  return out;
}

/** Only the query params (request URL + redirect Location query), no fragment. */
function queryParams(o: Observed): Pair[] {
  const out: Pair[] = o.query.map((q): Pair => [q.name.toLowerCase(), q.value]);
  const loc = o.resHeaders.get("location");
  if (loc !== undefined) out.push(...parsePairs(queryOf(loc)));
  return out;
}

function hostOf(u: string): string {
  const i = u.indexOf("://");
  if (i < 0) return "";
  let r = u.slice(i + 3);
  const e = r.search(/[/?#]/);
  if (e >= 0) r = r.slice(0, e);
  const at = r.indexOf("@");
  if (at >= 0) r = r.slice(at + 1);
  return r.toLowerCase();
}

const hasFc = (o: Observed): boolean =>
  o.query.length > 0 || o.resHeaders.has("location") || o.url.includes("#");

const TOKEN_PARAMS = ["access_token", "id_token", "refresh_token"];
const INTERNAL_TELL =
  /exception|traceback|stack trace|at [\w$.]+\(|null ?pointer|sqlstate|\bsql\b|\.(?:java|php|py)\b|\/var\/|\/usr\/|\/home\//i;

const oauthChecks: Check[] = [
  defineCheck(
    {
      id: "oauth-token-in-fragment",
      title: "OAuth token in URL fragment (implicit flow)",
      tier: "confirmed",
      cwe: ["CWE-598"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: (o) =>
        o.url.includes("#") ||
        (o.resHeaders.get("location")?.includes("#") ?? false),
      run: ({ o, emit }) => {
        const frag = fragmentParams(o);
        const hit = TOKEN_PARAMS.filter((n) => fcHas(frag, n));
        if (hit.length > 0)
          emit({
            dedupe: o.path,
            confidence: "high",
            title: `${hit.join(", ")} returned in URL fragment (implicit flow)`,
            evidence: `\`${hit.join("`, `")}\` returned in the URL fragment (implicit flow — exposed to scripts, history, Referer).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "oauth-implicit-flow",
      title: "OAuth implicit flow (response_type=token/id_token)",
      tier: "confirmed",
      cwe: ["CWE-287"],
      owasp: "A04:2021 Insecure Design",
    },
    {
      when: hasFc,
      run: ({ o, emit }) => {
        const rt = (
          fcGet(frontChannel(o), "response_type") ?? ""
        ).toLowerCase();
        if (rt !== "" && rt.includes("token"))
          emit({
            dedupe: rt,
            confidence: "medium",
            title: `OAuth implicit/hybrid flow (response_type=${rt})`,
            evidence: `\`response_type=${rt}\` requests a token in the front channel (implicit/hybrid).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "oauth-missing-state",
      title: "OAuth authorize request without state",
      tier: "candidate",
      cwe: ["CWE-352"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: hasFc,
      run: ({ o, emit }) => {
        const fc = frontChannel(o);
        if (fcHas(fc, "response_type") && !fcHas(fc, "state"))
          emit({
            dedupe: o.path,
            confidence: "low",
            evidence:
              "/authorize request has no `state` parameter (CSRF on the callback).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "oauth-missing-pkce",
      title: "OAuth code flow without PKCE",
      tier: "candidate",
      cwe: ["CWE-287"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: hasFc,
      run: ({ o, emit }) => {
        const fc = frontChannel(o);
        const rt = (fcGet(fc, "response_type") ?? "").toLowerCase();
        if (rt.includes("code") && !fcHas(fc, "code_challenge"))
          emit({
            dedupe: o.path,
            confidence: "low",
            evidence:
              "Authorization-code request has no `code_challenge` (no PKCE).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "oauth-pkce-plain",
      title: "PKCE code_challenge_method=plain",
      tier: "confirmed",
      cwe: ["CWE-757"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasFc,
      run: ({ o, emit }) => {
        const m = (
          fcGet(frontChannel(o), "code_challenge_method") ?? ""
        ).toLowerCase();
        if (m === "plain")
          emit({
            dedupe: o.path,
            confidence: "high",
            evidence: "`code_challenge_method=plain` defeats PKCE (use S256).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "oauth-client-secret-exposed",
      title: "client_secret in the front channel",
      tier: "confirmed",
      cwe: ["CWE-522"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasFc,
      run: ({ o, emit }) => {
        if (fcHas(frontChannel(o), "client_secret"))
          emit({
            dedupe: o.path,
            confidence: "high",
            // Name only — never echo the secret value.
            evidence:
              "`client_secret` present in a browser/URL (front-channel) request.",
          });
      },
    },
  ),
  // NOTE: not reliably passive — we cannot know the registered app origin, so we
  // fire only on the clear tells: http:// downgrade, `@` host-confusion, or a
  // redirect_uri host different from the request host.
  defineCheck(
    {
      id: "oauth-redirect-uri-open",
      title: "Suspicious OAuth redirect_uri",
      tier: "candidate",
      cwe: ["CWE-601"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: hasFc,
      run: ({ o, emit }) => {
        const ru = fcGet(frontChannel(o), "redirect_uri");
        if (ru === undefined || ru === "") return;
        let why: string | undefined;
        if (ru.toLowerCase().startsWith("http://"))
          why = "plaintext `http://` redirect_uri";
        else if (ru.includes("@"))
          why = "`@` in redirect_uri (host-confusion trick)";
        else {
          const h = hostOf(ru);
          if (h !== "" && h !== o.host.toLowerCase())
            why = `redirect_uri host \`${h}\` ≠ request host \`${o.host}\``;
        }
        if (why !== undefined)
          emit({ dedupe: shortHash(ru), confidence: "low", evidence: why });
      },
    },
  ),
  defineCheck(
    {
      id: "oauth-token-in-query",
      title: "OAuth token or code in query string",
      tier: "confirmed",
      cwe: ["CWE-598"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: (o) => o.query.length > 0 || o.resHeaders.has("location"),
      run: ({ o, emit }) => {
        const q = queryParams(o);
        const hit = ["access_token", "id_token", "refresh_token"].filter((n) =>
          fcHas(q, n),
        );
        // `code` is a very common benign param (coupon/country/2FA/error codes);
        // treat it as an OAuth leak only when real OAuth context is present.
        const oauthCtx =
          fcHas(q, "state") ||
          fcHas(q, "client_id") ||
          fcHas(q, "redirect_uri") ||
          fcHas(q, "response_type") ||
          fcHas(q, "scope");
        if (fcHas(q, "code") && oauthCtx) hit.push("code");
        if (hit.length > 0)
          emit({
            dedupe: o.path,
            confidence: "high",
            title: `${hit.join(", ")} in OAuth query string`,
            evidence: `\`${hit.join("`, `")}\` in the query string (logged, cached, leaked via Referer).`,
          });
      },
    },
  ),
  // NOTE: §7 JWT checks also apply; here we flag only an id_token with alg:none,
  // which §7 misses because the token sits in a fragment (not scanned by §7).
  defineCheck(
    {
      id: "oauth-idtoken-weak",
      title: "OIDC id_token is unsigned (alg:none)",
      tier: "confirmed",
      cwe: ["CWE-347"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasFc,
      run: ({ o, emit }) => {
        const idt = fcGet(frontChannel(o), "id_token");
        if (idt === undefined) return;
        const j = parseJwt(idt);
        if (j !== undefined && String(j.header["alg"]).toLowerCase() === "none")
          emit({
            dedupe: shortHash(idt),
            confidence: "medium",
            evidence:
              "OIDC `id_token` has `alg:none` — forgeable if the RP does not reject it.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "oauth-missing-nonce",
      title: "OIDC implicit/hybrid without nonce",
      tier: "candidate",
      cwe: ["CWE-287"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: hasFc,
      run: ({ o, emit }) => {
        const fc = frontChannel(o);
        const rt = (fcGet(fc, "response_type") ?? "").toLowerCase();
        if (rt.includes("id_token") && !fcHas(fc, "nonce"))
          emit({
            dedupe: o.path,
            confidence: "low",
            evidence:
              "id_token requested with no `nonce` (replay protection missing).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "oauth-verbose-error",
      title: "Verbose OAuth error_description",
      tier: "candidate",
      cwe: ["CWE-209"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) => hasFc(o) || o.resBody.includes("error_description"),
      run: ({ o, emit }) => {
        const fromParam = fcGet(frontChannel(o), "error_description");
        const m = /"error_description"\s*:\s*"([^"]+)"/.exec(o.resBody);
        const desc = fromParam ?? m?.[1];
        if (desc !== undefined && INTERNAL_TELL.test(desc))
          emit({
            dedupe: shortHash(desc),
            confidence: "low",
            evidence:
              "`error_description` discloses internal detail (stack/path/SQL).",
          });
      },
    },
  ),
];

// ---- §10 SAML ----

interface SamlDoc {
  name: string;
  xml?: string;
}

const SAML_RE = /(SAMLResponse|SAMLRequest|SAMLart)=["']?([A-Za-z0-9+/=%_-]+)/g;
const hasSaml = (o: Observed): boolean =>
  o.reqBody.includes("SAML") ||
  o.resBody.includes("SAML") ||
  o.url.includes("SAML");

/** Base64 (POST-binding) SAML messages in the exchange, decoded to XML if possible. */
function findSaml(o: Observed): SamlDoc[] {
  const hay = `${o.reqBody}\n${o.resBody}\n${o.url}`;
  const out: SamlDoc[] = [];
  for (const m of hay.matchAll(SAML_RE)) {
    const decoded = decU(m[2] ?? "");
    const text = decodeToken(decoded).text ?? "";
    const xml =
      /<[^>]+>/.test(text) && /saml|assertion|response/i.test(text)
        ? text
        : undefined;
    out.push({ name: m[1] ?? "SAML", xml });
  }
  return out;
}

const SAML_SENSITIVE = [
  "email",
  "mail",
  "role",
  "group",
  "ssn",
  "sin",
  "phone",
  "address",
  "givenname",
  "surname",
  "firstname",
  "lastname",
  "dob",
  "birth",
  "upn",
  "memberof",
];

const samlChecks: Check[] = [
  // NOTE: only the POST-binding (base64) message is inspectable; a deflated
  // redirect-binding SAMLResponse is skipped (no zlib in pure shared).
  defineCheck(
    {
      id: "saml-response-unsigned",
      title: "SAML Response/Assertion without a signature",
      tier: "candidate",
      cwe: ["CWE-347"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: hasSaml,
      run: ({ o, emit }) => {
        for (const s of findSaml(o)) {
          if (s.xml === undefined) continue;
          if (/Response|Assertion/.test(s.xml) && !/Signature/.test(s.xml))
            emit({
              dedupe: shortHash(s.xml),
              confidence: "medium",
              evidence:
                "Decoded SAML XML has no `<ds:Signature>` — assertion may be unsigned/forgeable.",
            });
        }
      },
    },
  ),
  // NOTE: needs capture time; we use scan time. Fires on an absent or past window.
  defineCheck(
    {
      id: "saml-assertion-window",
      title: "SAML assertion window expired or absent",
      tier: "candidate",
      cwe: ["CWE-613"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: hasSaml,
      run: ({ o, emit }) => {
        for (const s of findSaml(o)) {
          if (s.xml === undefined || !/Assertion/.test(s.xml)) continue;
          const m = /NotOnOrAfter="([^"]+)"/.exec(s.xml);
          if (m === null)
            emit({
              dedupe: shortHash(s.xml),
              confidence: "low",
              evidence:
                "SAML assertion has no `NotOnOrAfter` condition (unbounded validity).",
            });
          else {
            const ms = Date.parse(m[1] ?? "");
            if (Number.isFinite(ms) && ms < Date.now())
              emit({
                dedupe: shortHash(s.xml),
                confidence: "low",
                evidence: `SAML assertion window has expired (\`NotOnOrAfter="${m[1]}"\`).`,
              });
          }
        }
      },
    },
  ),
  defineCheck(
    {
      id: "saml-cleartext",
      title: "SAML message over cleartext HTTP",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) => !o.tls && hasSaml(o),
      run: ({ o, emit }) => {
        if (
          !o.tls &&
          (findSaml(o).length > 0 || /SAML(Response|Request|art)=/.test(o.url))
        )
          emit({
            dedupe: o.path,
            confidence: "high",
            evidence:
              "A `SAMLResponse`/`SAMLRequest`/`SAMLart` crosses `http://` in the clear.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "saml-sensitive-attributes",
      title: "Sensitive attributes in a SAML assertion",
      tier: "candidate",
      cwe: ["CWE-312"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasSaml,
      run: ({ o, emit }) => {
        for (const s of findSaml(o)) {
          if (s.xml === undefined || !s.xml.includes("AttributeStatement"))
            continue;
          const names: string[] = [];
          for (const m of s.xml.matchAll(
            /<(?:[\w-]+:)?Attribute\s+Name="([^"]+)"/g,
          )) {
            const name = m[1] ?? "";
            const low = name.toLowerCase();
            if (SAML_SENSITIVE.some((t) => low.includes(t))) names.push(name);
          }
          if (names.length > 0)
            emit({
              dedupe: shortHash(s.xml),
              confidence: "medium",
              // Attribute NAMES only.
              title: `SAML assertion carries sensitive attribute(s): ${names.join(", ")}`,
              evidence: `SAML assertion carries sensitive attribute(s): \`${names.join("`, `")}\` (cleartext XML).`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "saml-weak-sig-alg",
      title: "Weak SAML signature algorithm (SHA-1)",
      tier: "confirmed",
      cwe: ["CWE-327"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasSaml,
      run: ({ o, emit }) => {
        for (const s of findSaml(o)) {
          if (s.xml === undefined) continue;
          if (
            /SignatureMethod[^>]*Algorithm="[^"]*(?:rsa-sha1|dsa-sha1|hmac-sha1|[#/]sha1)"/i.test(
              s.xml,
            )
          )
            emit({
              dedupe: shortHash(s.xml),
              confidence: "high",
              evidence:
                "SAML `SignatureMethod` uses SHA-1 (collision-weak signature).",
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "saml-xsw-surface",
      title: "SAML XSW / comment-injection surface",
      tier: "info",
      cwe: ["CWE-347"],
      owasp: "A08:2021 Software and Data Integrity Failures",
    },
    {
      when: hasSaml,
      run: ({ o, emit }) => {
        for (const s of findSaml(o)) {
          if (s.xml === undefined) continue;
          const assertions = [...s.xml.matchAll(/<(?:[\w-]+:)?Assertion[\s>]/g)]
            .length;
          const nameIdComment = /<(?:[\w-]+:)?NameID[^>]*>[^<]*<!--/.test(
            s.xml,
          );
          if (assertions > 1 || nameIdComment)
            emit({
              dedupe: shortHash(s.xml),
              confidence: "low",
              evidence:
                assertions > 1
                  ? `${assertions} \`Assertion\` elements in one message (signature-wrapping surface).`
                  : "`NameID` contains an XML comment (comment-injection surface).",
            });
        }
      },
    },
  ),
];

export const oauthSamlChecks: Check[] = [...oauthChecks, ...samlChecks];
