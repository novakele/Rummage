/**
 * §7 JWT — passive checks over any JWT observed in a request/response pair.
 * PASSIVE only: we read the header/payload and flag weak-crypto *indicators*; the
 * HS-family / known-key crack-and-forge (#72) is a separate wave, elsewhere.
 *
 * We never reimplement base64url: `decodeToken` (from ../decode) already parses a
 * JWT payload to claims, and calling it on the *header* segment parses that too.
 * Evidence is redaction-safe — only alg values, claim NAMES or a short hash of the
 * token, never the whole token or its signature.
 */
import { decodeToken } from "../decode";
import { defineCheck } from "../define";
import { hashValue } from "../helpers";
import type { Check, Observed } from "../types";

/** A JWT found in an exchange, with where it was seen and its parsed parts. */
export interface FoundJwt {
  token: string;
  /** Human locations the same token was seen at (e.g. "Authorization", "URL"). */
  wheres: string[];
  parts: string[];
  header: Record<string, unknown>;
  claims: Record<string, unknown>;
  /** `exp` in epoch ms, if present and sane. */
  expMs?: number;
}

/** A `{"…` JSON object base64url-encodes to `eyJ`, so every real JWT segment does. */
const JWT_RE = /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?/g;

/** Parse a candidate string as a JWT, reusing `decodeToken` for both segments. */
export function parseJwt(token: string): FoundJwt | undefined {
  const parts = token.split(".");
  if (parts.length < 2 || parts.length > 3) return undefined;
  const payload = decodeToken(token);
  // `decodeToken` returns kind "jwt" only when the payload is real JSON.
  if (payload.kind !== "jwt" || payload.claims === undefined) return undefined;
  const header = decodeToken(parts[0] ?? "").claims ?? {};
  return {
    token,
    wheres: [],
    parts,
    header,
    claims: payload.claims,
    expMs: payload.expMs,
  };
}

/** Cheap gate: is there anywhere a JWT could be hiding? */
export function hasJwtSurface(o: Observed): boolean {
  return (
    o.reqHeaders.has("authorization") ||
    o.reqCookies.length > 0 ||
    o.setCookies.length > 0 ||
    o.resBody.includes("eyJ") ||
    o.url.includes("eyJ")
  );
}

/** Every distinct JWT in the exchange, each tagged with where it was seen. */
export function findJwts(o: Observed): FoundJwt[] {
  const byToken = new Map<string, Set<string>>();
  const add = (text: string | undefined, where: string): void => {
    if (text === undefined || text === "") return;
    for (const m of text.matchAll(JWT_RE)) {
      const t = m[0];
      if (t === undefined) continue;
      let s = byToken.get(t);
      if (s === undefined) {
        s = new Set<string>();
        byToken.set(t, s);
      }
      s.add(where);
    }
  };
  add(o.reqHeaders.get("authorization"), "Authorization");
  for (const c of o.reqCookies) add(c.value, `cookie "${c.name}"`);
  for (const sc of o.setCookies) add(sc.value, `Set-Cookie "${sc.name}"`);
  add(o.resBody, "response body");
  add(o.url, "URL");

  const out: FoundJwt[] = [];
  for (const [token, wheres] of byToken) {
    const parsed = parseJwt(token);
    if (parsed !== undefined) {
      parsed.wheres = [...wheres];
      out.push(parsed);
    }
  }
  return out;
}

const alg = (j: FoundJwt): string =>
  typeof j.header["alg"] === "string" ? j.header["alg"] : "";
const num = (
  claims: Record<string, unknown>,
  k: string,
): number | undefined => {
  const v = claims[k];
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
};

/** Claim NAMES that usually mean PII / authorization data sitting in the payload. */
const SENSITIVE_CLAIMS = new Set([
  "email",
  "mail",
  "phone",
  "phone_number",
  "ssn",
  "sin",
  "dob",
  "birthdate",
  "address",
  "password",
  "pwd",
  "secret",
  "api_key",
  "apikey",
  "credit_card",
  "card",
  "cvv",
  "role",
  "roles",
  "groups",
  "permissions",
  "authorities",
  "is_admin",
  "isadmin",
]);

/** Lifetime (exp-iat) above this, in seconds, is "excessive" for a bearer token. */
const LONG_LIVED_S = 86400; // 1 day

export const jwtChecks: Check[] = [
  defineCheck(
    {
      id: "jwt-alg-none",
      title: "JWT uses alg:none or is unsigned",
      tier: "confirmed",
      cwe: ["CWE-347"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasJwtSurface,
      run: ({ o, emit }) => {
        for (const j of findJwts(o)) {
          const a = alg(j).toLowerCase();
          const sigEmpty = j.parts.length < 3 || (j.parts[2] ?? "") === "";
          if (a === "none")
            emit({
              dedupe: "alg-none",
              confidence: "medium",
              title: `JWT uses alg:${alg(j)}`,
              evidence: `JWT header \`alg:${alg(j)}\` — exploitable only if the server does not reject it.`,
            });
          else if (sigEmpty)
            emit({
              dedupe: "empty-sig",
              confidence: "medium",
              title: `JWT alg:${alg(j)} has an empty signature`,
              evidence: `JWT with \`alg:${alg(j)}\` but an empty signature segment (unsigned).`,
            });
        }
      },
    },
  ),
  // NOTE: #73 is not reliably passive — a single HS* token cannot reveal that its
  // issuer actually uses asymmetric keys. We fire only the strong tell: an HS*
  // token that also carries an asymmetric key-reference header (kid/jku/x5u/x5t).
  defineCheck(
    {
      id: "jwt-alg-confusion",
      title: "JWT HMAC alg with asymmetric key reference (alg-confusion tell)",
      tier: "candidate",
      cwe: ["CWE-347"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasJwtSurface,
      run: ({ o, emit }) => {
        for (const j of findJwts(o)) {
          const a = alg(j).toLowerCase();
          const hasKeyRef =
            "kid" in j.header ||
            "jku" in j.header ||
            "x5u" in j.header ||
            "x5t" in j.header;
          if (a.startsWith("hs") && hasKeyRef)
            emit({
              dedupe: "confusion",
              confidence: "low",
              title: `JWT HMAC alg:${alg(j)} carries an asymmetric key reference`,
              evidence: `HMAC token (\`alg:${alg(j)}\`) carries an asymmetric key reference — RS256→HS256 confusion if the issuer signs asymmetrically.`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "jwt-missing-exp",
      title: "JWT has no exp claim",
      tier: "candidate",
      cwe: ["CWE-613"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: hasJwtSurface,
      run: ({ o, emit }) => {
        for (const j of findJwts(o)) {
          if (!("exp" in j.claims))
            emit({
              dedupe: "missing-exp",
              confidence: "medium",
              evidence: "JWT payload has no `exp` claim (token never expires).",
            });
        }
      },
    },
  ),
  // NOTE: needs capture time; we use scan time (≈ capture time for live scans).
  defineCheck(
    {
      id: "jwt-expired",
      title: "Expired JWT still presented on an authenticated request",
      tier: "candidate",
      cwe: ["CWE-613"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: hasJwtSurface,
      run: ({ o, emit }) => {
        if (o.status < 200 || o.status >= 300) return;
        for (const j of findJwts(o)) {
          const fromReq = j.wheres.some(
            (w) => w === "Authorization" || w.startsWith("cookie "),
          );
          if (fromReq && j.expMs !== undefined && j.expMs < Date.now())
            emit({
              dedupe: "expired",
              confidence: "medium",
              evidence:
                "A JWT whose `exp` is in the past was accepted on a 2xx response (expiry not enforced).",
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "jwt-excessive-lifetime",
      title: "JWT has an excessive lifetime",
      tier: "candidate",
      cwe: ["CWE-613"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: hasJwtSurface,
      run: ({ o, emit }) => {
        for (const j of findJwts(o)) {
          const iat = num(j.claims, "iat");
          const exp = num(j.claims, "exp");
          if (
            iat !== undefined &&
            exp !== undefined &&
            exp - iat > LONG_LIVED_S
          )
            emit({
              dedupe: "long-lived",
              confidence: "low",
              title: `JWT lifetime ~${Math.round((exp - iat) / 3600)}h (excessive)`,
              evidence: `JWT lifetime is ~${Math.round((exp - iat) / 3600)}h (exp−iat), beyond a short-lived token.`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "jwt-missing-iat-nbf",
      title: "JWT has neither iat nor nbf",
      tier: "info",
      cwe: ["CWE-613"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      when: hasJwtSurface,
      run: ({ o, emit }) => {
        for (const j of findJwts(o)) {
          if (!("iat" in j.claims) && !("nbf" in j.claims))
            emit({
              dedupe: "missing-iat-nbf",
              confidence: "low",
              evidence:
                "JWT payload has neither `iat` nor `nbf` (no issuance window).",
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "jwt-sensitive-claims",
      title: "JWT payload carries sensitive data",
      tier: "candidate",
      cwe: ["CWE-312"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasJwtSurface,
      run: ({ o, emit }) => {
        for (const j of findJwts(o)) {
          const hits = Object.keys(j.claims).filter((k) =>
            SENSITIVE_CLAIMS.has(k.toLowerCase()),
          );
          if (hits.length > 0)
            emit({
              // Key on the sorted claim-NAME set: a stable issuer property, so
              // one finding per host per claim shape (not per rotating token).
              dedupe: hashValue(hits.slice().sort().join(",")),
              confidence: "medium",
              // NAMES only — the JWT payload is only base64, not encrypted.
              title: `JWT payload carries sensitive claim(s): ${hits.join(", ")}`,
              evidence: `JWT payload carries sensitive claim(s): \`${hits.join("`, `")}\` (payload is not encrypted).`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "jwt-kid-present",
      title: "JWT header has a kid (injection surface)",
      tier: "info",
      cwe: ["CWE-347"],
      owasp: "A08:2021 Software and Data Integrity Failures",
    },
    {
      when: hasJwtSurface,
      run: ({ o, emit }) => {
        for (const j of findJwts(o)) {
          if ("kid" in j.header)
            emit({
              dedupe: "kid",
              confidence: "low",
              evidence:
                "JWT header has a `kid` — a SQLi/path/command injection surface for key selection.",
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "jwt-jku-x5u-present",
      title: "JWT header has a jku/x5u URL (SSRF / key-injection surface)",
      tier: "info",
      cwe: ["CWE-918"],
      owasp: "A10:2021 Server-Side Request Forgery (SSRF)",
    },
    {
      when: hasJwtSurface,
      run: ({ o, emit }) => {
        for (const j of findJwts(o)) {
          const url = j.header["jku"] ?? j.header["x5u"];
          if (typeof url === "string") {
            const which = "jku" in j.header ? "jku" : "x5u";
            emit({
              dedupe: hashValue(url),
              confidence: "medium",
              title: `JWT header ${which} points at an external key URL`,
              evidence: `JWT header \`${which}\` points at a key URL: \`${url}\` — fetched key material / SSRF surface.`,
            });
          }
        }
      },
    },
  ),
  defineCheck(
    {
      id: "jwt-jwk-embedded",
      title: "JWT header embeds a jwk (self-signed-key pattern)",
      tier: "candidate",
      cwe: ["CWE-347"],
      owasp: "A08:2021 Software and Data Integrity Failures",
    },
    {
      when: hasJwtSurface,
      run: ({ o, emit }) => {
        for (const j of findJwts(o)) {
          if ("jwk" in j.header)
            emit({
              dedupe: "jwk",
              confidence: "medium",
              evidence:
                "JWT header embeds a `jwk` — accepting it lets an attacker sign with their own key.",
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "jwt-in-url",
      title: "JWT in URL",
      tier: "confirmed",
      cwe: ["CWE-598"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      // Fragments (#…) are never sent to the server, so exclude them here;
      // a fragment JWT is covered by oauth-token-in-fragment instead.
      when: (o) => o.url.split("#")[0]!.includes("eyJ"),
      run: ({ o, emit }) => {
        const urlNoFrag = o.url.split("#")[0]!;
        for (const j of findJwts(o)) {
          if (j.wheres.includes("URL") && urlNoFrag.includes(j.token))
            emit({
              dedupe: o.path,
              confidence: "high",
              evidence:
                "A JWT appears in the request URL query/path (logged, cached, leaked via Referer).",
            });
        }
      },
    },
  ),
];
