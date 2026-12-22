/**
 * §7/§8 flagship: recover a JWT's signing secret offline and forge a token.
 *
 * We collect every JWT the exchange exposes (Authorization bearer, cookies,
 * request/response bodies), and for each HS256 token try the bundled weak-secret
 * list by recomputing the HMAC ourselves. A hit is a CONFIRMED finding: we show
 * the recovered key and a freshly-forged token (the user owns this traffic — the
 * whole point of the check is to hand them a working forgery).
 */
import { crackJwtHs, forgeJwtHs, isCrackableJwt, parseJwt } from "../crack";
import { WEAK_JWT_SECRETS } from "../data/weak-secrets";
import { defineCheck } from "../define";
import { hashValue } from "../helpers";
import type { Check, Observed } from "../types";

const JWT_RE = /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;

/** Every distinct JWT-shaped string in the exchange. */
function collectJwts(o: Observed): string[] {
  const found = new Set<string>();
  const auth = o.reqHeaders.get("authorization");
  if (auth !== undefined) {
    const m = /^bearer\s+(\S+)/i.exec(auth);
    if (m) found.add(m[1]!);
  }
  for (const c of o.reqCookies)
    if (c.value.startsWith("eyJ")) found.add(c.value);
  for (const c of o.setCookies)
    if (c.value.startsWith("eyJ")) found.add(c.value);
  for (const hay of [o.reqBody, o.resBody]) {
    const matches = hay.match(JWT_RE);
    if (matches) for (const t of matches) found.add(t);
  }
  return [...found];
}

export const weakSecretChecks: Check[] = [
  defineCheck(
    {
      id: "jwt-signing-secret-recovered",
      title: "JWT signed with a weak/known secret (key recovered)",
      tier: "confirmed",
      cwe: ["CWE-1391", "CWE-321"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) =>
        o.reqHeaders.has("authorization") ||
        o.reqCookies.some((c) => c.value.startsWith("eyJ")) ||
        o.setCookies.some((c) => c.value.startsWith("eyJ")) ||
        o.reqBody.includes("eyJ") ||
        o.resBody.includes("eyJ"),
      run: ({ o, emit }) => {
        for (const token of collectJwts(o)) {
          if (!isCrackableJwt(token)) continue;
          const secret = crackJwtHs(token, WEAK_JWT_SECRETS);
          if (secret === undefined) continue;
          const alg = parseJwt(token)?.alg ?? "HMAC";
          const forged = forgeJwtHs(token, secret);
          emit({
            // The recovered signing KEY is the subject (stable across tokens);
            // keying on the rotating token would re-report the same key.
            dedupe: hashValue(secret),
            confidence: "high",
            title: `${alg} JWT signed with a weak/known secret (key recovered)`,
            evidence: `${alg} JWT verifies under a bundled weak/default secret — the key is recoverable offline.`,
            secret,
            forged: forged ?? undefined,
          });
        }
      },
    },
  ),
];
