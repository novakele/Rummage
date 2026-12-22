import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { jwtChecks } from "../src/checks/jwt";

// Made-up JWT segments (base64url of tiny JSON). NEVER a real token.
const H_NONE = "eyJhbGciOiJub25lIn0"; // {"alg":"none"}
const H_HS = "eyJhbGciOiJIUzI1NiJ9"; // {"alg":"HS256"}
const H_KID = "eyJhbGciOiJIUzI1NiIsImtpZCI6ImtleS0xIn0"; // +kid
const H_JKU =
  "eyJhbGciOiJIUzI1NiIsImprdSI6Imh0dHBzOi8vZXZpbC50ZXN0L2p3a3MuanNvbiJ9"; // +jku
const H_JWK = "eyJhbGciOiJIUzI1NiIsImp3ayI6eyJrdHkiOiJvY3QifX0"; // +jwk
const P_SUB = "eyJzdWIiOiIxIn0"; // {"sub":"1"}
const P_EXP_FUT = "eyJzdWIiOiIxIiwiZXhwIjo5OTk5OTk5OTk5fQ"; // exp 9999999999
const P_EXP_PAST = "eyJzdWIiOiIxIiwiZXhwIjoxfQ"; // exp 1
const P_LIFE_LONG =
  "eyJzdWIiOiIxIiwiaWF0IjoxMDAwMDAwMDAwLCJleHAiOjEwMDA4NjQwMDF9"; // ~10d
const P_LIFE_SHORT =
  "eyJzdWIiOiIxIiwiaWF0IjoxMDAwMDAwMDAwLCJleHAiOjEwMDAwMDA2MDB9"; // 600s
const P_IAT = "eyJzdWIiOiIxIiwiaWF0IjoxMDAwMDAwMDAwfQ"; // has iat
const P_SENS = "eyJzdWIiOiIxIiwiZW1haWwiOiJ4Iiwicm9sZXMiOiJhZG1pbiJ9"; // email+roles

const jwt = (h: string, p: string, sig = "sig"): string => `${h}.${p}.${sig}`;

function ex(p: Partial<RawExchange>): RawExchange {
  return {
    method: "GET",
    url: "https://shop.test/",
    host: "shop.test",
    port: 443,
    tls: true,
    reqHeaders: {},
    reqBody: "",
    status: 200,
    resHeaders: {},
    resBody: "",
    ...p,
  };
}
const ids = (r: RawExchange): string[] =>
  scan(observe(r), jwtChecks).map((f) => f.checkId);
const auth = (tok: string): Partial<RawExchange> => ({
  reqHeaders: { authorization: [`Bearer ${tok}`] },
});

describe("§7 JWT passive checks", () => {
  it("alg:none / unsigned", () => {
    expect(ids(ex(auth(jwt(H_NONE, P_SUB, ""))))).toContain("jwt-alg-none");
    expect(ids(ex(auth(jwt(H_HS, P_SUB, ""))))).toContain("jwt-alg-none"); // empty sig
    expect(ids(ex(auth(jwt(H_HS, P_SUB))))).not.toContain("jwt-alg-none");
  });

  it("dedupe is per-host, not per-token (no spam on rotating JWTs)", () => {
    const dd = (tok: string): string[] =>
      scan(observe(ex(auth(tok))), jwtChecks)
        .filter((f) => f.checkId === "jwt-alg-none")
        .map((f) => f.dedupe);
    // Two DIFFERENT alg:none tokens on one host must share one dedupe key.
    expect(dd(jwt(H_NONE, P_SUB, ""))).toEqual(["alg-none"]);
    expect(dd(jwt(H_NONE, "eyJzdWIiOiI5OTkifQ", ""))).toEqual(["alg-none"]);
  });

  it("alg-confusion tell (HS* with key reference)", () => {
    expect(ids(ex(auth(jwt(H_KID, P_SUB))))).toContain("jwt-alg-confusion");
    expect(ids(ex(auth(jwt(H_HS, P_SUB))))).not.toContain("jwt-alg-confusion");
  });

  it("missing exp", () => {
    expect(ids(ex(auth(jwt(H_HS, P_SUB))))).toContain("jwt-missing-exp");
    expect(ids(ex(auth(jwt(H_HS, P_EXP_FUT))))).not.toContain(
      "jwt-missing-exp",
    );
  });

  it("expired token on a 2xx request", () => {
    expect(ids(ex(auth(jwt(H_HS, P_EXP_PAST))))).toContain("jwt-expired");
    expect(ids(ex(auth(jwt(H_HS, P_EXP_FUT))))).not.toContain("jwt-expired");
    // Not from the request (body only) → not flagged as "presented".
    expect(
      ids(
        ex({
          resBody: jwt(H_HS, P_EXP_PAST),
          resHeaders: { "content-type": ["application/json"] },
        }),
      ),
    ).not.toContain("jwt-expired");
  });

  it("excessive lifetime", () => {
    expect(ids(ex(auth(jwt(H_HS, P_LIFE_LONG))))).toContain(
      "jwt-excessive-lifetime",
    );
    expect(ids(ex(auth(jwt(H_HS, P_LIFE_SHORT))))).not.toContain(
      "jwt-excessive-lifetime",
    );
  });

  it("missing iat/nbf", () => {
    expect(ids(ex(auth(jwt(H_HS, P_SUB))))).toContain("jwt-missing-iat-nbf");
    expect(ids(ex(auth(jwt(H_HS, P_IAT))))).not.toContain(
      "jwt-missing-iat-nbf",
    );
  });

  it("sensitive claims", () => {
    expect(ids(ex(auth(jwt(H_HS, P_SENS))))).toContain("jwt-sensitive-claims");
    expect(ids(ex(auth(jwt(H_HS, P_SUB))))).not.toContain(
      "jwt-sensitive-claims",
    );
  });

  it("kid surface", () => {
    expect(ids(ex(auth(jwt(H_KID, P_SUB))))).toContain("jwt-kid-present");
    expect(ids(ex(auth(jwt(H_HS, P_SUB))))).not.toContain("jwt-kid-present");
  });

  it("jku/x5u surface", () => {
    expect(ids(ex(auth(jwt(H_JKU, P_SUB))))).toContain("jwt-jku-x5u-present");
    expect(ids(ex(auth(jwt(H_HS, P_SUB))))).not.toContain(
      "jwt-jku-x5u-present",
    );
  });

  it("embedded jwk", () => {
    expect(ids(ex(auth(jwt(H_JWK, P_SUB))))).toContain("jwt-jwk-embedded");
    expect(ids(ex(auth(jwt(H_HS, P_SUB))))).not.toContain("jwt-jwk-embedded");
  });

  it("JWT in URL (not when only in a header)", () => {
    expect(
      ids(ex({ url: `https://shop.test/cb?t=${jwt(H_HS, P_SUB)}` })),
    ).toContain("jwt-in-url");
    expect(ids(ex(auth(jwt(H_HS, P_SUB))))).not.toContain("jwt-in-url");
  });

  it("no JWT present → nothing fires", () => {
    expect(
      ids(ex({ reqHeaders: { authorization: ["Bearer abc.def"] } })),
    ).toEqual([]);
  });

  it("redaction: evidence never contains the signature segment", () => {
    const token = jwt(H_KID, P_SENS, "Zq9UniqueSignatureSegmentZz");
    const sig = token.split(".")[2]!;
    for (const f of scan(observe(ex(auth(token))), jwtChecks)) {
      expect(f.evidence ?? "").not.toContain(token);
      expect(f.evidence ?? "").not.toContain(sig);
    }
  });
});
