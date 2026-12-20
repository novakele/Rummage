import { describe, expect, it } from "vitest";

import {
  base64urlEncode,
  crackJwtHs,
  forgeJwtHs,
  hmacSha256,
  hs256Signature,
  hsSignature,
  isCrackableJwt,
  observe,
  parseJwt,
  type RawExchange,
  scan,
  setExtraJwtSecrets,
  sha256,
  sha384,
  sha512,
  utf8Bytes,
  WEAK_JWT_SECRETS,
  weakSecretChecks,
} from "../src";

const hex = (bytes: number[]): string =>
  bytes.map((b) => b.toString(16).padStart(2, "0")).join("");

/** Mint an HS256 JWT for tests. */
function mint(payload: Record<string, unknown>, secret: string): string {
  const h = base64urlEncode(
    utf8Bytes(JSON.stringify({ alg: "HS256", typ: "JWT" })),
  );
  const p = base64urlEncode(utf8Bytes(JSON.stringify(payload)));
  return `${h}.${p}.${hs256Signature(`${h}.${p}`, secret)}`;
}

describe("sha256 / hmac (known vectors)", () => {
  it("SHA-256 of 'abc'", () => {
    expect(hex(sha256(utf8Bytes("abc")))).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });
  it("SHA-256 of empty string", () => {
    expect(hex(sha256([]))).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
  });
  it("HMAC-SHA256 RFC 4231 test case 2", () => {
    const mac = hmacSha256(
      utf8Bytes("Jefe"),
      utf8Bytes("what do ya want for nothing?"),
    );
    expect(hex(mac)).toBe(
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    );
  });
  it("SHA-512 of 'abc'", () => {
    expect(hex(sha512(utf8Bytes("abc")))).toBe(
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
  });
  it("SHA-512 of empty string", () => {
    expect(hex(sha512([]))).toBe(
      "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    );
  });
  it("SHA-384 of 'abc'", () => {
    expect(hex(sha384(utf8Bytes("abc")))).toBe(
      "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    );
  });
});

describe("JWT crack / forge", () => {
  const token = mint({ sub: "1", role: "user" }, "secret");

  it("parses and recognises a crackable HS256 token", () => {
    expect(isCrackableJwt(token)).toBe(true);
    expect(parseJwt(token)?.payload["role"]).toBe("user");
  });

  it("recovers a weak secret from the bundled list", () => {
    expect(crackJwtHs(token, WEAK_JWT_SECRETS)).toBe("secret");
  });

  it("does NOT crack a strong secret", () => {
    const strong = mint({ sub: "1" }, "Z9!q7_wvB2#kLp8@rT3^xH6&mN1$cE4");
    expect(crackJwtHs(strong, WEAK_JWT_SECRETS)).toBeUndefined();
  });

  it("forges a token that verifies under the recovered secret", () => {
    const forged = forgeJwtHs(token, "secret", { role: "admin" })!;
    const j = parseJwt(forged)!;
    expect(j.payload["role"]).toBe("admin");
    // The forged signature must be self-consistent under the same secret.
    expect(hs256Signature(j.signingInput, "secret")).toBe(j.signature);
  });

  for (const alg of ["HS384", "HS512"] as const) {
    it(`cracks and forges an ${alg} token (keeps alg)`, () => {
      const h = base64urlEncode(utf8Bytes(JSON.stringify({ alg, typ: "JWT" })));
      const p = base64urlEncode(utf8Bytes(JSON.stringify({ sub: "1" })));
      const t = `${h}.${p}.${hsSignature(alg, `${h}.${p}`, "secret")!}`;
      expect(isCrackableJwt(t)).toBe(true);
      expect(crackJwtHs(t, WEAK_JWT_SECRETS)).toBe("secret");
      const forged = forgeJwtHs(t, "secret", { role: "admin" })!;
      const j = parseJwt(forged)!;
      expect(j.alg).toBe(alg);
      expect(j.payload["role"]).toBe("admin");
      expect(hsSignature(alg, j.signingInput, "secret")).toBe(j.signature);
    });
  }
});

describe("weak-secret check (end to end)", () => {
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
  const run = (raw: RawExchange) =>
    scan(observe(raw), weakSecretChecks).filter(
      (f) => f.checkId === "jwt-signing-secret-recovered",
    );

  it("fires on a bearer token signed with a weak secret, and surfaces key + forgery", () => {
    const token = mint({ sub: "1", admin: false }, "changeme");
    const findings = run(
      ex({ reqHeaders: { Authorization: [`Bearer ${token}`] } }),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]!.secret).toBe("changeme");
    expect(typeof findings[0]!.forged).toBe("string");
  });

  it("stays silent on a strong-secret token", () => {
    const token = mint({ sub: "1" }, "f3Q!8xV2_wP9#tL6@rK4^mB1&nZ7$cE0");
    expect(
      run(ex({ reqHeaders: { Authorization: [`Bearer ${token}`] } })),
    ).toHaveLength(0);
  });

  it("finds a JWT inside a cookie too", () => {
    const token = mint({ sid: "x" }, "jwt_secret");
    const findings = run(ex({ reqHeaders: { Cookie: [`session=${token}`] } }));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.secret).toBe("jwt_secret");
  });

  it("cracks with a user-supplied custom secret, then stops after it's cleared", () => {
    const custom = "acme-corp-signing-2026";
    const token = mint({ sub: "1" }, custom);
    const req = ex({ reqHeaders: { Authorization: [`Bearer ${token}`] } });
    expect(run(req)).toHaveLength(0); // not in the bundled list
    setExtraJwtSecrets([custom, "  ", custom]); // dedupe + trim
    const findings = run(req);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.secret).toBe(custom);
    setExtraJwtSecrets([]); // reset so later tests are unaffected
    expect(run(req)).toHaveLength(0);
  });
});
