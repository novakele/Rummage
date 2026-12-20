import { describe, expect, it } from "vitest";

import {
  ACTIVE_PROBES,
  observe,
  PROBE_ORIGIN,
  type RawExchange,
  tamperJwtSig,
} from "../src";

function ex(p: Partial<RawExchange>): RawExchange {
  return {
    method: "GET",
    url: "https://api.shop.test/me",
    host: "api.shop.test",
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
const probe = (id: string) => ACTIVE_PROBES.find((p) => p.id === id)!;

describe("tamperJwtSig", () => {
  it("changes only the signature segment", () => {
    const t = "aaa.bbb.ccc";
    const out = tamperJwtSig(t);
    expect(out.startsWith("aaa.bbb.")).toBe(true);
    expect(out).not.toBe(t);
  });
  it("handles an empty signature", () => {
    expect(tamperJwtSig("aaa.bbb.")).toBe("aaa.bbb.AAAA");
  });
});

describe("active-cors-arbitrary-origin", () => {
  const p = probe("active-cors-arbitrary-origin");
  const original = observe(
    ex({
      resHeaders: { "Access-Control-Allow-Origin": ["https://shop.test"] },
    }),
  );

  it("applies to a CORS-speaking GET", () => {
    expect(p.applies(original)).toBe(true);
  });
  it("does not apply to a POST (would replay a body)", () => {
    expect(
      p.applies(
        observe(
          ex({
            method: "POST",
            resHeaders: { "Access-Control-Allow-Origin": ["x"] },
          }),
        ),
      ),
    ).toBe(false);
  });
  it("build sets the canary Origin", () => {
    expect(p.build(original).setHeaders).toEqual([["Origin", PROBE_ORIGIN]]);
  });
  it("confirms when the probe reflects the canary origin + credentials", () => {
    const probed = observe(
      ex({
        resHeaders: {
          "Access-Control-Allow-Origin": [PROBE_ORIGIN],
          "Access-Control-Allow-Credentials": ["true"],
        },
      }),
    );
    const r = p.judge(probed, original)!;
    expect(r.confidence).toBe("high");
    expect(r.notes).toBeDefined();
  });
  it("stays silent when the origin is not reflected", () => {
    const probed = observe(
      ex({
        resHeaders: { "Access-Control-Allow-Origin": ["https://shop.test"] },
      }),
    );
    expect(p.judge(probed, original)).toBeUndefined();
  });
});

describe("active-missing-authorization", () => {
  const p = probe("active-missing-authorization");
  const original = observe(
    ex({
      reqHeaders: { Authorization: ["Bearer x"] },
      resBody: "secret data here",
    }),
  );

  it("applies to an authed 2xx GET", () => {
    expect(p.applies(original)).toBe(true);
  });
  it("removes auth + cookie", () => {
    expect(p.build(original).removeHeaders).toEqual([
      "authorization",
      "cookie",
    ]);
  });
  it("confirms when the stripped request still returns a full 2xx body", () => {
    const probed = observe(ex({ status: 200, resBody: "secret data here" }));
    expect(p.judge(probed, original)?.confidence).toBe("high");
  });
  it("is silent when the stripped request is rejected", () => {
    expect(
      p.judge(observe(ex({ status: 401, resBody: "" })), original),
    ).toBeUndefined();
  });
});

describe("active-jwt-sig-not-validated", () => {
  const p = probe("active-jwt-sig-not-validated");
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc";
  const original = observe(
    ex({ reqHeaders: { Authorization: [`Bearer ${jwt}`] }, status: 200 }),
  );

  it("applies to a 2xx GET carrying a bearer JWT", () => {
    expect(p.applies(original)).toBe(true);
  });
  it("tampered token keeps the header/payload", () => {
    const h = p.build(original).setHeaders![0]![1];
    expect(h.startsWith("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.")).toBe(
      true,
    );
    expect(h).not.toContain(".abc");
  });
  it("confirms when the tampered token is still accepted", () => {
    expect(p.judge(observe(ex({ status: 200 })), original)?.confidence).toBe(
      "high",
    );
  });
  it("is silent when the tampered token is rejected", () => {
    expect(p.judge(observe(ex({ status: 401 })), original)).toBeUndefined();
  });
});

describe("active-jwt-alg-none", () => {
  const p = probe("active-jwt-alg-none");
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc";
  const original = observe(
    ex({ reqHeaders: { Authorization: [`Bearer ${jwt}`] }, status: 200 }),
  );

  it("applies to a 2xx GET carrying a bearer JWT", () => {
    expect(p.applies(original)).toBe(true);
  });
  it("rewrites to an unsigned alg:none token (empty sig, same claims)", () => {
    const h = p.build(original).setHeaders![0]![1];
    // {"alg":"none","typ":"JWT"} header, original payload, empty signature.
    expect(h).toBe("Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.");
  });
  it("confirms when the unsigned token is still accepted", () => {
    expect(p.judge(observe(ex({ status: 200 })), original)?.confidence).toBe(
      "high",
    );
  });
  it("is silent when the unsigned token is rejected", () => {
    expect(p.judge(observe(ex({ status: 401 })), original)).toBeUndefined();
  });
});
