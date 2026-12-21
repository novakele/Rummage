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
    expect(p.build!(original).setHeaders).toEqual([["Origin", PROBE_ORIGIN]]);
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
    expect(p.build!(original).removeHeaders).toEqual([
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
    const h = p.build!(original).setHeaders![0]![1];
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
    const h = p.build!(original).setHeaders![0]![1];
    // {"alg":"none","typ":"JWT"} header, original payload, empty signature.
    expect(h).toBe(
      "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.",
    );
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

// --- Intrusive payload probes ---------------------------------------------
const htmlRes = (body: string): Partial<RawExchange> => ({
  resHeaders: { "Content-Type": ["text/html"] },
  resBody: body,
});

describe("active-xss-reflected (intrusive)", () => {
  const p = probe("active-xss-reflected");
  const orig = observe(
    ex({ url: "https://shop.test/s?q=hi", ...htmlRes("no marker here") }),
  );

  it("is marked intrusive and applies to a GET with query params", () => {
    expect(p.intrusive).toBe(true);
    expect(p.applies(orig)).toBe(true);
    expect(p.applies(observe(ex({ url: "https://shop.test/s" })))).toBe(false);
  });
  it("builds GET attempts that inject the marker into a param", () => {
    const atts = p.attempts!(orig);
    expect(atts.length).toBeGreaterThan(0);
    expect(atts[0]!.mutation.method).toBe("GET");
    expect(atts[0]!.mutation.rawQuery).toContain("q=");
    expect(atts[0]!.marker).toBeDefined();
  });
  it("only sends tag-breakout payloads (quote/attr-only can't confirm)", () => {
    // A correctly-escaping app echoes attr-only payloads into TEXT verbatim;
    // confirming on those is a false positive, so they aren't sent.
    for (const a of p.attempts!(orig))
      expect(a.marker!.includes("<") && a.marker!.includes(">")).toBe(true);
  });
  it("confirms only when the exact payload is reflected unencoded in HTML", () => {
    const att = p.attempts!(orig)[0]!;
    const hit = observe(
      ex({ url: "https://shop.test/s?q=hi", ...htmlRes(`x ${att.marker} y`) }),
    );
    expect(p.judge(hit, orig, att)?.confidence).toBe("high");
    // Encoded/absent reflection → no finding.
    const miss = observe(
      ex({ url: "https://shop.test/s?q=hi", ...htmlRes("x &lt;svg&gt; y") }),
    );
    expect(p.judge(miss, orig, att)).toBeUndefined();
  });
});

describe("active-path-traversal (intrusive)", () => {
  const p = probe("active-path-traversal");
  const orig = observe(
    ex({ url: "https://shop.test/d?file=a.txt", resBody: "normal" }),
  );
  it("confirms on an /etc/passwd signature that wasn't already present", () => {
    const att = p.attempts!(orig)[0]!;
    const hit = observe(
      ex({
        url: "https://shop.test/d?file=a.txt",
        resBody: "root:x:0:0:root:/root:/bin/bash",
      }),
    );
    expect(p.judge(hit, orig, att)?.confidence).toBe("high");
    expect(
      p.judge(observe(ex({ resBody: "normal" })), orig, att),
    ).toBeUndefined();
  });
});

describe("active-open-redirect (intrusive)", () => {
  const p = probe("active-open-redirect");
  const orig = observe(ex({ url: "https://shop.test/go?next=/home" }));
  it("applies when a redirect-ish param is present", () => {
    expect(p.applies(orig)).toBe(true);
  });
  it("confirms when Location points at the canary host", () => {
    const att = p.attempts!(orig)[0]!;
    const hit = observe(
      ex({
        status: 302,
        resHeaders: { Location: ["https://rummage-oob.invalid/"] },
      }),
    );
    expect(p.judge(hit, orig, att)?.confidence).toBe("high");
    const miss = observe(
      ex({ status: 302, resHeaders: { Location: ["https://shop.test/home"] } }),
    );
    expect(p.judge(miss, orig, att)).toBeUndefined();
  });
});

describe("active-sqli-error (intrusive)", () => {
  const p = probe("active-sqli-error");
  const orig = observe(ex({ url: "https://shop.test/i?id=1", resBody: "ok" }));
  it("confirms on a DB error that wasn't in the original", () => {
    const att = p.attempts!(orig)[0]!;
    const hit = observe(
      ex({ resBody: "You have an error in your SQL syntax; check the manual" }),
    );
    expect(p.judge(hit, orig, att)?.confidence).toBe("high");
    expect(p.judge(observe(ex({ resBody: "ok" })), orig, att)).toBeUndefined();
  });
});

describe("active-ssti (intrusive)", () => {
  const p = probe("active-ssti");
  const orig = observe(
    ex({ url: "https://shop.test/t?name=x", resBody: "hi x" }),
  );
  it("confirms when the expression evaluated (result present, raw payload absent)", () => {
    const att = p.attempts!(orig).find((a) => a.marker === "{{1337*1337}}")!;
    expect(att.expect).toBe("1787569");
    expect(
      p.judge(observe(ex({ resBody: "hi 1787569" })), orig, att)?.confidence,
    ).toBe("high");
    // Reflected-but-unrendered payload → not SSTI.
    expect(
      p.judge(observe(ex({ resBody: "hi {{1337*1337}}" })), orig, att),
    ).toBeUndefined();
  });
});
