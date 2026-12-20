import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { corsCacheChecks } from "../src/checks/corscache";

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
  scan(observe(r), corsCacheChecks).map((f) => f.checkId);

describe("§2 CORS", () => {
  it("28 flags ACAO reflecting the Origin, not a fixed ACAO", () => {
    expect(
      ids(
        ex({
          reqHeaders: { Origin: ["https://evil.test"] },
          resHeaders: { "Access-Control-Allow-Origin": ["https://evil.test"] },
        }),
      ),
    ).toContain("cors-acao-reflects-origin");
    expect(
      ids(
        ex({
          reqHeaders: { Origin: ["https://evil.test"] },
          resHeaders: { "Access-Control-Allow-Origin": ["https://shop.test"] },
        }),
      ),
    ).not.toContain("cors-acao-reflects-origin");
  });

  it("29 flags ACAO: *", () => {
    expect(
      ids(ex({ resHeaders: { "Access-Control-Allow-Origin": ["*"] } })),
    ).toContain("cors-acao-wildcard");
    expect(
      ids(
        ex({
          resHeaders: { "Access-Control-Allow-Origin": ["https://shop.test"] },
        }),
      ),
    ).not.toContain("cors-acao-wildcard");
  });

  it("30 flags ACAO: null", () => {
    expect(
      ids(ex({ resHeaders: { "Access-Control-Allow-Origin": ["null"] } })),
    ).toContain("cors-acao-null");
    expect(
      ids(ex({ resHeaders: { "Access-Control-Allow-Origin": ["*"] } })),
    ).not.toContain("cors-acao-null");
  });

  it("31 flags credentials + reflected origin, not credentials: false", () => {
    expect(
      ids(
        ex({
          reqHeaders: { Origin: ["https://evil.test"] },
          resHeaders: {
            "Access-Control-Allow-Origin": ["https://evil.test"],
            "Access-Control-Allow-Credentials": ["true"],
          },
        }),
      ),
    ).toContain("cors-credentials-reflected-origin");
    expect(
      ids(
        ex({
          reqHeaders: { Origin: ["https://evil.test"] },
          resHeaders: {
            "Access-Control-Allow-Origin": ["https://evil.test"],
            "Access-Control-Allow-Credentials": ["false"],
          },
        }),
      ),
    ).not.toContain("cors-credentials-reflected-origin");
  });

  it("32 flags a reflected sibling subdomain, not an arbitrary reflected origin", () => {
    expect(
      ids(
        ex({
          reqHeaders: { Origin: ["https://api.shop.test"] },
          resHeaders: {
            "Access-Control-Allow-Origin": ["https://api.shop.test"],
          },
        }),
      ),
    ).toContain("cors-subdomain-trust");
    expect(
      ids(
        ex({
          reqHeaders: { Origin: ["https://evil.test"] },
          resHeaders: { "Access-Control-Allow-Origin": ["https://evil.test"] },
        }),
      ),
    ).not.toContain("cors-subdomain-trust");
  });

  it("33 flags an http:// origin trusted from a TLS resource", () => {
    expect(
      ids(
        ex({
          reqHeaders: { Origin: ["http://evil.test"] },
          resHeaders: { "Access-Control-Allow-Origin": ["http://evil.test"] },
        }),
      ),
    ).toContain("cors-insecure-origin-trusted");
    expect(
      ids(
        ex({
          reqHeaders: { Origin: ["https://evil.test"] },
          resHeaders: { "Access-Control-Allow-Origin": ["https://evil.test"] },
        }),
      ),
    ).not.toContain("cors-insecure-origin-trusted");
  });

  it("34 flags wildcard allow-methods, not an explicit method list", () => {
    expect(
      ids(ex({ resHeaders: { "Access-Control-Allow-Methods": ["*"] } })),
    ).toContain("cors-permissive-methods-headers");
    expect(
      ids(
        ex({ resHeaders: { "Access-Control-Allow-Methods": ["GET, POST"] } }),
      ),
    ).not.toContain("cors-permissive-methods-headers");
  });

  it("35 flags a wildcard crossdomain.xml, not a scoped one", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/crossdomain.xml",
          resHeaders: { "Content-Type": ["text/x-cross-domain-policy"] },
          resBody:
            '<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>',
        }),
      ),
    ).toContain("cors-crossdomain-policy-wildcard");
    expect(
      ids(
        ex({
          url: "https://shop.test/crossdomain.xml",
          resBody:
            '<cross-domain-policy><allow-access-from domain="shop.test"/></cross-domain-policy>',
        }),
      ),
    ).not.toContain("cors-crossdomain-policy-wildcard");
  });
});

describe("§4 Caching", () => {
  it("52 flags an authed JSON response with no no-store, not one with no-store", () => {
    expect(
      ids(
        ex({
          reqHeaders: { Authorization: ["Bearer x"] },
          resHeaders: { "Content-Type": ["application/json"] },
          resBody: '{"email":"a@shop.test"}',
        }),
      ),
    ).toContain("cache-sensitive-cacheable");
    expect(
      ids(
        ex({
          reqHeaders: { Authorization: ["Bearer x"] },
          resHeaders: {
            "Content-Type": ["application/json"],
            "Cache-Control": ["no-store"],
          },
          resBody: '{"email":"a@shop.test"}',
        }),
      ),
    ).not.toContain("cache-sensitive-cacheable");
  });

  it("53 flags HTML served at a .css path, not real CSS", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/account/profile.css",
          resHeaders: { "Content-Type": ["text/html"] },
          resBody: "<html>account</html>",
        }),
      ),
    ).toContain("cache-deception-shape");
    expect(
      ids(
        ex({
          url: "https://shop.test/account/profile.css",
          resHeaders: { "Content-Type": ["text/css"] },
          resBody: "body{}",
        }),
      ),
    ).not.toContain("cache-deception-shape");
  });

  it("54 flags a public response to a query with no Vary, not one without a query", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/p?user=1",
          resHeaders: { "Cache-Control": ["public, max-age=60"] },
          resBody: "hi",
        }),
      ),
    ).toContain("cache-varying-param-no-vary");
    expect(
      ids(
        ex({
          url: "https://shop.test/p",
          resHeaders: { "Cache-Control": ["public, max-age=60"] },
          resBody: "hi",
        }),
      ),
    ).not.toContain("cache-varying-param-no-vary");
  });
});

describe("§24b CORS", () => {
  it("277 flags a cacheable reflected ACAO with no Vary: Origin", () => {
    expect(
      ids(
        ex({
          reqHeaders: { Origin: ["https://evil.test"] },
          resHeaders: { "Access-Control-Allow-Origin": ["https://evil.test"] },
        }),
      ),
    ).toContain("cors-reflected-no-vary");
    expect(
      ids(
        ex({
          reqHeaders: { Origin: ["https://evil.test"] },
          resHeaders: {
            "Access-Control-Allow-Origin": ["https://evil.test"],
            Vary: ["Origin"],
          },
        }),
      ),
    ).not.toContain("cors-reflected-no-vary");
  });

  it("278 flags Access-Control-Allow-Private-Network: true, not false", () => {
    expect(
      ids(
        ex({
          resHeaders: { "Access-Control-Allow-Private-Network": ["true"] },
        }),
      ),
    ).toContain("cors-private-network");
    expect(
      ids(
        ex({
          resHeaders: { "Access-Control-Allow-Private-Network": ["false"] },
        }),
      ),
    ).not.toContain("cors-private-network");
  });
});
