import { describe, expect, it } from "vitest";

import {
  ALL_CHECKS,
  dedupeKey,
  defaultEnabled,
  memoryContext,
  observe,
  type RawExchange,
  renderFinding,
  scan,
} from "../src";

describe("memoryContext", () => {
  it("caps the counts map, evicting oldest keys", () => {
    const ctx = memoryContext(3);
    for (const k of ["a", "b", "c", "d"]) ctx.remember(k);
    expect(ctx.seen("a")).toBe(0); // evicted
    expect(ctx.seen("d")).toBe(1); // kept
  });
});

function ex(partial: Partial<RawExchange>): RawExchange {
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
    ...partial,
  };
}

const ids = (raw: RawExchange): string[] =>
  scan(observe(raw), ALL_CHECKS).map((f) => f.checkId);

describe("observe", () => {
  it("parses query, cookies, set-cookie, mime", () => {
    const o = observe(
      ex({
        url: "https://shop.test/a?x=1&y=two%20words#frag",
        reqHeaders: { Cookie: ["sid=abc; theme=dark"] },
        resHeaders: {
          "Content-Type": ["text/html; charset=utf-8"],
          "Set-Cookie": ["sid=xyz; HttpOnly; Secure; SameSite=Lax"],
        },
        resBody: "<html></html>",
      }),
    );
    expect(o.path).toBe("/a");
    expect(o.query).toEqual([
      { name: "x", value: "1" },
      { name: "y", value: "two words" },
    ]);
    expect(o.reqCookies[0]).toEqual({ name: "sid", value: "abc" });
    expect(o.isHtml).toBe(true);
    const sc = o.setCookies[0]!;
    expect(sc.name).toBe("sid");
    expect(sc.httpOnly).toBe(true);
    expect(sc.secure).toBe(true);
    expect(sc.sameSite).toBe("lax");
  });
});

describe("header checks", () => {
  it("flags missing CSP + nosniff + clickjacking + HSTS on a bare html 200", () => {
    const got = ids(
      ex({ resHeaders: { "Content-Type": ["text/html"] }, resBody: "<html>" }),
    );
    expect(got).toContain("csp-missing");
    expect(got).toContain("xcto-missing");
    expect(got).toContain("clickjacking-missing");
    expect(got).toContain("hsts-missing");
  });

  it("clean headers → no header findings", () => {
    const got = ids(
      ex({
        resHeaders: {
          "Content-Type": ["text/html"],
          "Content-Security-Policy": [
            "default-src 'self'; frame-ancestors 'none'",
          ],
          "X-Content-Type-Options": ["nosniff"],
          "Strict-Transport-Security": ["max-age=63072000; includeSubDomains"],
          "X-Frame-Options": ["DENY"],
          "Referrer-Policy": ["no-referrer"],
          "Permissions-Policy": ["geolocation=()"],
        },
        resBody: "<html>",
      }),
    );
    expect(got).not.toContain("csp-missing");
    expect(got).not.toContain("hsts-missing");
    expect(got).not.toContain("clickjacking-missing");
    expect(got).not.toContain("xcto-missing");
  });

  it("detects unsafe-inline without a nonce, but not with one", () => {
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Content-Security-Policy": ["script-src 'self' 'unsafe-inline'"],
          },
          resBody: "<html>",
        }),
      ),
    ).toContain("csp-unsafe-inline");
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Content-Security-Policy": [
              "script-src 'self' 'unsafe-inline' 'nonce-abc'",
            ],
          },
          resBody: "<html>",
        }),
      ),
    ).not.toContain("csp-unsafe-inline");
  });
});

describe("registry", () => {
  it("has unique ids", () => {
    const list = ALL_CHECKS.map((c) => c.id);
    expect(new Set(list).size).toBe(list.length);
  });
  it("defaultEnabled is confirmed-only", () => {
    const en = defaultEnabled();
    for (const c of ALL_CHECKS)
      expect(en.has(c.id)).toBe(c.tier === "confirmed");
  });
});

describe("render", () => {
  it("builds dedupeKey + a severity-free description", () => {
    const f = scan(
      observe(
        ex({
          resHeaders: { "Content-Type": ["text/html"] },
          resBody: "<html>",
        }),
      ),
      ALL_CHECKS,
    ).find((x) => x.checkId === "csp-missing")!;
    expect(dedupeKey(f, "shop.test")).toBe("csp-missing:shop.test:html");
    const md = renderFinding(f);
    expect(md).toContain("**CWE:** CWE-693");
    expect(md).toContain("**Confidence:**");
    expect(md).not.toMatch(/severity/i);
    // CWE, OWASP and Confidence each on their own line via a trailing hard
    // break ("  \n"), with no blank line between them.
    expect(md).toContain("**CWE:** CWE-693  \n**OWASP:**");
    expect(md).toMatch(/\*\*OWASP:\*\* [^\n]+ {2}\n\*\*Confidence:\*\*/);
  });
});

describe("content-type checks", () => {
  it("flags JSON declared but body is markup", () => {
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["application/json"] },
          resBody: "<html><body>error</body></html>",
        }),
      ),
    ).toContain("content-type-mismatch");
  });
  it("flags HTML served under a non-HTML type", () => {
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["text/plain"] },
          resBody: "<!doctype html><html></html>",
        }),
      ),
    ).toContain("content-type-mismatch");
  });
  it("no mismatch for a proper JSON body or a proper HTML page", () => {
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["application/json"] },
          resBody: '{"ok":true}',
        }),
      ),
    ).not.toContain("content-type-mismatch");
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["text/html; charset=utf-8"] },
          resBody: "<!doctype html><html></html>",
        }),
      ),
    ).not.toContain("content-type-mismatch");
  });
  it("html-no-charset fires on HTML without a charset, not with one", () => {
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["text/html"] },
          resBody: "<html><body>hi</body></html>",
        }),
      ),
    ).toContain("content-type-html-no-charset");
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["text/html; charset=utf-8"] },
          resBody: "<html></html>",
        }),
      ),
    ).not.toContain("content-type-html-no-charset");
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["text/html"] },
          resBody: '<html><head><meta charset="utf-8"></head></html>',
        }),
      ),
    ).not.toContain("content-type-html-no-charset");
  });
});
