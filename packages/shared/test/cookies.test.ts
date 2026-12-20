import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { cookiesChecks } from "../src/checks/cookies";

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
  scan(observe(r), cookiesChecks).map((f) => f.checkId);

const sc = (v: string): RawExchange =>
  ex({ resHeaders: { "Set-Cookie": [v] } });

describe("§3 Cookies & sessions", () => {
  it("36 flags a session cookie without HttpOnly", () => {
    expect(ids(sc("sid=abc; Secure"))).toContain("cookie-session-no-httponly");
    expect(ids(sc("sid=abc; Secure; HttpOnly"))).not.toContain(
      "cookie-session-no-httponly",
    );
  });

  it("37 flags a session cookie without Secure over HTTPS", () => {
    expect(ids(sc("sid=abc; HttpOnly"))).toContain("cookie-session-no-secure");
    expect(ids(sc("sid=abc; HttpOnly; Secure"))).not.toContain(
      "cookie-session-no-secure",
    );
    // not over TLS → not this finding
    expect(
      ids(
        ex({
          tls: false,
          url: "http://shop.test/",
          resHeaders: { "Set-Cookie": ["sid=abc; HttpOnly"] },
        }),
      ),
    ).not.toContain("cookie-session-no-secure");
  });

  it("38 flags a session cookie with no SameSite", () => {
    expect(ids(sc("sid=abc; Secure; HttpOnly"))).toContain(
      "cookie-no-samesite",
    );
    expect(ids(sc("sid=abc; Secure; HttpOnly; SameSite=Lax"))).not.toContain(
      "cookie-no-samesite",
    );
  });

  it("39 flags SameSite=None without Secure", () => {
    expect(ids(sc("sid=abc; SameSite=None"))).toContain(
      "cookie-samesite-none-insecure",
    );
    expect(ids(sc("sid=abc; SameSite=None; Secure"))).not.toContain(
      "cookie-samesite-none-insecure",
    );
  });

  it("40 flags an invalid SameSite value", () => {
    expect(ids(sc("sid=abc; SameSite=Yes"))).toContain(
      "cookie-samesite-invalid",
    );
    expect(ids(sc("sid=abc; SameSite=Strict"))).not.toContain(
      "cookie-samesite-invalid",
    );
  });

  it("41 flags __Host-/__Secure- prefix misuse but not a compliant cookie", () => {
    expect(
      ids(sc("__Host-sid=abc; Secure; Path=/; Domain=shop.test")),
    ).toContain("cookie-prefix-misuse");
    expect(ids(sc("__Secure-sid=abc; Path=/"))).toContain(
      "cookie-prefix-misuse",
    );
    expect(ids(sc("__Host-sid=abc; Secure; Path=/"))).not.toContain(
      "cookie-prefix-misuse",
    );
    expect(ids(sc("__Secure-sid=abc; Secure"))).not.toContain(
      "cookie-prefix-misuse",
    );
  });

  it("42 flags a session cookie scoped to a parent domain", () => {
    expect(
      ids(
        ex({
          host: "api.shop.test",
          url: "https://api.shop.test/",
          resHeaders: { "Set-Cookie": ["sid=abc; Domain=shop.test"] },
        }),
      ),
    ).toContain("cookie-broad-scope");
    // leading dot, even on the exact host
    expect(ids(sc("sid=abc; Domain=.shop.test"))).toContain(
      "cookie-broad-scope",
    );
    // scoped to the exact host → fine
    expect(ids(sc("sid=abc; Domain=shop.test"))).not.toContain(
      "cookie-broad-scope",
    );
  });

  it("43 flags a session ID in the URL (query and matrix param)", () => {
    expect(ids(ex({ url: "https://shop.test/app?JSESSIONID=abc" }))).toContain(
      "cookie-session-id-in-url",
    );
    expect(ids(ex({ url: "https://shop.test/app;jsessionid=abc" }))).toContain(
      "cookie-session-id-in-url",
    );
    expect(ids(ex({ url: "https://shop.test/app?page=2" }))).not.toContain(
      "cookie-session-id-in-url",
    );
    // Ambiguous `sid` with a token-shaped value → flagged (medium).
    expect(
      ids(ex({ url: "https://shop.test/app?sid=a8Xk29fLq0ZmWpQ7Rn4B" })),
    ).toContain("cookie-session-id-in-url");
    // Ambiguous `sid` with a benign short value → NOT flagged (FP guard).
    expect(ids(ex({ url: "https://shop.test/app?sid=5" }))).not.toContain(
      "cookie-session-id-in-url",
    );
  });

  it("44 flags a session ID leaked in Referer", () => {
    expect(
      ids(
        ex({
          reqHeaders: { Referer: ["https://other.test/x?jsessionid=abc"] },
        }),
      ),
    ).toContain("cookie-session-id-in-referer");
    expect(
      ids(ex({ reqHeaders: { Referer: ["https://other.test/x?page=2"] } })),
    ).not.toContain("cookie-session-id-in-referer");
  });

  it("45 flags a persistent/long-lived session cookie", () => {
    expect(ids(sc("sid=abc; Max-Age=2592000"))).toContain(
      "cookie-persistent-session",
    );
    expect(ids(sc("sid=abc; Expires=Wed, 09 Jun 2099 10:18:14 GMT"))).toContain(
      "cookie-persistent-session",
    );
    // ephemeral session cookie → fine
    expect(ids(sc("sid=abc"))).not.toContain("cookie-persistent-session");
    // non-session persistent cookie → not this finding
    expect(ids(sc("theme=dark; Max-Age=999999"))).not.toContain(
      "cookie-persistent-session",
    );
  });

  it("46 flags a cookie value reflected from request input", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/set?ref=reflectedval123",
          resHeaders: { "Set-Cookie": ["sid=reflectedval123"] },
        }),
      ),
    ).toContain("cookie-reflected-input");
    expect(
      ids(
        ex({
          url: "https://shop.test/set?ref=reflectedval123",
          resHeaders: { "Set-Cookie": ["sid=unrelated-value-xyz"] },
        }),
      ),
    ).not.toContain("cookie-reflected-input");
  });

  it("47 flags a submitted password stored in a cookie", () => {
    expect(
      ids(
        ex({
          method: "POST",
          reqBody: "username=alex.martin@shop.test&password=Sup3rSecret!",
          resHeaders: { "Set-Cookie": ["auth=prefix-Sup3rSecret!-suffix"] },
        }),
      ),
    ).toContain("cookie-password-value");
    expect(
      ids(
        ex({
          method: "POST",
          reqBody: "username=alex.martin@shop.test&password=Sup3rSecret!",
          resHeaders: { "Set-Cookie": ["sid=opaque-random-token"] },
        }),
      ),
    ).not.toContain("cookie-password-value");
  });

  it("48 decodes an F5 BIG-IP cookie leaking a backend IP:port", () => {
    expect(ids(sc("BIGipServerpool=16885952.20480.0000"))).toContain(
      "cookie-bigip-internal-ip",
    );
    expect(ids(sc("BIGipServerpool=not-a-bigip-value"))).not.toContain(
      "cookie-bigip-internal-ip",
    );
  });

  it("49 flags an unrotated session id (fixation tell)", () => {
    expect(
      ids(
        ex({
          reqHeaders: { Cookie: ["sid=fixedvalue123"] },
          resHeaders: { "Set-Cookie": ["sid=fixedvalue123"] },
        }),
      ),
    ).toContain("cookie-session-fixation");
    expect(
      ids(
        ex({
          reqHeaders: { Cookie: ["sid=oldvalue123"] },
          resHeaders: { "Set-Cookie": ["sid=newrotatedvalue456"] },
        }),
      ),
    ).not.toContain("cookie-session-fixation");
  });

  it("50 flags a low-entropy session id", () => {
    expect(ids(sc("sid=12345"))).toContain("cookie-predictable-session-id");
    expect(ids(sc("sid=a8Xk29fLq0ZmWpQ7Rn4BtY6Dv3"))).not.toContain(
      "cookie-predictable-session-id",
    );
  });

  it("51 flags a session cookie sent on a cross-site request", () => {
    expect(
      ids(
        ex({
          reqHeaders: {
            Cookie: ["sid=abc"],
            "Sec-Fetch-Site": ["cross-site"],
          },
        }),
      ),
    ).toContain("cookie-cross-site-sent");
    expect(
      ids(
        ex({
          reqHeaders: {
            Cookie: ["sid=abc"],
            "Sec-Fetch-Site": ["same-origin"],
          },
        }),
      ),
    ).not.toContain("cookie-cross-site-sent");
  });
});
