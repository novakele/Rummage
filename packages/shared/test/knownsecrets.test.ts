import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { knownSecretChecks } from "../src/checks/knownsecrets";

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
    resHeaders: { "Content-Type": ["text/html"] },
    resBody: "",
    ...p,
  };
}
const ids = (r: RawExchange): string[] =>
  scan(observe(r), knownSecretChecks).map((f) => f.checkId);

describe("§16 known-secret leads (badsecrets)", () => {
  it("all detectors are info tier (default-off, FP-safe)", () => {
    expect(knownSecretChecks.every((c) => c.tier === "info")).toBe(true);
  });

  it("ASP.NET ViewState in the page body", () => {
    expect(
      ids(ex({ resBody: '<input name="__VIEWSTATE" value="/wEP..." />' })),
    ).toContain("known-secret-aspnet-viewstate");
  });

  it("WebResource.axd token in a URL", () => {
    expect(
      ids(
        ex({
          resBody: '<script src="/WebResource.axd?d=AAAAAAAA..."></script>',
        }),
      ),
    ).toContain("known-secret-aspnet-resource");
  });

  it("JSF ViewState", () => {
    expect(
      ids(ex({ resBody: '<input name="javax.faces.ViewState" value="x" />' })),
    ).toContain("known-secret-jsf-viewstate");
  });

  it("Shiro rememberMe cookie (Set-Cookie)", () => {
    expect(
      ids(
        ex({ resHeaders: { "Set-Cookie": ["rememberMe=deleteMe; Path=/"] } }),
      ),
    ).toContain("known-secret-shiro-rememberme");
  });

  it("IBM LTPA cookie (request Cookie)", () => {
    expect(
      ids(ex({ reqHeaders: { Cookie: ["LtpaToken2=abc123=="] } })),
    ).toContain("known-secret-ltpa");
  });

  it("PeopleSoft PS_TOKEN cookie", () => {
    expect(ids(ex({ reqHeaders: { Cookie: ["PS_TOKEN=xyz"] } }))).toContain(
      "known-secret-peoplesoft-pstoken",
    );
  });

  it("Laravel encrypted cookie (eyJpdi prefix)", () => {
    expect(
      ids(
        ex({
          resHeaders: { "Set-Cookie": ["laravel_session=eyJpdiI6ImFiYyJ9"] },
        }),
      ),
    ).toContain("known-secret-laravel-cookie");
  });

  it("Symfony _fragment signed URL in the body", () => {
    expect(
      ids(
        ex({
          resBody:
            '<a href="https://shop.test/_fragment?_path=x&_hash=AbCdEfGhIjKlMnOpQrStUv0123">x</a>',
        }),
      ),
    ).toContain("known-secret-symfony-fragment");
  });

  it("Palo Alto GlobalProtect portal path", () => {
    expect(
      ids(ex({ url: "https://vpn.test/global-protect/login.esp" })),
    ).toContain("known-secret-globalprotect");
  });

  it("does not fire on an ordinary page or a short session cookie", () => {
    expect(ids(ex({ resBody: "<html><body>hello</body></html>" }))).toEqual([]);
    expect(
      ids(ex({ resHeaders: { "Set-Cookie": ["sessionid=abc123; Path=/"] } })),
    ).toEqual([]);
  });
});
