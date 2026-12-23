import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { takeoverChecks } from "../src/checks/takeover";

function ex(p: Partial<RawExchange>): RawExchange {
  return {
    method: "GET",
    url: "https://status.shop.test/",
    host: "status.shop.test",
    port: 443,
    tls: true,
    reqHeaders: {},
    reqBody: "",
    status: 404,
    resHeaders: { "Content-Type": ["text/html"] },
    resBody: "",
    ...p,
  };
}
const ids = (body: string): string[] =>
  scan(observe(ex({ resBody: body })), takeoverChecks).map((f) => f.checkId);

describe("subdomain takeover (passive)", () => {
  it("fires on a distinctive unclaimed-resource page", () => {
    expect(ids("<html><body>There isn't a GitHub Pages site here.</body></html>"))
      .toContain("takeover-dangling-service");
  });
  it("fires on the S3 NoSuchBucket body", () => {
    expect(ids("<Error>The specified bucket does not exist</Error>")).toContain(
      "takeover-dangling-service",
    );
  });
  it("does not fire on an ordinary 404 page", () => {
    expect(ids("<html><body>404 Not Found</body></html>")).not.toContain(
      "takeover-dangling-service",
    );
  });
  it("suppresses Tilda when the subscription-renewal page is shown", () => {
    const body =
      "Please go to the site settings and put the domain name in the Domain tab. <title>Please renew your subscription</title>";
    expect(ids(body)).not.toContain("takeover-dangling-service");
  });
  it("never leaks the host into a non-existent secret field", () => {
    const hits = scan(
      observe(ex({ resBody: "There isn't a GitHub Pages site here." })),
      takeoverChecks,
    );
    expect(hits.length).toBeGreaterThan(0);
    for (const f of hits) expect(f.secret).toBeUndefined();
  });
});
