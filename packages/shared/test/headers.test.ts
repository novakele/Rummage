import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { headerChecks } from "../src/checks/headers";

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
    resBody: "<html></html>",
    ...p,
  };
}

/** checkIds fired for a response carrying this CSP header. */
const csp = (value: string): string[] =>
  scan(
    observe(ex({ resHeaders: { "Content-Security-Policy": [value] } })),
    headerChecks,
  ).map((f) => f.checkId);

describe("CSP — allow-listed bypass hosts", () => {
  it("flags a known JSONP/Angular host in script-src", () => {
    expect(csp("script-src 'self' https://ajax.googleapis.com")).toContain(
      "csp-allowlisted-scripts",
    );
  });
  it("does not flag an ordinary allow-listed host", () => {
    expect(csp("script-src 'self' https://cdn.example.com")).not.toContain(
      "csp-allowlisted-scripts",
    );
  });
  it("flags a wildcard parent of a bypass host", () => {
    expect(csp("script-src https://*.googleapis.com")).toContain(
      "csp-allowlisted-scripts",
    );
  });
  it("eval-dependent host counts only with 'unsafe-eval'", () => {
    expect(
      csp("script-src 'self' https://www.google-analytics.com"),
    ).not.toContain("csp-allowlisted-scripts");
    expect(
      csp("script-src 'unsafe-eval' https://www.google-analytics.com"),
    ).toContain("csp-allowlisted-scripts");
  });
});

describe("CSP — malformed syntax", () => {
  it("flags an unknown/typo directive", () => {
    expect(csp("script-scr 'self'; default-src 'self'")).toContain(
      "csp-malformed-syntax",
    );
  });
  it("does not flag a well-formed policy", () => {
    expect(
      csp("default-src 'self'; script-src 'self'; report-uri /r"),
    ).not.toContain("csp-malformed-syntax");
  });
});

describe("CSP — untrusted script/style sources", () => {
  it("flags script-src wildcard, bare scheme, and host-wildcard", () => {
    expect(csp("script-src *")).toContain("csp-untrusted-script");
    expect(csp("script-src https:")).toContain("csp-untrusted-script");
    expect(csp("script-src https://*")).toContain("csp-untrusted-script");
    expect(csp("script-src //*")).toContain("csp-untrusted-script");
  });
  it("does not flag a concrete host or subdomain-wildcard in script-src", () => {
    expect(csp("script-src 'self' https://cdn.example.com")).not.toContain(
      "csp-untrusted-script",
    );
    expect(csp("script-src https://*.cdn.example.com")).not.toContain(
      "csp-untrusted-script",
    );
  });
  it("flags style-src wildcard (candidate)", () => {
    expect(csp("style-src *")).toContain("csp-untrusted-style");
    expect(csp("style-src 'self'")).not.toContain("csp-untrusted-style");
  });
});
