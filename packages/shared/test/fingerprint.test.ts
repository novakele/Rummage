import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { fingerprintChecks } from "../src/checks/fingerprint";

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
  scan(observe(r), fingerprintChecks).map((f) => f.checkId);

const html = (resBody: string): Partial<RawExchange> => ({
  resHeaders: { "Content-Type": ["text/html"] },
  resBody,
});

describe("tech-fingerprint-substrate (§16/184)", () => {
  it("tags from a session-cookie name", () => {
    expect(ids(ex({ reqHeaders: { Cookie: ["PHPSESSID=abc"] } }))).toContain(
      "tech-fingerprint-substrate",
    );
  });
  it("reads an exact ng-version attribute", () => {
    const f = scan(
      observe(ex(html('<app ng-version="17.0.2"></app>'))),
      fingerprintChecks,
    ).find((x) => x.checkId === "tech-fingerprint-substrate");
    expect(f!.evidence).toContain("Angular/17.0.2");
    expect(f!.confidence).toBe("high");
  });
  it("reads a WordPress meta generator version", () => {
    const f = scan(
      observe(ex(html('<meta name="generator" content="WordPress 6.4.2">'))),
      fingerprintChecks,
    ).find((x) => x.checkId === "tech-fingerprint-substrate");
    expect(f!.evidence).toContain("WordPress/6.4.2");
  });
  it("stays silent on a bare JSON response", () => {
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["application/json"] },
          resBody: "{}",
        }),
      ),
    ).not.toContain("tech-fingerprint-substrate");
  });
});

describe("tech-vuln-js-library (§16/185)", () => {
  it("extracts a jQuery banner version", () => {
    const f = scan(
      observe(ex(html("/*! jQuery v3.6.0 | (c) OpenJS */"))),
      fingerprintChecks,
    ).find((x) => x.checkId === "tech-vuln-js-library");
    expect(f!.evidence).toContain("jQuery/3.6.0");
  });
  it("stays silent on library-free HTML", () => {
    expect(ids(ex(html("<html><body>hello</body></html>")))).not.toContain(
      "tech-vuln-js-library",
    );
  });
});

describe("tech-outdated-server (§16/186)", () => {
  it("reads a versioned Server banner", () => {
    const f = scan(
      observe(ex({ resHeaders: { Server: ["nginx/1.25.3"] } })),
      fingerprintChecks,
    ).find((x) => x.checkId === "tech-outdated-server");
    expect(f!.evidence).toContain("nginx/1.25.3");
  });
  it("ignores a version-less Server banner", () => {
    expect(ids(ex({ resHeaders: { Server: ["nginx"] } }))).not.toContain(
      "tech-outdated-server",
    );
  });
});

describe("tech-eol-component (§16/187)", () => {
  it("flags an EOL PHP 7 branch", () => {
    expect(
      ids(ex({ resHeaders: { "X-Powered-By": ["PHP/7.4.3"] } })),
    ).toContain("tech-eol-component");
  });
  it("flags EOL AngularJS 1.x from a banner", () => {
    expect(ids(ex(html("// angular.js v1.8.2")))).toContain(
      "tech-eol-component",
    );
  });
  it("does not flag a supported PHP 8 branch", () => {
    expect(
      ids(ex({ resHeaders: { "X-Powered-By": ["PHP/8.2.12"] } })),
    ).not.toContain("tech-eol-component");
  });
  it("does not flag .NET FW from the X-AspNet-Version CLR build", () => {
    // 4.0.30319 is the CLR build for all of .NET FW 4.x — can't imply EOL.
    expect(
      ids(ex({ resHeaders: { "X-AspNet-Version": ["4.0.30319"] } })),
    ).not.toContain("tech-eol-component");
  });
});

describe("tech-waf-cdn-fingerprint (§16/188)", () => {
  it("detects Cloudflare from CF-RAY", () => {
    expect(ids(ex({ resHeaders: { "CF-RAY": ["7d3f0c-ORD"] } }))).toContain(
      "tech-waf-cdn-fingerprint",
    );
  });
  it("stays silent with no edge markers", () => {
    expect(ids(ex({ resHeaders: { Server: ["nginx/1.25.3"] } }))).not.toContain(
      "tech-waf-cdn-fingerprint",
    );
  });
});

describe("tech-etag-inode (§16/189)", () => {
  it("flags an inode-size-mtime ETag", () => {
    expect(ids(ex({ resHeaders: { ETag: ['"281d-5f9a-5d8"'] } }))).toContain(
      "tech-etag-inode",
    );
  });
  it("ignores a single-token ETag", () => {
    expect(ids(ex({ resHeaders: { ETag: ['"abcdef"'] } }))).not.toContain(
      "tech-etag-inode",
    );
  });
});

describe("tech-enterprise-surface (§24b/322)", () => {
  it("detects ColdFusion from CFID cookie", () => {
    expect(
      ids(ex({ reqHeaders: { Cookie: ["CFID=123; CFTOKEN=abc"] } })),
    ).toContain("tech-enterprise-surface");
  });
  it("stays silent on an ordinary request", () => {
    expect(ids(ex({}))).not.toContain("tech-enterprise-surface");
  });
});

describe("tech-device-bmc-panel (§24b/323)", () => {
  it("detects an HP iLO Server banner", () => {
    expect(
      ids(ex({ resHeaders: { Server: ["HP-iLO-Server/1.30"] } })),
    ).toContain("tech-device-bmc-panel");
  });
  it("stays silent on a normal web server", () => {
    expect(ids(ex({ resHeaders: { Server: ["nginx/1.25.3"] } }))).not.toContain(
      "tech-device-bmc-panel",
    );
  });
});
