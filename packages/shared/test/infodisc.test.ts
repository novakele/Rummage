import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { infodiscChecks } from "../src/checks/infodisc";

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
  scan(observe(r), infodiscChecks).map((f) => f.checkId);

describe("§13 information disclosure", () => {
  it("#140 server version banner", () => {
    expect(ids(ex({ resHeaders: { Server: ["Apache/2.4.49"] } }))).toContain(
      "disclosure-server-version-banner",
    );
    expect(
      ids(ex({ resHeaders: { "X-AspNet-Version": ["4.0.30319"] } })),
    ).toContain("disclosure-server-version-banner");
    // negative: no version token
    expect(ids(ex({ resHeaders: { Server: ["nginx"] } }))).not.toContain(
      "disclosure-server-version-banner",
    );
    // title names the header and the leaked value
    const banner = scan(
      observe(ex({ resHeaders: { Server: ["Apache/2.4.49"] } })),
      infodiscChecks,
    ).find((f) => f.checkId === "disclosure-server-version-banner");
    expect(banner?.title).toBe("Server header exposes Apache/2.4.49");
  });

  it("#141 diagnostic headers", () => {
    expect(ids(ex({ resHeaders: { "X-Runtime": ["0.12"] } }))).toContain(
      "disclosure-diagnostic-headers",
    );
    expect(ids(ex({ resHeaders: { "X-Debug-Token": ["abc"] } }))).toContain(
      "disclosure-diagnostic-headers",
    );
    expect(ids(ex({ resHeaders: { "X-Cache": ["HIT"] } }))).not.toContain(
      "disclosure-diagnostic-headers",
    );
  });

  it("#142 internal IP", () => {
    expect(ids(ex({ resHeaders: { "X-Real-Ip": ["10.0.0.5"] } }))).toContain(
      "disclosure-internal-ip",
    );
    expect(
      ids(ex({ resBody: "connection to 192.168.1.20 refused" })),
    ).toContain("disclosure-internal-ip");
    expect(ids(ex({ resHeaders: { "X-Real-Ip": ["8.8.8.8"] } }))).not.toContain(
      "disclosure-internal-ip",
    );
  });

  it("#143 internal hostname", () => {
    expect(ids(ex({ resBody: "upstream db01.corp is down" }))).toContain(
      "disclosure-internal-hostname",
    );
    expect(ids(ex({ resBody: "see https://example.com/" }))).not.toContain(
      "disclosure-internal-hostname",
    );
  });

  it("#144 filesystem path", () => {
    expect(
      ids(ex({ resBody: "open(/var/www/html/app/db.php) failed" })),
    ).toContain("disclosure-filesystem-path");
    expect(ids(ex({ resBody: "ordinary page body" }))).not.toContain(
      "disclosure-filesystem-path",
    );
  });

  it("#145 stack trace", () => {
    const r = ex({
      status: 500,
      resBody:
        "java.lang.NullPointerException\n\tat com.shop.Main.run(Main.java:42)",
    });
    expect(ids(r)).toContain("disclosure-stack-trace");
    const f = scan(observe(r), infodiscChecks).find(
      (x) => x.checkId === "disclosure-stack-trace",
    );
    // evidence is a label, never the trace itself
    expect(f!.evidence).toBe("Java stack trace / debug page in response body.");
    expect(ids(ex({ resBody: "<html>ok</html>" }))).not.toContain(
      "disclosure-stack-trace",
    );
  });

  it("#146 verbose error message", () => {
    expect(
      ids(ex({ status: 500, resBody: "Unhandled exception while rendering" })),
    ).toContain("disclosure-verbose-error");
    // same text on a 200 must not fire (gated to 5xx)
    expect(
      ids(ex({ status: 200, resBody: "Unhandled exception while rendering" })),
    ).not.toContain("disclosure-verbose-error");
  });

  it("#147 directory listing", () => {
    expect(ids(ex({ resBody: "<title>Index of /uploads</title>" }))).toContain(
      "disclosure-directory-listing",
    );
    expect(ids(ex({ resBody: "<title>Home</title>" }))).not.toContain(
      "disclosure-directory-listing",
    );
  });

  it("#148 source code disclosure", () => {
    expect(ids(ex({ resBody: '<?php $_GET["id"]; echo $row; ?>' }))).toContain(
      "disclosure-source-code",
    );
    expect(ids(ex({ resBody: "<p>a normal page</p>" }))).not.toContain(
      "disclosure-source-code",
    );
  });

  it("#149 sensitive comment", () => {
    expect(
      ids(ex({ resBody: "<!-- TODO: remove hardcoded password=admin -->" })),
    ).toContain("disclosure-comment-sensitive");
    expect(ids(ex({ resBody: "<!-- site navigation -->" }))).not.toContain(
      "disclosure-comment-sensitive",
    );
  });

  it("#150 comment inventory", () => {
    expect(ids(ex({ resBody: "<!-- analytics tag -->" }))).toContain(
      "disclosure-comment-inventory",
    );
    expect(ids(ex({ resBody: "<p>no comments here</p>" }))).not.toContain(
      "disclosure-comment-inventory",
    );
  });

  it("#151 password hash (crypt only, bare hex is not a hash)", () => {
    expect(
      ids(
        ex({
          resBody:
            "hash=$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaHZhbHVl",
        }),
      ),
    ).toContain("disclosure-hash");
    // bare 32-hex (ETag-shaped) must NOT fire
    expect(
      ids(ex({ resBody: 'ETag: "d41d8cd98f00b204e9800998ecf8427e"' })),
    ).not.toContain("disclosure-hash");
  });

  it("#152 unix timestamp (json only)", () => {
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["application/json"] },
          resBody: '{"created_at":1700000000}',
        }),
      ),
    ).toContain("disclosure-unix-timestamp");
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["application/json"] },
          resBody: '{"count":5}',
        }),
      ),
    ).not.toContain("disclosure-unix-timestamp");
  });

  it("#153 image EXIF (textual metadata only)", () => {
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["image/svg+xml"] },
          resBody: "<exif:GPSLatitude>45.5</exif:GPSLatitude>",
        }),
      ),
    ).toContain("disclosure-image-exif");
    expect(
      ids(
        ex({
          resHeaders: { "Content-Type": ["image/jpeg"] },
          resBody: "JFIF plain image data",
        }),
      ),
    ).not.toContain("disclosure-image-exif");
  });

  it("#154 spoofable client-IP reflected", () => {
    expect(
      ids(
        ex({
          reqHeaders: { "X-Forwarded-For": ["10.9.9.9"] },
          resBody: "Hello from 10.9.9.9, welcome",
        }),
      ),
    ).toContain("disclosure-spoofable-client-ip");
    expect(
      ids(
        ex({
          reqHeaders: { "X-Forwarded-For": ["10.9.9.9"] },
          resBody: "nothing reflected here",
        }),
      ),
    ).not.toContain("disclosure-spoofable-client-ip");
  });

  it("#155 WSDL exposed", () => {
    expect(ids(ex({ url: "https://shop.test/service?wsdl" }))).toContain(
      "disclosure-wsdl",
    );
    expect(
      ids(
        ex({
          resBody: '<wsdl:definitions xmlns:wsdl="http://x">',
        }),
      ),
    ).toContain("disclosure-wsdl");
    expect(ids(ex({ url: "https://shop.test/service" }))).not.toContain(
      "disclosure-wsdl",
    );
  });
});

describe("ASP.NET ViewState", () => {
  const vs = (value: string): RawExchange =>
    ex({
      resBody: `<form><input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="${value}"></form>`,
    });
  it("flags an unencrypted ViewState (0xFF 0x01 marker, base64 /wE…)", () => {
    expect(ids(vs("/wEPDwUKLTEyMzQ1Njc4OQ=="))).toContain(
      "disclosure-aspnet-viewstate",
    );
  });
  it("does not flag an encrypted/opaque ViewState", () => {
    expect(ids(vs("9Rv3hQ2kZpLmNoPqRsTuVwXy"))).not.toContain(
      "disclosure-aspnet-viewstate",
    );
  });
  it("does not fire without a __VIEWSTATE field", () => {
    expect(ids(ex({ resBody: "<html><form></form></html>" }))).not.toContain(
      "disclosure-aspnet-viewstate",
    );
  });
});
