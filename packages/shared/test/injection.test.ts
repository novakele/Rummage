import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { injectionChecks } from "../src/checks/injection";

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
  scan(observe(r), injectionChecks).map((f) => f.checkId);

describe("§18 reflected input & injection indicators", () => {
  it("#199 input reflected verbatim", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/?q=INJTESTXYZ",
          resBody: "<p>INJTESTXYZ</p>",
        }),
      ),
    ).toContain("inject-reflected-input");
    // negative: body does not echo the value
    expect(
      ids(
        ex({
          url: "https://shop.test/?q=INJTESTXYZ",
          resBody: "<p>nothing here</p>",
        }),
      ),
    ).not.toContain("inject-reflected-input");
  });

  it("#200 reflected unencoded into HTML", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/?q=<svg onload=1>",
          resBody: "<div><svg onload=1></div>",
        }),
      ),
    ).toContain("inject-reflected-html");
    // negative: value HTML-encoded in the body (safe output)
    expect(
      ids(
        ex({
          url: "https://shop.test/?q=<svg onload=1>",
          resBody: "<div>&lt;svg onload=1&gt;</div>",
        }),
      ),
    ).not.toContain("inject-reflected-html");
  });

  it("#201 reflected into a response header", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/?lang=INJTESTXYZ",
          resHeaders: {
            "Content-Type": ["text/html"],
            "X-Echo": ["INJTESTXYZ"],
          },
        }),
      ),
    ).toContain("inject-reflected-header");
    // negative: not reflected into any header
    expect(
      ids(ex({ url: "https://shop.test/?lang=INJTESTXYZ" })),
    ).not.toContain("inject-reflected-header");
  });

  it("#202 reflected open redirect in Location", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/?next=https://evil.example/home",
          status: 302,
          resHeaders: { Location: ["https://evil.example/home"] },
        }),
      ),
    ).toContain("inject-open-redirect-reflected");
    // negative: 200 (no redirect)
    expect(
      ids(
        ex({
          url: "https://shop.test/?next=https://evil.example/home",
          status: 200,
        }),
      ),
    ).not.toContain("inject-open-redirect-reflected");
  });

  it("#203 reflected into Content-Disposition filename", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/?fn=INJTESTXYZ",
          resHeaders: {
            "Content-Type": ["application/pdf"],
            "Content-Disposition": ['attachment; filename="INJTESTXYZ.pdf"'],
          },
        }),
      ),
    ).toContain("inject-reflected-filename");
    // negative: no Content-Disposition
    expect(ids(ex({ url: "https://shop.test/?fn=INJTESTXYZ" }))).not.toContain(
      "inject-reflected-filename",
    );
  });

  it("#204 input arithmetic evaluated (SSTI tell)", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/?tmpl=${7*7}",
          resBody: "<h1>result: 49</h1>",
        }),
      ),
    ).toContain("inject-input-transformation");
    // negative: expression reflected literally, not evaluated
    expect(
      ids(
        ex({
          url: "https://shop.test/?tmpl=${7*7}",
          resBody: "<h1>result: ${7*7}</h1>",
        }),
      ),
    ).not.toContain("inject-input-transformation");
  });

  it("#205 SQL error signature (confirmed)", () => {
    expect(
      ids(
        ex({ resBody: "Error: You have an error in your SQL syntax near 'x'" }),
      ),
    ).toContain("inject-sql-error");
    expect(
      ids(ex({ resBody: "ORA-01756: quoted string not properly terminated" })),
    ).toContain("inject-sql-error");
    expect(ids(ex({ resBody: "welcome home" }))).not.toContain(
      "inject-sql-error",
    );
  });

  it("#206 NoSQL error signature", () => {
    expect(
      ids(ex({ resBody: "MongoServerError: unknown operator $where" })),
    ).toContain("inject-nosql-error");
    expect(ids(ex({ resBody: "all good" }))).not.toContain(
      "inject-nosql-error",
    );
  });

  it("#207 LDAP error signature (confirmed)", () => {
    expect(
      ids(ex({ resBody: "javax.naming.NamingException: bad filter" })),
    ).toContain("inject-ldap-error");
    expect(ids(ex({ resBody: "ok" }))).not.toContain("inject-ldap-error");
  });

  it("#208 XPath error signature (confirmed)", () => {
    expect(
      ids(ex({ resBody: "System.Xml.XPath.XPathException: bad expr" })),
    ).toContain("inject-xpath-error");
    expect(ids(ex({ resBody: "ok" }))).not.toContain("inject-xpath-error");
  });

  it("#209 OS-command error signature", () => {
    expect(ids(ex({ resBody: "sh: 1: cannot open: No such file" }))).toContain(
      "inject-oscommand-error",
    );
    expect(ids(ex({ resBody: "ok" }))).not.toContain("inject-oscommand-error");
  });

  it("#210 XML/XXE parser error (confirmed)", () => {
    expect(
      ids(
        ex({ resBody: "org.xml.sax.SAXParseException: DOCTYPE is disallowed" }),
      ),
    ).toContain("inject-xxe-error");
    expect(ids(ex({ resBody: "ok" }))).not.toContain("inject-xxe-error");
  });

  it("#211 template-engine (SSTI) error (confirmed)", () => {
    expect(
      ids(ex({ resBody: "jinja2.exceptions.TemplateSyntaxError: unexpected" })),
    ).toContain("inject-ssti-error");
    expect(ids(ex({ resBody: "ok" }))).not.toContain("inject-ssti-error");
  });

  it("#212 deserialization error (confirmed)", () => {
    expect(
      ids(
        ex({
          resBody: "java.io.InvalidClassException: local class incompatible",
        }),
      ),
    ).toContain("inject-deserialization-error");
    expect(ids(ex({ resBody: "ok" }))).not.toContain(
      "inject-deserialization-error",
    );
  });

  it("confirmed error signatures carry high confidence", () => {
    const f = scan(
      observe(ex({ resBody: "ORA-00933: SQL command not properly ended" })),
      injectionChecks,
    );
    expect(f[0]!.confidence).toBe("high");
    expect(f[0]!.tier).toBe("confirmed");
  });
});

describe("§20 suspicious parameter candidates", () => {
  it("#220 open-redirect param", () => {
    expect(
      ids(ex({ url: "https://shop.test/?redirect=https://evil.example" })),
    ).toContain("param-open-redirect");
    expect(
      ids(ex({ url: "https://shop.test/?redirect=dashboard" })),
    ).not.toContain("param-open-redirect");
  });

  it("#221 SSRF param", () => {
    expect(
      ids(ex({ url: "https://shop.test/?webhook=https://internal.svc/hook" })),
    ).toContain("param-ssrf");
    expect(
      ids(ex({ url: "https://shop.test/?webhook=enabled" })),
    ).not.toContain("param-ssrf");
  });

  it("#222 path-traversal param", () => {
    expect(
      ids(ex({ url: "https://shop.test/?file=../../etc/passwd" })),
    ).toContain("param-path-traversal");
    expect(ids(ex({ url: "https://shop.test/?q=hello" }))).not.toContain(
      "param-path-traversal",
    );
  });

  it("#223 SSTI marker in value", () => {
    expect(ids(ex({ url: "https://shop.test/?name={{7*7}}" }))).toContain(
      "param-ssti-marker",
    );
    expect(ids(ex({ url: "https://shop.test/?name=bob" }))).not.toContain(
      "param-ssti-marker",
    );
  });

  it("#224 OS-command param", () => {
    expect(
      ids(ex({ url: "https://shop.test/?cmd=ls;cat%20/etc/passwd" })),
    ).toContain("param-oscommand");
    expect(ids(ex({ url: "https://shop.test/?page=ls" }))).not.toContain(
      "param-oscommand",
    );
  });

  it("#225 serialized-blob param", () => {
    expect(
      ids(ex({ url: "https://shop.test/?data=rO0ABXNyABFqYXZhLnV0aWwu" })),
    ).toContain("param-deserialization");
    expect(ids(ex({ url: "https://shop.test/?data=hello" }))).not.toContain(
      "param-deserialization",
    );
  });

  it("#226 mass-assignment field", () => {
    expect(
      ids(
        ex({
          method: "POST",
          url: "https://shop.test/users",
          reqBody: "name=bob&role=admin",
        }),
      ),
    ).toContain("param-mass-assignment");
    expect(
      ids(
        ex({
          method: "POST",
          url: "https://shop.test/users",
          reqBody: '{"is_admin":true}',
        }),
      ),
    ).toContain("param-mass-assignment");
    expect(
      ids(
        ex({
          method: "POST",
          url: "https://shop.test/users",
          reqBody: "name=bob",
        }),
      ),
    ).not.toContain("param-mass-assignment");
  });

  it("#227 IDOR object-id param", () => {
    expect(ids(ex({ url: "https://shop.test/?id=10294" }))).toContain(
      "param-idor",
    );
    expect(ids(ex({ url: "https://shop.test/?id=widget" }))).not.toContain(
      "param-idor",
    );
  });

  it("#228 debug/admin toggle param", () => {
    expect(ids(ex({ url: "https://shop.test/?debug=1" }))).toContain(
      "param-debug-toggle",
    );
    expect(ids(ex({ url: "https://shop.test/?q=1" }))).not.toContain(
      "param-debug-toggle",
    );
  });

  it("#229 cloud-metadata reference", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/?img=http://169.254.169.254/latest/meta-data/",
        }),
      ),
    ).toContain("param-cloud-metadata");
    expect(
      ids(ex({ url: "https://shop.test/?img=http://cdn.example/a.png" })),
    ).not.toContain("param-cloud-metadata");
  });

  it("#230 prototype-pollution param shape", () => {
    expect(ids(ex({ url: "https://shop.test/?__proto__=1" }))).toContain(
      "param-prototype-pollution",
    );
    expect(
      ids(
        ex({
          method: "POST",
          url: "https://shop.test/m",
          reqBody: '{"__proto__":{"x":1}}',
        }),
      ),
    ).toContain("param-prototype-pollution");
    expect(ids(ex({ url: "https://shop.test/?foo=1" }))).not.toContain(
      "param-prototype-pollution",
    );
  });

  it("every §20 candidate is default-off (tier candidate)", () => {
    const f = scan(
      observe(ex({ url: "https://shop.test/?redirect=https://evil.example" })),
      injectionChecks,
    );
    expect(f[0]!.tier).toBe("candidate");
  });
});
