import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { clientsideChecks } from "../src/checks/clientside";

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
  scan(observe(r), clientsideChecks).map((f) => f.checkId);

const JSON_CT = { "Content-Type": ["application/json"] };

describe("ids are unique and kebab-prefixed", () => {
  it("no duplicate ids; every id is client-/hdr-/api-", () => {
    const list = clientsideChecks.map((c) => c.id);
    expect(new Set(list).size).toBe(list.length);
    for (const id of list)
      expect(/^(client|hdr|api)-[a-z0-9-]+$/.test(id)).toBe(true);
  });
});

describe("§24 client-side", () => {
  it("client-cdn-script-no-sri", () => {
    expect(
      ids(
        ex({
          resBody: '<script src="https://cdn.jsdelivr.net/lib.js"></script>',
        }),
      ),
    ).toContain("client-cdn-script-no-sri");
    expect(
      ids(ex({ resBody: '<script src="/app.js"></script>' })),
    ).not.toContain("client-cdn-script-no-sri");
  });

  it("client-sri-weak-hash", () => {
    expect(
      ids(
        ex({ resBody: '<link href="https://c/x.css" integrity="sha1-abc">' }),
      ),
    ).toContain("client-sri-weak-hash");
    expect(
      ids(
        ex({ resBody: '<link href="https://c/x.css" integrity="sha384-abc">' }),
      ),
    ).not.toContain("client-sri-weak-hash");
  });

  it("client-malicious-script-host", () => {
    expect(
      ids(
        ex({
          resBody: '<script src="https://cdn.polyfill.io/v3/p.js"></script>',
        }),
      ),
    ).toContain("client-malicious-script-host");
    expect(
      ids(
        ex({
          resBody: '<script src="https://cdn.jsdelivr.net/p.js"></script>',
        }),
      ),
    ).not.toContain("client-malicious-script-host");
  });

  it("client-target-blank-noopener", () => {
    expect(
      ids(ex({ resBody: '<a href="https://x.com" target="_blank">x</a>' })),
    ).toContain("client-target-blank-noopener");
    expect(
      ids(
        ex({
          resBody:
            '<a href="https://x.com" target="_blank" rel="noopener">x</a>',
        }),
      ),
    ).not.toContain("client-target-blank-noopener");
  });

  it("client-dom-xss-sink", () => {
    expect(
      ids(ex({ resBody: "<script>el.innerHTML = u;</script>" })),
    ).toContain("client-dom-xss-sink");
    expect(ids(ex({ resBody: "<p>static</p>" }))).not.toContain(
      "client-dom-xss-sink",
    );
  });

  it("client-dom-xss-source-sink", () => {
    expect(
      ids(
        ex({
          resBody: "<script>var x=location.hash; el.innerHTML=x;</script>",
        }),
      ),
    ).toContain("client-dom-xss-source-sink");
    expect(
      ids(ex({ resBody: "<script>el.innerHTML='ok';</script>" })),
    ).not.toContain("client-dom-xss-source-sink");
  });

  it("client-dom-open-redirect", () => {
    expect(
      ids(
        ex({
          resBody: "<script>location.href = location.hash.slice(1);</script>",
        }),
      ),
    ).toContain("client-dom-open-redirect");
    expect(ids(ex({ resBody: "<script>var a=1;</script>" }))).not.toContain(
      "client-dom-open-redirect",
    );
  });

  it("client-postmessage-wildcard", () => {
    expect(
      ids(ex({ resBody: "<script>w.postMessage(data, '*');</script>" })),
    ).toContain("client-postmessage-wildcard");
    expect(
      ids(
        ex({
          resBody: "<script>w.postMessage(data, 'https://a.com');</script>",
        }),
      ),
    ).not.toContain("client-postmessage-wildcard");
  });

  it("client-postmessage-no-origin", () => {
    expect(
      ids(
        ex({
          resBody:
            "<script>window.addEventListener('message', function(e){use(e.data);});</script>",
        }),
      ),
    ).toContain("client-postmessage-no-origin");
    expect(
      ids(
        ex({
          resBody:
            "<script>window.addEventListener('message', function(e){if(e.origin==='https://a')use(e.data);});</script>",
        }),
      ),
    ).not.toContain("client-postmessage-no-origin");
  });

  it("client-js-uri-sink", () => {
    expect(
      ids(ex({ resBody: '<a href="javascript:alert(1)">x</a>' })),
    ).toContain("client-js-uri-sink");
    expect(ids(ex({ resBody: '<a href="https://a.com">x</a>' }))).not.toContain(
      "client-js-uri-sink",
    );
  });

  it("client-inline-event-handler", () => {
    expect(ids(ex({ resBody: '<img src=x onerror="go()">' }))).toContain(
      "client-inline-event-handler",
    );
    expect(ids(ex({ resBody: '<img src="/a.png">' }))).not.toContain(
      "client-inline-event-handler",
    );
  });

  it("client-storage-token", () => {
    expect(
      ids(
        ex({
          resBody: "<script>localStorage.setItem('authToken', t);</script>",
        }),
      ),
    ).toContain("client-storage-token");
    expect(
      ids(
        ex({
          resBody: "<script>localStorage.setItem('theme', 'dark');</script>",
        }),
      ),
    ).not.toContain("client-storage-token");
  });

  it("client-iframe-no-sandbox", () => {
    expect(
      ids(ex({ resBody: '<iframe src="https://ads.ex/w"></iframe>' })),
    ).toContain("client-iframe-no-sandbox");
    expect(
      ids(ex({ resBody: '<iframe src="https://ads.ex/w" sandbox></iframe>' })),
    ).not.toContain("client-iframe-no-sandbox");
  });

  it("client-mixed-content", () => {
    expect(
      ids(ex({ resBody: '<script src="http://cdn.insecure/x.js"></script>' })),
    ).toContain("client-mixed-content");
    expect(
      ids(ex({ resBody: '<script src="https://cdn.ok/x.js"></script>' })),
    ).not.toContain("client-mixed-content");
    // not flagged on a plain-http page (no downgrade)
    expect(
      ids(
        ex({
          tls: false,
          url: "http://shop.test/",
          resBody: '<img src="http://x/a.png">',
        }),
      ),
    ).not.toContain("client-mixed-content");
  });

  it("client-form-action-http", () => {
    expect(
      ids(
        ex({
          resBody: '<form action="http://old/login" method="post"></form>',
        }),
      ),
    ).toContain("client-form-action-http");
    expect(
      ids(
        ex({
          resBody: '<form action="https://ok/login" method="post"></form>',
        }),
      ),
    ).not.toContain("client-form-action-http");
  });

  it("client-sensitive-form-get", () => {
    expect(
      ids(
        ex({
          resBody:
            '<form method="get"><input type="password" name="pw"></form>',
        }),
      ),
    ).toContain("client-sensitive-form-get");
    expect(
      ids(
        ex({
          resBody:
            '<form method="post"><input type="password" name="pw"></form>',
        }),
      ),
    ).not.toContain("client-sensitive-form-get");
  });

  it("client-password-autocomplete", () => {
    expect(
      ids(ex({ resBody: '<input type="password" autocomplete="on">' })),
    ).toContain("client-password-autocomplete");
    expect(
      ids(ex({ resBody: '<input type="password" autocomplete="off">' })),
    ).not.toContain("client-password-autocomplete");
  });

  it("client-hidden-sensitive-field", () => {
    expect(
      ids(
        ex({ resBody: '<input type="hidden" name="api_key" value="abc123">' }),
      ),
    ).toContain("client-hidden-sensitive-field");
    expect(
      ids(ex({ resBody: '<input type="hidden" name="csrf_token" value="x">' })),
    ).not.toContain("client-hidden-sensitive-field");
  });

  it("client-html-comment-secret", () => {
    expect(
      ids(ex({ resBody: "<!-- TODO remove db password before launch -->" })),
    ).toContain("client-html-comment-secret");
    expect(ids(ex({ resBody: "<!-- main nav -->" }))).not.toContain(
      "client-html-comment-secret",
    );
  });

  it("client-importmap-external", () => {
    expect(
      ids(
        ex({
          resBody:
            '<script type="importmap">{"imports":{"lib":"https://cdn.jsdelivr.net/lib.js"}}</script>',
        }),
      ),
    ).toContain("client-importmap-external");
    expect(
      ids(
        ex({
          resBody:
            '<script type="importmap">{"imports":{"lib":"/lib.js"}}</script>',
        }),
      ),
    ).not.toContain("client-importmap-external");
  });
});

describe("§24b modern response headers", () => {
  it("hdr-cross-origin-isolation-missing", () => {
    expect(ids(ex({ resBody: "<html>x</html>" }))).toContain(
      "hdr-cross-origin-isolation-missing",
    );
    expect(
      ids(
        ex({
          resBody: "<html>x</html>",
          resHeaders: {
            "Content-Type": ["text/html"],
            "Cross-Origin-Opener-Policy": ["same-origin"],
          },
        }),
      ),
    ).not.toContain("hdr-cross-origin-isolation-missing");
  });

  it("hdr-obsolete-security-header", () => {
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Expect-CT": ["max-age=0"],
          },
        }),
      ),
    ).toContain("hdr-obsolete-security-header");
    expect(ids(ex({}))).not.toContain("hdr-obsolete-security-header");
  });

  it("hdr-timing-allow-origin-wildcard", () => {
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Timing-Allow-Origin": ["*"],
          },
        }),
      ),
    ).toContain("hdr-timing-allow-origin-wildcard");
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Timing-Allow-Origin": ["https://a.com"],
          },
        }),
      ),
    ).not.toContain("hdr-timing-allow-origin-wildcard");
  });

  it("hdr-permissions-policy-wildcard", () => {
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Permissions-Policy": ["geolocation=*"],
          },
        }),
      ),
    ).toContain("hdr-permissions-policy-wildcard");
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Permissions-Policy": ["geolocation=(self)"],
          },
        }),
      ),
    ).not.toContain("hdr-permissions-policy-wildcard");
  });

  it("hdr-csp-meta-only", () => {
    expect(
      ids(
        ex({
          resBody:
            '<meta http-equiv="Content-Security-Policy" content="default-src self">',
        }),
      ),
    ).toContain("hdr-csp-meta-only");
    expect(
      ids(
        ex({
          resBody: "<html>x</html>",
          resHeaders: {
            "Content-Type": ["text/html"],
            "Content-Security-Policy": ["default-src 'self'"],
          },
        }),
      ),
    ).not.toContain("hdr-csp-meta-only");
  });

  it("hdr-csp-missing-form-action", () => {
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Content-Security-Policy": ["default-src 'self'"],
          },
        }),
      ),
    ).toContain("hdr-csp-missing-form-action");
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Content-Security-Policy": [
              "default-src 'self'; form-action 'self'",
            ],
          },
        }),
      ),
    ).not.toContain("hdr-csp-missing-form-action");
  });

  it("hdr-csp-missing-trusted-types", () => {
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Content-Security-Policy": ["default-src 'self'"],
          },
        }),
      ),
    ).toContain("hdr-csp-missing-trusted-types");
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Content-Security-Policy": ["require-trusted-types-for 'script'"],
          },
        }),
      ),
    ).not.toContain("hdr-csp-missing-trusted-types");
  });

  it("hdr-clear-site-data-logout", () => {
    expect(ids(ex({ url: "https://shop.test/logout", status: 200 }))).toContain(
      "hdr-clear-site-data-logout",
    );
    expect(
      ids(ex({ url: "https://shop.test/account", status: 200 })),
    ).not.toContain("hdr-clear-site-data-logout");
  });

  it("hdr-server-timing-leak", () => {
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            "Server-Timing": ["db;dur=53"],
          },
        }),
      ),
    ).toContain("hdr-server-timing-leak");
    expect(ids(ex({}))).not.toContain("hdr-server-timing-leak");
  });

  it("hdr-sensitive-cacheable", () => {
    expect(
      ids(
        ex({
          reqHeaders: { Authorization: ["Bearer x"] },
          resHeaders: JSON_CT,
          resBody: '{"a":1}',
        }),
      ),
    ).toContain("hdr-sensitive-cacheable");
    expect(
      ids(
        ex({
          reqHeaders: { Authorization: ["Bearer x"] },
          resHeaders: {
            "Content-Type": ["application/json"],
            "Cache-Control": ["no-store"],
          },
          resBody: '{"a":1}',
        }),
      ),
    ).not.toContain("hdr-sensitive-cacheable");
  });
});

describe("§24b API security", () => {
  it("api-no-rate-limit-headers", () => {
    expect(ids(ex({ resHeaders: JSON_CT, resBody: '{"a":1}' }))).toContain(
      "api-no-rate-limit-headers",
    );
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["application/json"],
            "X-RateLimit-Limit": ["100"],
          },
          resBody: '{"a":1}',
        }),
      ),
    ).not.toContain("api-no-rate-limit-headers");
  });

  it("api-verbose-error", () => {
    expect(
      ids(
        ex({
          status: 500,
          resHeaders: JSON_CT,
          resBody: '{"error":"x","stack":"at main"}',
        }),
      ),
    ).toContain("api-verbose-error");
    expect(
      ids(
        ex({
          status: 500,
          resHeaders: JSON_CT,
          resBody: '{"error":"not found"}',
        }),
      ),
    ).not.toContain("api-verbose-error");
  });

  it("api-mass-assignment-surface", () => {
    expect(
      ids(ex({ method: "POST", reqBody: '{"name":"x","role":"admin"}' })),
    ).toContain("api-mass-assignment-surface");
    expect(ids(ex({ method: "POST", reqBody: '{"name":"x"}' }))).not.toContain(
      "api-mass-assignment-surface",
    );
  });

  it("api-excessive-data-exposure", () => {
    expect(
      ids(
        ex({
          resHeaders: JSON_CT,
          resBody: '{"user":{"id":1,"password_hash":"abc"}}',
        }),
      ),
    ).toContain("api-excessive-data-exposure");
    expect(
      ids(ex({ resHeaders: JSON_CT, resBody: '{"user":{"id":1,"name":"x"}}' })),
    ).not.toContain("api-excessive-data-exposure");
  });

  it("api-unauth-sensitive-shape", () => {
    expect(
      ids(
        ex({ resHeaders: JSON_CT, resBody: '{"users":[{"email":"a@b.c"}]}' }),
      ),
    ).toContain("api-unauth-sensitive-shape");
    expect(
      ids(
        ex({
          reqHeaders: { Cookie: ["sid=1"] },
          resHeaders: JSON_CT,
          resBody: '{"users":[{"email":"a@b.c"}]}',
        }),
      ),
    ).not.toContain("api-unauth-sensitive-shape");
  });

  it("api-bola-id-in-path", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/api/orders/12345",
          reqHeaders: { Cookie: ["sid=1"] },
          resHeaders: JSON_CT,
          resBody: '{"id":12345}',
        }),
      ),
    ).toContain("api-bola-id-in-path");
    expect(
      ids(
        ex({
          url: "https://shop.test/api/orders",
          reqHeaders: { Cookie: ["sid=1"] },
          resHeaders: JSON_CT,
          resBody: "[]",
        }),
      ),
    ).not.toContain("api-bola-id-in-path");
  });

  it("api-version-in-path", () => {
    expect(ids(ex({ url: "https://shop.test/api/v2/users" }))).toContain(
      "api-version-in-path",
    );
    expect(ids(ex({ url: "https://shop.test/api/users" }))).not.toContain(
      "api-version-in-path",
    );
  });

  it("api-deprecation-sunset", () => {
    expect(
      ids(
        ex({
          resHeaders: {
            "Content-Type": ["text/html"],
            Sunset: ["Sat, 31 Dec 2025 23:59:59 GMT"],
          },
        }),
      ),
    ).toContain("api-deprecation-sunset");
    expect(ids(ex({}))).not.toContain("api-deprecation-sunset");
  });

  it("api-wp-user-enum", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/wp-json/wp/v2/users",
          resHeaders: JSON_CT,
          resBody: '[{"id":1,"slug":"admin"}]',
        }),
      ),
    ).toContain("api-wp-user-enum");
    expect(
      ids(
        ex({
          url: "https://shop.test/api/products",
          resHeaders: JSON_CT,
          resBody: '[{"id":1,"slug":"x"}]',
        }),
      ),
    ).not.toContain("api-wp-user-enum");
  });
});
