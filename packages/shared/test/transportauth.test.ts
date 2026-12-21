import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { transportAuthChecks } from "../src/checks/transportauth";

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
  scan(observe(r), transportAuthChecks).map((f) => f.checkId);

const htmlRes = (body: string): Partial<RawExchange> => ({
  resHeaders: { "Content-Type": ["text/html"] },
  resBody: body,
});

describe("§5 transport & cleartext", () => {
  it("transport-cleartext: http yes, https no", () => {
    expect(ids(ex({ tls: false }))).toContain("transport-cleartext");
    expect(ids(ex({ tls: true }))).not.toContain("transport-cleartext");
  });

  it("transport-mixed-content: http sub-resource on https page", () => {
    expect(
      ids(ex(htmlRes('<script src="http://cdn.shop.test/a.js"></script>'))),
    ).toContain("transport-mixed-content");
    expect(
      ids(ex(htmlRes('<script src="https://cdn.shop.test/a.js"></script>'))),
    ).not.toContain("transport-mixed-content");
    // <link rel=stylesheet href=http://> IS mixed content.
    expect(
      ids(
        ex(
          htmlRes('<link rel="stylesheet" href="http://cdn.shop.test/a.css">'),
        ),
      ),
    ).toContain("transport-mixed-content");
    // <link rel=canonical href=http://> is metadata, NOT a sub-resource (FP).
    expect(
      ids(ex(htmlRes('<link rel="canonical" href="http://shop.test/page">'))),
    ).not.toContain("transport-mixed-content");
  });

  it("transport-form-action-http: https page posts to http", () => {
    expect(
      ids(ex(htmlRes('<form action="http://shop.test/login">'))),
    ).toContain("transport-form-action-http");
    expect(
      ids(ex(htmlRes('<form action="https://shop.test/login">'))),
    ).not.toContain("transport-form-action-http");
  });

  it("transport-form-action-cross-origin: other host yes, relative no", () => {
    expect(
      ids(ex(htmlRes('<form action="https://payments.other.test/pay">'))),
    ).toContain("transport-form-action-cross-origin");
    expect(ids(ex(htmlRes('<form action="/pay">')))).not.toContain(
      "transport-form-action-cross-origin",
    );
  });

  it("transport-insecure-websocket: ws:// yes, wss:// no", () => {
    expect(
      ids(ex(htmlRes('<script>new WebSocket("ws://shop.test/s")</script>'))),
    ).toContain("transport-insecure-websocket");
    expect(
      ids(ex(htmlRes('<script>new WebSocket("wss://shop.test/s")</script>'))),
    ).not.toContain("transport-insecure-websocket");
  });
});

describe("§6 authentication & credentials in transit", () => {
  it("auth-password-over-http: cleartext yes, TLS no", () => {
    const body = {
      method: "POST",
      reqBody: "email=alex.martin@shop.test&password=hunter2",
    };
    expect(ids(ex({ ...body, tls: false }))).toContain(
      "auth-password-over-http",
    );
    expect(ids(ex({ ...body, tls: true }))).not.toContain(
      "auth-password-over-http",
    );
  });

  it("auth-basic-over-http: Authorization and WWW-Authenticate over http, not over TLS", () => {
    expect(
      ids(
        ex({
          tls: false,
          reqHeaders: { Authorization: ["Basic dXNlcjpwYXNz"] },
        }),
      ),
    ).toContain("auth-basic-over-http");
    expect(
      ids(
        ex({
          tls: false,
          status: 401,
          resHeaders: { "WWW-Authenticate": ['Basic realm="x"'] },
        }),
      ),
    ).toContain("auth-basic-over-http");
    expect(
      ids(
        ex({
          tls: true,
          reqHeaders: { Authorization: ["Basic dXNlcjpwYXNz"] },
        }),
      ),
    ).not.toContain("auth-basic-over-http");
  });

  it("auth-bearer-over-http: bearer over http yes, over TLS no", () => {
    expect(
      ids(
        ex({ tls: false, reqHeaders: { Authorization: ["Bearer eyJ.a.b"] } }),
      ),
    ).toContain("auth-bearer-over-http");
    expect(
      ids(ex({ tls: true, reqHeaders: { Authorization: ["Bearer eyJ.a.b"] } })),
    ).not.toContain("auth-bearer-over-http");
  });

  it("auth-credentials-in-url: password param in query yes, benign param no", () => {
    expect(
      ids(ex({ url: "https://shop.test/login?password=hunter2" })),
    ).toContain("auth-credentials-in-url");
    expect(ids(ex({ url: "https://shop.test/login?lang=en" }))).not.toContain(
      "auth-credentials-in-url",
    );
  });

  it("auth-userinfo-in-url: user:pass@host yes, plain host no", () => {
    expect(
      ids(ex({ url: "https://alex.martin:hunter2@shop.test/" })),
    ).toContain("auth-userinfo-in-url");
    expect(ids(ex({ url: "https://shop.test:443/" }))).not.toContain(
      "auth-userinfo-in-url",
    );
  });

  it("auth-password-in-get: GET with password yes, GET without no", () => {
    expect(
      ids(
        ex({ method: "GET", url: "https://shop.test/login?password=hunter2" }),
      ),
    ).toContain("auth-password-in-get");
    expect(
      ids(ex({ method: "GET", url: "https://shop.test/login?lang=en" })),
    ).not.toContain("auth-password-in-get");
  });

  it("auth-password-reflected: password echoed in body yes, absent no", () => {
    const req = { method: "POST", reqBody: "password=hunter2" };
    expect(
      ids(
        ex({
          ...req,
          ...htmlRes("<p>welcome, your password hunter2 is set</p>"),
        }),
      ),
    ).toContain("auth-password-reflected");
    expect(ids(ex({ ...req, ...htmlRes("<p>welcome</p>") }))).not.toContain(
      "auth-password-reflected",
    );
  });

  it("auth-password-autocomplete: password input without off yes, with off no", () => {
    expect(ids(ex(htmlRes('<input type="password" name="pass">')))).toContain(
      "auth-password-autocomplete",
    );
    expect(
      ids(
        ex(htmlRes('<input type="password" name="pass" autocomplete="off">')),
      ),
    ).not.toContain("auth-password-autocomplete");
  });

  it("auth-form-scheme-mismatch: http page posting to https yes, same-scheme no", () => {
    expect(
      ids(
        ex({
          tls: false,
          ...htmlRes('<form action="https://shop.test/login">'),
        }),
      ),
    ).toContain("auth-form-scheme-mismatch");
    expect(
      ids(
        ex({
          tls: false,
          ...htmlRes('<form action="http://shop.test/login">'),
        }),
      ),
    ).not.toContain("auth-form-scheme-mismatch");
  });

  it("auth-basic-auth-over-tls: basic over TLS yes, no auth no", () => {
    expect(
      ids(
        ex({
          tls: true,
          reqHeaders: { Authorization: ["Basic dXNlcjpwYXNz"] },
        }),
      ),
    ).toContain("auth-basic-auth-over-tls");
    expect(ids(ex({ tls: true }))).not.toContain("auth-basic-auth-over-tls");
  });
});
