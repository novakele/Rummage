import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { graphqlJsonpChecks } from "../src/checks/graphqljsonp";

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
  scan(observe(r), graphqlJsonpChecks).map((f) => f.checkId);

const JSON_CT = { "Content-Type": ["application/json"] };
const JS_CT = { "Content-Type": ["application/javascript"] };
const HTML_CT = { "Content-Type": ["text/html"] };

describe("§21 GraphQL", () => {
  it("graphql-endpoint fires on a /graphql path, not on a plain request", () => {
    expect(ids(ex({ url: "https://api.test/graphql" }))).toContain(
      "graphql-endpoint",
    );
    expect(ids(ex({ url: "https://shop.test/products" }))).not.toContain(
      "graphql-endpoint",
    );
  });

  it("graphql-introspection-enabled on a populated __schema", () => {
    const pos = ex({
      resHeaders: JSON_CT,
      resBody:
        '{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}',
    });
    expect(ids(pos)).toContain("graphql-introspection-enabled");
    const neg = ex({
      resHeaders: JSON_CT,
      resBody: '{"data":{"user":{"id":"1"}}}',
    });
    expect(ids(neg)).not.toContain("graphql-introspection-enabled");
  });

  it("graphql-field-suggestions on a 'Did you mean' error", () => {
    const pos = ex({
      resHeaders: JSON_CT,
      resBody:
        '{"errors":[{"message":"Cannot query field \\"usr\\". Did you mean \\"user\\"?"}]}',
    });
    expect(ids(pos)).toContain("graphql-field-suggestions");
    const neg = ex({
      resHeaders: JSON_CT,
      resBody: '{"errors":[{"message":"Unauthorized"}]}',
    });
    expect(ids(neg)).not.toContain("graphql-field-suggestions");
  });

  it("graphql-verbose-errors on leaked stack/resolver internals", () => {
    const pos = ex({
      resHeaders: JSON_CT,
      resBody:
        '{"errors":[{"message":"boom","locations":[{"line":1}],"extensions":{"exception":{"stacktrace":["Error: boom","    at resolve (/app/server.js:10:5)"]}}}]}',
    });
    expect(ids(pos)).toContain("graphql-verbose-errors");
    const neg = ex({
      resHeaders: JSON_CT,
      resBody: '{"errors":[{"message":"Not found","locations":[{"line":1}]}]}',
    });
    expect(ids(neg)).not.toContain("graphql-verbose-errors");
  });

  it("graphql-batching on a JSON array of operations", () => {
    const pos = ex({
      method: "POST",
      url: "https://api.test/graphql",
      reqBody: '[{"query":"{a}"},{"query":"{b}"}]',
    });
    expect(ids(pos)).toContain("graphql-batching");
    const neg = ex({
      method: "POST",
      url: "https://api.test/graphql",
      reqBody: '{"query":"{a}"}',
    });
    expect(ids(neg)).not.toContain("graphql-batching");
  });

  it("graphql-alias-batching on repeated aliases of one field", () => {
    const pos = ex({
      method: "POST",
      url: "https://api.test/graphql",
      reqBody:
        '{"query":"query{a1:user(id:1){name} a2:user(id:2){name} a3:user(id:3){name}}"}',
    });
    expect(ids(pos)).toContain("graphql-alias-batching");
    const neg = ex({
      method: "POST",
      url: "https://api.test/graphql",
      reqBody: '{"query":"{user{name}}"}',
    });
    expect(ids(neg)).not.toContain("graphql-alias-batching");
  });

  it("graphql-deep-query on deep nesting only", () => {
    const pos = ex({
      method: "POST",
      url: "https://api.test/graphql",
      reqBody: '{"query":"{a{b{c{d{e{f{g{h{i{j{k{l{m}}}}}}}}}}}}}"}',
    });
    expect(ids(pos)).toContain("graphql-deep-query");
    const neg = ex({
      method: "POST",
      url: "https://api.test/graphql",
      reqBody: '{"query":"{a{b{c}}}"}',
    });
    expect(ids(neg)).not.toContain("graphql-deep-query");
  });

  it("graphql-get-based on GET ?query=", () => {
    const pos = ex({
      method: "GET",
      url: "https://api.test/graphql?query={me}",
    });
    expect(ids(pos)).toContain("graphql-get-based");
    const neg = ex({ method: "GET", url: "https://api.test/graphql" });
    expect(ids(neg)).not.toContain("graphql-get-based");
  });

  it("graphql-unauth-mutation on a 2xx mutation with no auth", () => {
    const pos = ex({
      method: "POST",
      url: "https://api.test/graphql",
      reqBody: '{"query":"mutation{deleteUser(id:1)}"}',
      status: 200,
    });
    expect(ids(pos)).toContain("graphql-unauth-mutation");
    const neg = ex({
      method: "POST",
      url: "https://api.test/graphql",
      reqHeaders: { Authorization: ["Bearer t0ken"] },
      reqBody: '{"query":"mutation{deleteUser(id:1)}"}',
      status: 200,
    });
    expect(ids(neg)).not.toContain("graphql-unauth-mutation");
  });

  it("graphql-ide-exposed when a console HTML is served", () => {
    const pos = ex({
      url: "https://api.test/graphql",
      resHeaders: HTML_CT,
      resBody: "<html><title>GraphiQL</title></html>",
    });
    expect(ids(pos)).toContain("graphql-ide-exposed");
    const neg = ex({
      url: "https://api.test/graphql",
      resHeaders: HTML_CT,
      resBody: "<html>hello</html>",
    });
    expect(ids(neg)).not.toContain("graphql-ide-exposed");
  });

  it("graphql-apollo-tracing on extensions.tracing", () => {
    const pos = ex({
      resHeaders: JSON_CT,
      resBody:
        '{"data":{},"extensions":{"tracing":{"version":1,"resolvers":[]}}}',
    });
    expect(ids(pos)).toContain("graphql-apollo-tracing");
    const neg = ex({
      resHeaders: JSON_CT,
      resBody: '{"data":{},"extensions":{"foo":1}}',
    });
    expect(ids(neg)).not.toContain("graphql-apollo-tracing");
  });
});

describe("§22 JSONP / XSSI", () => {
  it("jsonp-endpoint on a reflected callback wrapping data", () => {
    const pos = ex({
      url: "https://api.test/data?callback=handleData",
      resHeaders: JS_CT,
      resBody: 'handleData({"ok":true})',
    });
    expect(ids(pos)).toContain("jsonp-endpoint");
    const neg = ex({
      url: "https://api.test/data?callback=handleData",
      resHeaders: JS_CT,
      resBody: "var x=1;",
    });
    expect(ids(neg)).not.toContain("jsonp-endpoint");
  });

  it("jsonp-callback-xss on an unsafe reflected callback name", () => {
    const pos = ex({
      url: "https://api.test/data?callback=alert(1)//",
      resHeaders: JS_CT,
      resBody: 'alert(1)//({"x":1})',
    });
    expect(ids(pos)).toContain("jsonp-callback-xss");
    const neg = ex({
      url: "https://api.test/data?callback=handleData",
      resHeaders: JS_CT,
      resBody: 'handleData({"x":1})',
    });
    expect(ids(neg)).not.toContain("jsonp-callback-xss");
  });

  it("jsonp-xssi-no-guard on a sensitive top-level array without a guard", () => {
    const pos = ex({
      url: "https://api.test/users",
      resHeaders: JSON_CT,
      resBody: '[{"email":"a@b.test"},{"email":"c@d.test"}]',
    });
    expect(ids(pos)).toContain("jsonp-xssi-no-guard");
    const neg = ex({
      url: "https://api.test/users",
      resHeaders: JSON_CT,
      resBody: ')]}\'\n[{"email":"a@b.test"}]',
    });
    expect(ids(neg)).not.toContain("jsonp-xssi-no-guard");
  });

  it("jsonp-json-wrong-type on JSON mislabelled text/html without nosniff", () => {
    const pos = ex({
      url: "https://api.test/me",
      resHeaders: HTML_CT,
      resBody: '{"user":"bob","id":5}',
    });
    expect(ids(pos)).toContain("jsonp-json-wrong-type");
    const neg = ex({
      url: "https://api.test/me",
      resHeaders: {
        "Content-Type": ["text/html"],
        "X-Content-Type-Options": ["nosniff"],
      },
      resBody: '{"user":"bob","id":5}',
    });
    expect(ids(neg)).not.toContain("jsonp-json-wrong-type");
  });
});

describe("§23 CSRF", () => {
  it("csrf-missing-token on a cookie-auth POST with no token/SameSite", () => {
    const pos = ex({
      method: "POST",
      url: "https://shop.test/account/update",
      reqHeaders: { Cookie: ["sessionid=abc123"] },
      reqBody: "name=bob&email=x",
      resHeaders: { "Set-Cookie": ["sessionid=abc123; Path=/; SameSite=None"] },
    });
    expect(ids(pos)).toContain("csrf-missing-token");
    const neg = ex({
      method: "POST",
      url: "https://shop.test/account/update",
      reqHeaders: { Cookie: ["sessionid=abc123"] },
      reqBody: "name=bob&csrf_token=xyz",
    });
    expect(ids(neg)).not.toContain("csrf-missing-token");
  });

  it("csrf-missing-token suppressed when no weak Set-Cookie is visible this response", () => {
    // Precision gate: can't see the session cookie's SameSite here, so don't guess.
    const neg = ex({
      method: "POST",
      url: "https://shop.test/account/update",
      reqHeaders: { Cookie: ["sessionid=abc123"] },
      reqBody: "name=bob",
    });
    expect(ids(neg)).not.toContain("csrf-missing-token");
  });

  it("csrf-missing-token suppressed when the session cookie is SameSite=Lax", () => {
    const neg = ex({
      method: "POST",
      url: "https://shop.test/account/update",
      reqHeaders: { Cookie: ["sessionid=abc123"] },
      reqBody: "name=bob",
      resHeaders: { "Set-Cookie": ["sessionid=abc123; Path=/; SameSite=Lax"] },
    });
    expect(ids(neg)).not.toContain("csrf-missing-token");
  });

  it("csrf-token-in-url on a token carried in the query", () => {
    const pos = ex({ url: "https://shop.test/account?csrf_token=deadbeef" });
    expect(ids(pos)).toContain("csrf-token-in-url");
    const neg = ex({ url: "https://shop.test/account?page=2" });
    expect(ids(neg)).not.toContain("csrf-token-in-url");
  });
});
