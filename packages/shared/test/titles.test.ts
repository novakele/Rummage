import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { clientsideChecks } from "../src/checks/clientside";
import { cookiesChecks } from "../src/checks/cookies";
import { corsCacheChecks } from "../src/checks/corscache";
import { jwtChecks } from "../src/checks/jwt";
import { methodsSerialChecks } from "../src/checks/methodsserial";
import { secretsChecks } from "../src/checks/secrets";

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

/** Title of the first finding from `checks` whose checkId matches. */
const titleOf = (
  r: RawExchange,
  checks: Parameters<typeof scan>[1],
  id: string,
): string | undefined =>
  scan(observe(r), checks).find((f) => f.checkId === id)?.title;

// Per-finding titles must carry the concrete, non-secret artifact (cookie/field/
// param name, provider + location, alg, host) — not just the generic meta.title.
describe("per-finding titles carry the instance value", () => {
  it("cookies: names the cookie", () => {
    const t = titleOf(
      ex({ resHeaders: { "Set-Cookie": ["sid=abc; HttpOnly"] } }),
      cookiesChecks,
      "cookie-session-no-secure",
    );
    expect(t).toContain("'sid'");
  });

  it("secrets: names the provider and where it leaked", () => {
    const t = titleOf(
      ex({ resBody: `{"k":"AKIAQ7R4TZ9FJ2M3N6PL"}` }),
      secretsChecks,
      "secret-aws-access-key-id",
    );
    expect(t).toContain("AWS access key id");
    expect(t).toContain("response body");
    // never the secret itself
    expect(t).not.toContain("AKIAQ7R4TZ9FJ2M3N6PL");
  });

  it("secrets: names the query param", () => {
    const t = titleOf(
      ex({ url: "https://shop.test/?api_key=abc123def456ghi789" }),
      secretsChecks,
      "secret-api-key-in-query",
    );
    expect(t).toContain("'api_key'");
  });

  it("jwt: names alg:none", () => {
    const tok = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.sig";
    const t = titleOf(
      ex({ reqHeaders: { Authorization: [`Bearer ${tok}`] } }),
      jwtChecks,
      "jwt-alg-none",
    );
    expect(t).toContain("alg:none");
  });

  it("jwt: lists sensitive claim names, never the token", () => {
    // {"alg":"HS256"}.{"sub":"1","email":"x","roles":"admin"}
    const tok =
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIiwiZW1haWwiOiJ4Iiwicm9sZXMiOiJhZG1pbiJ9.sig";
    const t = titleOf(
      ex({ reqHeaders: { Authorization: [`Bearer ${tok}`] } }),
      jwtChecks,
      "jwt-sensitive-claims",
    );
    expect(t).toContain("email");
    expect(t).toContain("roles");
  });

  it("cors: names the reflected origin host", () => {
    const t = titleOf(
      ex({
        reqHeaders: { Origin: ["https://evil.test"] },
        resHeaders: { "Access-Control-Allow-Origin": ["https://evil.test"] },
      }),
      corsCacheChecks,
      "cors-acao-reflects-origin",
    );
    expect(t).toContain("evil.test");
  });

  it("clientside: names the known-bad script host", () => {
    const t = titleOf(
      ex({
        resHeaders: { "Content-Type": ["text/html"] },
        resBody: `<script src="https://polyfill.io/v3/polyfill.min.js"></script>`,
      }),
      clientsideChecks,
      "client-malicious-script-host",
    );
    expect(t).toContain("polyfill.io");
  });

  // Redaction: a title names the artifact, never a value that may be sensitive.
  it("methods: names the mutating param but not its value", () => {
    const t = titleOf(
      ex({ method: "GET", url: "https://shop.test/?action=delete" }),
      methodsSerialChecks,
      "method-verb-tampering",
    );
    expect(t).toContain("'action'");
    expect(t).not.toContain("delete");
  });

  // Untrusted values are flattened and length-capped at the emit boundary.
  it("clamps an over-long title built from response data", () => {
    const host = `${"a".repeat(140)}.test`;
    const origin = `https://${host}`;
    const t = titleOf(
      ex({
        reqHeaders: { Origin: [origin] },
        resHeaders: { "Access-Control-Allow-Origin": [origin] },
      }),
      corsCacheChecks,
      "cors-acao-reflects-origin",
    );
    expect(t).toBeDefined();
    expect(t!.length).toBeLessThanOrEqual(100);
    expect(t!.endsWith("…")).toBe(true);
  });
});
