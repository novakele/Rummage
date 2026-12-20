import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { oauthSamlChecks } from "../src/checks/oauthsaml";

// Made-up id_token segments (base64url of tiny JSON). NEVER a real token.
const H_NONE = "eyJhbGciOiJub25lIn0"; // {"alg":"none"}
const H_RS = "eyJhbGciOiJSUzI1NiJ9"; // {"alg":"RS256"}
const P_SUB = "eyJzdWIiOiIxIn0"; // {"sub":"1"}

// Made-up SAML messages (base64 of tiny XML). NEVER a real assertion.
const S_UNSIGNED =
  "PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46cCI+PHNhbWw6QXNzZXJ0aW9uIHhtbG5zOnNhbWw9InVybjphIj48c2FtbDpTdWJqZWN0PmJvYjwvc2FtbDpTdWJqZWN0Pjwvc2FtbDpBc3NlcnRpb24+PC9zYW1scDpSZXNwb25zZT4=";
const S_SIGNED_SHA1 =
  "PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46cCI+PGRzOlNpZ25hdHVyZSB4bWxuczpkcz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnIyI+PGRzOlNpZ25lZEluZm8+PGRzOlNpZ25hdHVyZU1ldGhvZCBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNyc2Etc2hhMSIvPjwvZHM6U2lnbmVkSW5mbz48L2RzOlNpZ25hdHVyZT48c2FtbDpBc3NlcnRpb24geG1sbnM6c2FtbD0idXJuOmEiPjxzYW1sOlN1YmplY3Q+Ym9iPC9zYW1sOlN1YmplY3Q+PC9zYW1sOkFzc2VydGlvbj48L3NhbWxwOlJlc3BvbnNlPg==";
const S_SIGNED_SHA256 =
  "PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46cCI+PGRzOlNpZ25hdHVyZSB4bWxuczpkcz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnIyI+PGRzOlNpZ25lZEluZm8+PGRzOlNpZ25hdHVyZU1ldGhvZCBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvMDQveG1sZHNpZy1tb3JlI3JzYS1zaGEyNTYiLz48L2RzOlNpZ25lZEluZm8+PC9kczpTaWduYXR1cmU+PHNhbWw6QXNzZXJ0aW9uIHhtbG5zOnNhbWw9InVybjphIj48c2FtbDpTdWJqZWN0PmJvYjwvc2FtbDpTdWJqZWN0Pjwvc2FtbDpBc3NlcnRpb24+PC9zYW1scDpSZXNwb25zZT4=";
const S_ATTRS =
  "PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46cCI+PHNhbWw6QXNzZXJ0aW9uIHhtbG5zOnNhbWw9InVybjphIj48c2FtbDpBdHRyaWJ1dGVTdGF0ZW1lbnQ+PHNhbWw6QXR0cmlidXRlIE5hbWU9ImVtYWlsIj48c2FtbDpBdHRyaWJ1dGVWYWx1ZT54PC9zYW1sOkF0dHJpYnV0ZVZhbHVlPjwvc2FtbDpBdHRyaWJ1dGU+PHNhbWw6QXR0cmlidXRlIE5hbWU9InJvbGUiPjxzYW1sOkF0dHJpYnV0ZVZhbHVlPmFkbWluPC9zYW1sOkF0dHJpYnV0ZVZhbHVlPjwvc2FtbDpBdHRyaWJ1dGU+PC9zYW1sOkF0dHJpYnV0ZVN0YXRlbWVudD48L3NhbWw6QXNzZXJ0aW9uPjwvc2FtbHA6UmVzcG9uc2U+";
const S_WINDOW_PAST =
  "PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46cCI+PHNhbWw6QXNzZXJ0aW9uIHhtbG5zOnNhbWw9InVybjphIj48c2FtbDpDb25kaXRpb25zIE5vdE9uT3JBZnRlcj0iMjAwMC0wMS0wMVQwMDowMDowMFoiLz48L3NhbWw6QXNzZXJ0aW9uPjwvc2FtbHA6UmVzcG9uc2U+";
const S_WINDOW_FUT =
  "PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46cCI+PGRzOlNpZ25hdHVyZSB4bWxuczpkcz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnIyI+PGRzOlNpZ25lZEluZm8+PGRzOlNpZ25hdHVyZU1ldGhvZCBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvMDQveG1sZHNpZy1tb3JlI3JzYS1zaGEyNTYiLz48L2RzOlNpZ25lZEluZm8+PC9kczpTaWduYXR1cmU+PHNhbWw6QXNzZXJ0aW9uIHhtbG5zOnNhbWw9InVybjphIj48c2FtbDpDb25kaXRpb25zIE5vdE9uT3JBZnRlcj0iMjk5OS0wMS0wMVQwMDowMDowMFoiLz48L3NhbWw6QXNzZXJ0aW9uPjwvc2FtbHA6UmVzcG9uc2U+";
const S_XSW =
  "PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46cCI+PHNhbWw6QXNzZXJ0aW9uIHhtbG5zOnNhbWw9InVybjphIj5vbmU8L3NhbWw6QXNzZXJ0aW9uPjxzYW1sOkFzc2VydGlvbiB4bWxuczpzYW1sPSJ1cm46YSI+dHdvPC9zYW1sOkFzc2VydGlvbj48L3NhbWxwOlJlc3BvbnNlPg==";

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
  scan(observe(r), oauthSamlChecks).map((f) => f.checkId);
const url = (u: string): Partial<RawExchange> => ({
  url: `https://shop.test${u}`,
});
const post = (body: string, tls = true): Partial<RawExchange> => ({
  method: "POST",
  tls,
  url: tls ? "https://shop.test/acs" : "http://shop.test/acs",
  reqBody: body,
});

describe("§9 OAuth / OIDC passive checks", () => {
  it("token in URL fragment vs query", () => {
    expect(ids(ex(url("/cb#access_token=xyz")))).toContain(
      "oauth-token-in-fragment",
    );
    expect(ids(ex(url("/cb?access_token=xyz")))).not.toContain(
      "oauth-token-in-fragment",
    );
  });

  it("implicit flow response_type", () => {
    expect(ids(ex(url("/authorize?response_type=token")))).toContain(
      "oauth-implicit-flow",
    );
    expect(ids(ex(url("/authorize?response_type=code")))).not.toContain(
      "oauth-implicit-flow",
    );
  });

  it("missing state", () => {
    expect(ids(ex(url("/authorize?response_type=code")))).toContain(
      "oauth-missing-state",
    );
    expect(
      ids(ex(url("/authorize?response_type=code&state=abc"))),
    ).not.toContain("oauth-missing-state");
  });

  it("missing PKCE", () => {
    expect(ids(ex(url("/authorize?response_type=code")))).toContain(
      "oauth-missing-pkce",
    );
    expect(
      ids(ex(url("/authorize?response_type=code&code_challenge=abc"))),
    ).not.toContain("oauth-missing-pkce");
  });

  it("PKCE plain method", () => {
    expect(
      ids(
        ex(
          url(
            "/authorize?response_type=code&code_challenge=x&code_challenge_method=plain",
          ),
        ),
      ),
    ).toContain("oauth-pkce-plain");
    expect(
      ids(
        ex(
          url(
            "/authorize?response_type=code&code_challenge=x&code_challenge_method=S256",
          ),
        ),
      ),
    ).not.toContain("oauth-pkce-plain");
  });

  it("client_secret in front channel (value not echoed)", () => {
    const r = ex(url("/authorize?client_secret=super-sekret"));
    expect(ids(r)).toContain("oauth-client-secret-exposed");
    for (const f of scan(observe(r), oauthSamlChecks))
      expect(f.evidence ?? "").not.toContain("super-sekret");
    expect(ids(ex(url("/authorize?response_type=code")))).not.toContain(
      "oauth-client-secret-exposed",
    );
  });

  it("suspicious redirect_uri (off-host) but not same host", () => {
    expect(
      ids(ex(url("/authorize?redirect_uri=https://evil.test/cb"))),
    ).toContain("oauth-redirect-uri-open");
    expect(
      ids(ex(url("/authorize?redirect_uri=https://shop.test/cb"))),
    ).not.toContain("oauth-redirect-uri-open");
  });

  it("token/code in query vs fragment", () => {
    // `code` fires only with OAuth context (state/client_id/…), not alone.
    expect(ids(ex(url("/cb?code=abc&state=xyz")))).toContain(
      "oauth-token-in-query",
    );
    expect(ids(ex(url("/cb?code=PROMO50")))).not.toContain(
      "oauth-token-in-query",
    );
    expect(ids(ex(url("/cb#code=abc")))).not.toContain("oauth-token-in-query");
  });

  it("id_token with alg:none", () => {
    expect(ids(ex(url(`/cb#id_token=${H_NONE}.${P_SUB}.`)))).toContain(
      "oauth-idtoken-weak",
    );
    expect(ids(ex(url(`/cb#id_token=${H_RS}.${P_SUB}.sig`)))).not.toContain(
      "oauth-idtoken-weak",
    );
  });

  it("missing nonce on id_token flow", () => {
    expect(ids(ex(url("/authorize?response_type=id_token")))).toContain(
      "oauth-missing-nonce",
    );
    expect(
      ids(ex(url("/authorize?response_type=id_token&nonce=n"))),
    ).not.toContain("oauth-missing-nonce");
  });

  it("verbose error_description", () => {
    expect(
      ids(
        ex({
          resBody:
            '{"error_description":"java.lang.NullPointerException at /var/www/app.php"}',
        }),
      ),
    ).toContain("oauth-verbose-error");
    expect(
      ids(ex({ resBody: '{"error_description":"Invalid scope"}' })),
    ).not.toContain("oauth-verbose-error");
  });
});

describe("§10 SAML passive checks", () => {
  it("unsigned Response/Assertion", () => {
    expect(ids(ex(post(`SAMLResponse=${S_UNSIGNED}`)))).toContain(
      "saml-response-unsigned",
    );
    expect(ids(ex(post(`SAMLResponse=${S_SIGNED_SHA256}`)))).not.toContain(
      "saml-response-unsigned",
    );
  });

  it("assertion window expired/absent", () => {
    expect(ids(ex(post(`SAMLResponse=${S_WINDOW_PAST}`)))).toContain(
      "saml-assertion-window",
    );
    expect(ids(ex(post(`SAMLResponse=${S_WINDOW_FUT}`)))).not.toContain(
      "saml-assertion-window",
    );
  });

  it("SAML over cleartext http", () => {
    expect(ids(ex(post(`SAMLResponse=${S_UNSIGNED}`, false)))).toContain(
      "saml-cleartext",
    );
    expect(ids(ex(post(`SAMLResponse=${S_UNSIGNED}`, true)))).not.toContain(
      "saml-cleartext",
    );
  });

  it("sensitive attributes (names only)", () => {
    const r = ex(post(`SAMLResponse=${S_ATTRS}`));
    expect(ids(r)).toContain("saml-sensitive-attributes");
    expect(ids(ex(post(`SAMLResponse=${S_UNSIGNED}`)))).not.toContain(
      "saml-sensitive-attributes",
    );
  });

  it("weak SHA-1 signature algorithm", () => {
    expect(ids(ex(post(`SAMLResponse=${S_SIGNED_SHA1}`)))).toContain(
      "saml-weak-sig-alg",
    );
    expect(ids(ex(post(`SAMLResponse=${S_SIGNED_SHA256}`)))).not.toContain(
      "saml-weak-sig-alg",
    );
  });

  it("XSW surface (multiple assertions)", () => {
    expect(ids(ex(post(`SAMLResponse=${S_XSW}`)))).toContain(
      "saml-xsw-surface",
    );
    expect(ids(ex(post(`SAMLResponse=${S_UNSIGNED}`)))).not.toContain(
      "saml-xsw-surface",
    );
  });
});
