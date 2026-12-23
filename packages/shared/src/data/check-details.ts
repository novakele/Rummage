import type { CheckDetail } from "../types";

/**
 * Config-UI explainers (describe = what/why, how = the passive signal) for every
 * check, keyed by id. Pure docs — never used at scan time; the backend merges
 * this as a fallback when a check has no inline `detail`. The check-details test
 * asserts every check in ALL_CHECKS has an entry here.
 *
 * Rummage is passive: every "how" is an observation of the request+response
 * already in the proxy. Nothing here sends traffic.
 */
export const DETAILS: Record<string, CheckDetail> = {
  // ─── Secrets ──────────────────────────────────────────────────────────────
  "secret-aws-access-key-id": {
    describe:
      "An AWS access key id is exposed. Paired with its secret key it grants programmatic access to the account; alone it confirms AWS use and leaks the account id.",
    how: "Pattern-matches the AKIA/ASIA/… 20-char key-id format in request/response bodies, query params and headers.",
    evidence: "AWS access key id in response body (AKIA…).",
  },
  "secret-google-api-key": {
    describe:
      "A Google API key is exposed; depending on its restrictions it can be abused to run up billing or reach Google APIs on the owner's quota.",
    how: "Matches the AIza… 39-char Google key format in request/response bodies, query params and headers.",
    evidence: "Google API key (AIza…) in response body.",
  },
  "secret-gcp-oauth-client-secret": {
    describe:
      "A Google OAuth client secret is exposed, letting an attacker impersonate the OAuth client and complete authorization flows as it.",
    how: "Matches the GOCSPX- client-secret format in request/response bodies, query params and headers.",
    evidence: "Google OAuth client secret (GOCSPX-…) in body.",
  },
  "secret-gcp-service-account-json": {
    describe:
      "A Google service-account key JSON is exposed — a long-lived private key granting that service account's full GCP permissions.",
    how: "Detects the service-account JSON shape (type:service_account + private_key) in request/response bodies.",
    evidence: "Service-account JSON with private_key in body.",
  },
  "secret-digitalocean-token": {
    describe:
      "A DigitalOcean token is exposed, granting API control over the account's droplets, databases and DNS.",
    how: "Matches the dop_v1_/doo_v1_ token format in request/response bodies, query params and headers.",
    evidence: "DigitalOcean token (dop_v1_…) in body.",
  },
  "secret-github-token": {
    describe:
      "A GitHub token (ghp_/gho_/ghs_…) is exposed, giving repo and often org access on the owner's behalf.",
    how: "Matches GitHub's prefixed token formats in request/response bodies, query params and headers.",
    evidence: "GitHub token (ghp_…) in body.",
  },
  "secret-github-fine-grained-pat": {
    describe:
      "A GitHub fine-grained personal access token (github_pat_…) is exposed, granting its scoped repo permissions to anyone who finds it.",
    how: "Matches the github_pat_ token format in request/response bodies, query params and headers.",
    evidence: "GitHub fine-grained PAT (github_pat_…) in body.",
  },
  "secret-gitlab-pat": {
    describe:
      "A GitLab personal access token (glpat-…) is exposed, granting API/repo access to the account.",
    how: "Matches the glpat- token format in request/response bodies, query params and headers.",
    evidence: "GitLab PAT (glpat-…) in body.",
  },
  "secret-npm-token": {
    describe:
      "An npm access token (npm_…) is exposed, allowing package publish/install as the owner — a supply-chain risk.",
    how: "Matches the npm_ token format in request/response bodies, query params and headers.",
    evidence: "npm token (npm_…) in body.",
  },
  "secret-pypi-token": {
    describe:
      "A PyPI upload token (pypi-…) is exposed, allowing package uploads as the owner — a supply-chain risk.",
    how: "Matches the pypi- token format in request/response bodies, query params and headers.",
    evidence: "PyPI token (pypi-…) in body.",
  },
  "secret-slack-token": {
    describe:
      "A Slack token (xox[baprs]-…) is exposed, granting workspace API access at that token's scope.",
    how: "Matches Slack's xox… token formats in request/response bodies, query params and headers.",
    evidence: "Slack token (xoxb-…) in body.",
  },
  "secret-slack-webhook": {
    describe:
      "A Slack incoming-webhook URL is exposed; anyone can post messages into the target channel.",
    how: "Matches hooks.slack.com/services/… webhook URLs in request/response bodies.",
    evidence: "Slack webhook URL in body.",
  },
  "secret-stripe-secret-key": {
    describe:
      "A Stripe secret key (sk_live_/rk_live_…) is exposed — full API access to the payment account.",
    how: "Matches Stripe's sk_live_/rk_live_ key formats in request/response bodies, query params and headers.",
    evidence: "Stripe secret key (sk_live_…) in body.",
  },
  "secret-twilio-api-key": {
    describe:
      "A Twilio API key SID (SK…) is exposed, which with its secret enables sending messages/calls on the account.",
    how: "Matches the Twilio SK 34-char SID format in request/response bodies, query params and headers.",
    evidence: "Twilio API key SID (SK…) in body.",
  },
  "secret-sendgrid-key": {
    describe:
      "A SendGrid API key (SG.…) is exposed, allowing mail to be sent from the account's domains.",
    how: "Matches the SG. key format in request/response bodies, query params and headers.",
    evidence: "SendGrid key (SG.…) in body.",
  },
  "secret-openai-key": {
    describe:
      "An OpenAI API key (sk-…) is exposed, letting an attacker spend the account's quota.",
    how: "Matches the OpenAI sk- key format in request/response bodies, query params and headers.",
    evidence: "OpenAI key (sk-…) in body.",
  },
  "secret-anthropic-key": {
    describe:
      "An Anthropic API key (sk-ant-…) is exposed, letting an attacker spend the account's quota.",
    how: "Matches the sk-ant- key format in request/response bodies, query params and headers.",
    evidence: "Anthropic key (sk-ant-…) in body.",
  },
  "secret-shopify-token": {
    describe:
      "A Shopify access token (shpat_/shpca_/shppa_…) is exposed, granting store API access.",
    how: "Matches Shopify's shp… token formats in request/response bodies, query params and headers.",
    evidence: "Shopify token (shpat_…) in body.",
  },
  "secret-square-token": {
    describe:
      "A Square access token is exposed, granting access to the payment/merchant account.",
    how: "Matches Square's sq0atp-/EAAA… token formats in request/response bodies, query params and headers.",
    evidence: "Square access token in body.",
  },
  "secret-mailchimp-key": {
    describe:
      "A Mailchimp API key is exposed, granting access to audiences and campaigns.",
    how: "Matches the 32-hex-key-usNN datacenter-suffixed format in request/response bodies.",
    evidence: "Mailchimp API key (…-us21) in body.",
  },
  "secret-postman-key": {
    describe:
      "A Postman API key (PMAK-…) is exposed, granting access to the account's collections and environments (often full of other secrets).",
    how: "Matches the PMAK- key format in request/response bodies, query params and headers.",
    evidence: "Postman key (PMAK-…) in body.",
  },
  "secret-doppler-token": {
    describe:
      "A Doppler token (dp.pt./dp.st.…) is exposed, granting access to a secrets manager — i.e. to many more secrets.",
    how: "Matches Doppler's dp.* token formats in request/response bodies, query params and headers.",
    evidence: "Doppler token (dp.pt.…) in body.",
  },
  "secret-vault-token": {
    describe:
      "A HashiCorp Vault token (hvs./s.…) is exposed, granting access to a secrets store — i.e. to many more secrets.",
    how: "Matches Vault's hvs./s. token formats in request/response bodies, query params and headers.",
    evidence: "Vault token (hvs.…) in body.",
  },
  "secret-databricks-token": {
    describe:
      "A Databricks personal access token (dapi…) is exposed, granting access to workspaces, notebooks and data.",
    how: "Matches the dapi token format in request/response bodies, query params and headers.",
    evidence: "Databricks token (dapi…) in body.",
  },
  "secret-telegram-bot-token": {
    describe:
      "A Telegram bot token is exposed, letting anyone control the bot and read its messages.",
    how: "Matches the <digits>:<35-char> bot-token format in request/response bodies.",
    evidence: "Telegram bot token in body.",
  },
  "secret-newrelic-key": {
    describe:
      "A New Relic API key (NRAK-/NRAA-…) is exposed, granting access to monitoring data and config.",
    how: "Matches New Relic's NR.. key formats in request/response bodies, query params and headers.",
    evidence: "New Relic key (NRAK-…) in body.",
  },
  "secret-dynatrace-token": {
    describe:
      "A Dynatrace token (dt0c01.…) is exposed, granting access to monitoring data and config.",
    how: "Matches the dt0c01. token format in request/response bodies, query params and headers.",
    evidence: "Dynatrace token (dt0c01.…) in body.",
  },
  "secret-planetscale-token": {
    describe:
      "A PlanetScale token (pscale_tkn_/pscale_pw_…) is exposed, granting database access.",
    how: "Matches PlanetScale's pscale_ token formats in request/response bodies, query params and headers.",
    evidence: "PlanetScale token (pscale_tkn_…) in body.",
  },
  "secret-grafana-token": {
    describe:
      "A Grafana service-account token (glsa_…) is exposed, granting access to dashboards and data sources.",
    how: "Matches the glsa_ token format in request/response bodies, query params and headers.",
    evidence: "Grafana token (glsa_…) in body.",
  },
  "secret-atlassian-token": {
    describe:
      "An Atlassian API token (ATATT…) is exposed, granting access to Jira/Confluence as the owner.",
    how: "Matches the ATATT token format in request/response bodies, query params and headers.",
    evidence: "Atlassian token (ATATT…) in body.",
  },
  "secret-private-key": {
    describe:
      "Private key material (PEM/OpenSSH) is exposed — a TLS, SSH or signing key that fully compromises whatever it protects.",
    how: "Detects PEM/OpenSSH BEGIN … PRIVATE KEY blocks in request/response bodies.",
    evidence: "-----BEGIN PRIVATE KEY----- block in body.",
  },
  "secret-db-connection-string": {
    describe:
      "A database connection string with inline credentials is exposed, handing over direct database access.",
    how: "Matches scheme://user:pass@host DSNs (postgres/mysql/mongodb/…) in request/response bodies.",
    evidence: "postgres://user:pass@host/db in body.",
  },
  "secret-basic-auth-url": {
    describe:
      "A URL embeds credentials in its userinfo (user:pass@host), leaking them wherever the URL is logged or shared.",
    how: "Matches the user:pass@ userinfo form in URLs in request/response bodies.",
    evidence: "https://user:pass@host/… in body.",
  },
  "secret-jwt-in-body": {
    describe:
      "A JSON Web Token appears in a body. Depending on contents it may be a bearer credential worth stealing or inspecting for weak signing.",
    how: "Matches the eyJ….….… three-segment JWT shape in request/response bodies.",
    evidence: "JWT (eyJ…) present in body.",
  },
  "secret-generic-api-key": {
    describe:
      "A generic api_key/token/secret assignment appears in a body — an unlabelled credential that still grants access somewhere.",
    how: "Matches key-like assignments (api_key=…, token:…) with high-entropy values in request/response bodies.",
    evidence: 'api_key="…" assignment in body.',
  },
  "secret-hardcoded-password": {
    describe:
      "A hardcoded password assignment appears in a body, a reusable credential often valid across environments.",
    how: "Matches password/passwd/pwd assignments with non-trivial values in request/response bodies.",
    evidence: 'password="…" assignment in body.',
  },
  "secret-env-app-key": {
    describe:
      "An application key (e.g. Laravel APP_KEY) is exposed; it signs/encrypts cookies and tokens, so leaking it enables forgery.",
    how: "Matches APP_KEY=base64:… assignments in request/response bodies.",
    evidence: "APP_KEY=base64:… in body.",
  },
  "secret-env-secret-line": {
    describe:
      "A .env-style SECRET/KEY/TOKEN assignment appears in a body, a strong sign that server configuration has leaked.",
    how: "Matches UPPER_SNAKE secret assignments (…_SECRET=, …_KEY=) in request/response bodies.",
    evidence: "APP_SECRET=… line in body.",
  },
  "secret-api-key-in-query": {
    describe:
      "An API key or secret is passed in the URL query string, leaking it into logs, history and Referer headers.",
    how: "Matches key/token/apikey query parameters carrying secret-shaped values.",
    evidence: "?api_key=… in the request URL.",
  },
  "known-secret-aspnet-viewstate": {
    describe:
      "ASP.NET ViewState is present. If signed/encrypted with a publicly-known machine key it can be forged — typically RCE via deserialization.",
    how: "Detects __VIEWSTATE/__VIEWSTATEGENERATOR in the response; points at the badsecrets aspnet_viewstate module to test the key offline.",
    evidence: "__VIEWSTATE field present in response.",
  },
  "known-secret-aspnet-resource": {
    describe:
      "ASP.NET WebResource/ScriptResource URLs are present; a known machine key lets their encrypted parameters be forged.",
    how: "Detects WebResource.axd/ScriptResource.axd with a d= token; points at the badsecrets aspnet_resource module.",
    evidence: "ScriptResource.axd?d=… in response.",
  },
  "known-secret-telerik-dialog": {
    describe:
      "Telerik UI dialog parameters are present; a known Telerik encryption/hash key enables file upload/RCE.",
    how: "Detects Telerik DialogHandler/dialogParametersEncrypted artifacts; points at the badsecrets telerik module.",
    evidence: "Telerik dialogParametersEncrypted present.",
  },
  "known-secret-jsf-viewstate": {
    describe:
      "A Java JSF ViewState is present; a known/weak crypto password enables deserialization attacks.",
    how: "Detects javax.faces.ViewState values with the JSF shape; points at the badsecrets jsf_viewstate module.",
    evidence: "javax.faces.ViewState present in response.",
  },
  "known-secret-shiro-rememberme": {
    describe:
      "An Apache Shiro rememberMe cookie is present; the default/known AES key enables a forged cookie — classic Shiro RCE.",
    how: "Detects the rememberMe cookie; points at the badsecrets shiro module to test the key.",
    evidence: "rememberMe cookie present.",
  },
  "known-secret-ltpa": {
    describe:
      "An IBM WebSphere LTPA token is present; a known LTPA key allows forging authentication tokens.",
    how: "Detects the LtpaToken/LtpaToken2 cookie; points at the badsecrets ltpa module.",
    evidence: "LtpaToken2 cookie present.",
  },
  "known-secret-peoplesoft-pstoken": {
    describe:
      "A PeopleSoft PS_TOKEN is present; a known key enables forged authentication.",
    how: "Detects the PS_TOKEN cookie; points at the badsecrets peoplesoft module.",
    evidence: "PS_TOKEN cookie present.",
  },
  "known-secret-nextauth": {
    describe:
      "A NextAuth/Auth.js session cookie is present; a known/weak session secret enables forged sessions.",
    how: "Detects next-auth.session-token / authjs cookies; points at the badsecrets nextauth module.",
    evidence: "next-auth.session-token cookie present.",
  },
  "known-secret-flask-cookie": {
    describe:
      "A Flask signed session cookie is present; a known/weak secret lets the session be forged.",
    how: "Detects the Flask session cookie shape; points at the badsecrets flask module.",
    evidence: "Flask session cookie present.",
  },
  "known-secret-django-cookie": {
    describe:
      "A Django signed cookie is present; a known SECRET_KEY lets it be forged (and can enable pickle RCE).",
    how: "Detects the Django sessionid/signed-cookie shape; points at the badsecrets django module.",
    evidence: "Django signed cookie present.",
  },
  "known-secret-laravel-cookie": {
    describe:
      "A Laravel encrypted cookie is present; a known APP_KEY decrypts/forges it and can enable RCE.",
    how: "Detects the laravel_session/XSRF payload shape; points at the badsecrets laravel module.",
    evidence: "laravel_session cookie present.",
  },
  "known-secret-express-cookie": {
    describe:
      "An Express signed cookie is present; a known session secret lets it be forged.",
    how: "Detects the connect.sid/s: signed-cookie shape; points at the badsecrets express module.",
    evidence: "connect.sid cookie present.",
  },
  "known-secret-rails-cookie": {
    describe:
      "A Rails/Rack signed cookie is present; a known secret_key_base lets it be forged (and can enable deserialization RCE).",
    how: "Detects the _session_id/Rack cookie shape; points at the badsecrets rails module.",
    evidence: "Rails signed session cookie present.",
  },
  "known-secret-yii2-cookie": {
    describe:
      "A Yii2 signed cookie is present; a known cookieValidationKey lets it be forged.",
    how: "Detects the Yii2 cookie HMAC shape; points at the matching badsecrets module.",
    evidence: "Yii2 signed cookie present.",
  },
  "known-secret-symfony-fragment": {
    describe:
      "A Symfony _fragment signed URL is present; a known APP_SECRET lets fragment URLs be forged (SSRF/RCE surface).",
    how: "Detects _fragment URLs with a _hash; points at the badsecrets symfony module.",
    evidence: "/_fragment?…&_hash=… URL present.",
  },
  "known-secret-globalprotect": {
    describe:
      "A Palo Alto GlobalProtect artifact is present; a known master key enables cookie/config forgery.",
    how: "Detects GlobalProtect portal cookies/markers; points at the badsecrets peoplesoft/globalprotect tooling.",
    evidence: "GlobalProtect portal cookie present.",
  },
  "jwt-signing-secret-recovered": {
    describe:
      "A JWT is HMAC-signed with a weak or publicly-known secret. Once recovered, anyone can forge valid tokens for any user or role — a full auth bypass.",
    how: "Every JWT in the Authorization header, cookies or bodies is cracked offline: recompute the HMAC over header.payload against ~190 bundled weak/default secrets. A match recovers the key.",
    evidence:
      "HS256 JWT verifies under a bundled weak/default secret — the key is recoverable offline.",
    secret: "your-256-bit-secret",
    forged:
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIn0.3Qx1v7Jp0mE-forged-signature",
  },

  // ─── Auth & tokens: JWT ─────────────────────────────────────────────────
  "jwt-alg-none": {
    describe:
      "A JWT uses alg:none or is unsigned. If the server honours it, tokens can be forged with no key at all.",
    how: "Decodes the JWT header and flags alg:none or a missing/empty signature segment.",
    evidence: "JWT header sets alg:none.",
  },
  "jwt-alg-confusion": {
    describe:
      "A JWT uses an HMAC alg while the app also exposes an asymmetric public key — the setup for an RS→HS key-confusion forgery.",
    how: "Flags an HS* token seen alongside a jwk/jku/x5u or published public key.",
    evidence:
      "HS256 JWT seen while the app also publishes an RSA public key (`jwk`) — RS→HS confusion surface.",
  },
  "jwt-missing-exp": {
    describe:
      "A JWT carries no exp claim, so it never expires — a stolen token is valid forever.",
    how: "Decodes the payload and flags a missing exp claim.",
    evidence: "JWT payload has no `exp` claim (token never expires).",
  },
  "jwt-expired": {
    describe:
      "An expired JWT is still being presented on an authenticated request — a tell that expiry may not be enforced server-side.",
    how: "Decodes exp and compares it to the request time.",
    evidence:
      "Expired JWT (`exp` in the past) presented on an authenticated request.",
  },
  "jwt-excessive-lifetime": {
    describe:
      "A JWT's lifetime (exp−iat) is excessively long, widening the window for a stolen token to be abused.",
    how: "Decodes iat/exp and flags a span beyond a safe threshold.",
    evidence:
      "JWT lifetime `exp`−`iat` spans ~180 days — far beyond a safe window.",
  },
  "jwt-missing-iat-nbf": {
    describe:
      "A JWT has neither iat nor nbf, weakening replay/clock-skew handling.",
    how: "Decodes the payload and flags both iat and nbf absent.",
    evidence: "JWT payload has neither `iat` nor `nbf`.",
  },
  "jwt-sensitive-claims": {
    describe:
      "A JWT payload carries sensitive data (email, roles, internal ids). JWT payloads are only base64, not encrypted — anyone can read them.",
    how: "Decodes the payload and flags sensitive-looking claim names/values.",
    evidence:
      "JWT payload carries sensitive claims (`email`, `role`) — readable, only base64.",
  },
  "jwt-kid-present": {
    describe:
      "A JWT header carries a kid, which some implementations use unsafely (SQLi/path traversal into key lookup) — an injection surface.",
    how: "Decodes the header and reports a present kid as attack surface.",
    evidence: "JWT header sets `kid` (key-lookup injection surface).",
  },
  "jwt-jku-x5u-present": {
    describe:
      "A JWT header references a jku/x5u key URL. If the server fetches it, an attacker can host their own key (SSRF + signature bypass).",
    how: "Decodes the header and reports a jku/x5u URL as attack surface.",
    evidence:
      "JWT header references a `jku` key URL (SSRF / key-injection surface).",
  },
  "jwt-jwk-embedded": {
    describe:
      "A JWT header embeds a jwk. Servers that trust an embedded key accept attacker-self-signed tokens.",
    how: "Decodes the header and reports an embedded jwk as attack surface.",
    evidence:
      "JWT header embeds a `jwk` public key (self-signed-token surface).",
  },
  "jwt-in-url": {
    describe:
      "A JWT appears in the URL, leaking a bearer credential into logs, history and Referer.",
    how: "Matches the JWT shape in the request URL/query.",
    evidence: "JWT present in the request URL/query (`?token=eyJ…`).",
  },

  // ─── Auth & tokens: OAuth / OIDC ────────────────────────────────────────
  "oauth-token-in-fragment": {
    describe:
      "An OAuth token is returned in the URL fragment (implicit flow), exposing it to scripts and history.",
    how: "Detects access_token/id_token in the URL fragment.",
    evidence: "`access_token=…` returned in the URL fragment (implicit flow).",
  },
  "oauth-implicit-flow": {
    describe:
      "The deprecated OAuth implicit flow is in use (response_type=token/id_token), which returns tokens in the URL.",
    how: "Detects response_type=token/id_token on the authorize request.",
    evidence: "Authorize request uses `response_type=token` (implicit flow).",
  },
  "oauth-missing-state": {
    describe:
      "An OAuth authorize request omits state, removing CSRF protection on the callback.",
    how: "Inspects the authorize request for a missing state parameter.",
    evidence:
      "Authorize request omits the `state` parameter (no CSRF binding).",
  },
  "oauth-missing-pkce": {
    describe:
      "An OAuth authorization-code request omits PKCE, leaving code interception exploitable on public clients.",
    how: "Inspects the authorize request for a missing code_challenge.",
    evidence:
      "Authorization-code request has no `code_challenge` (PKCE absent).",
  },
  "oauth-pkce-plain": {
    describe:
      "PKCE uses code_challenge_method=plain, which provides little protection over no PKCE.",
    how: "Inspects the authorize request for code_challenge_method=plain.",
    evidence: "PKCE uses `code_challenge_method=plain`.",
  },
  "oauth-client-secret-exposed": {
    describe:
      "An OAuth client_secret appears in the front channel (browser-visible), where it must never be.",
    how: "Detects a client_secret parameter in a browser-facing request/response.",
    evidence: "`client_secret=…` present in a browser-facing request.",
  },
  "oauth-redirect-uri-open": {
    describe:
      "A suspicious OAuth redirect_uri (wildcard, userinfo, open host) suggests the client allows token redirection to attacker-controlled destinations.",
    how: "Parses redirect_uri and flags risky/overly-broad values.",
    evidence: "`redirect_uri` uses a wildcard/overly-broad host.",
  },
  "oauth-token-in-query": {
    describe:
      "An OAuth token or code is in the query string, leaking it to logs and Referer.",
    how: "Detects access_token/code in the URL query.",
    evidence: "`access_token`/`code` present in the URL query string.",
  },
  "oauth-idtoken-weak": {
    describe:
      "An OIDC id_token is unsigned (alg:none), so identity claims can be forged.",
    how: "Decodes the id_token header and flags alg:none.",
    evidence: "OIDC `id_token` header declares `alg: none` (unsigned).",
  },
  "oauth-missing-nonce": {
    describe:
      "An OIDC implicit/hybrid request omits nonce, enabling id_token replay.",
    how: "Inspects the authorize request for a missing nonce with an id_token response type.",
    evidence: "Implicit/hybrid authorize request omits `nonce`.",
  },
  "oauth-verbose-error": {
    describe:
      "A verbose OAuth error_description leaks server/config detail useful to an attacker.",
    how: "Reads error_description from the OAuth error response.",
    evidence: "OAuth `error_description` leaks server/config detail.",
  },

  // ─── Auth & tokens: SAML ────────────────────────────────────────────────
  "saml-response-unsigned": {
    describe:
      "A SAML Response/Assertion has no signature, so assertions can be forged — a full authentication bypass.",
    how: "Parses the SAML message and flags an absent ds:Signature.",
    evidence: "SAML Response/Assertion has no `ds:Signature` element.",
  },
  "saml-assertion-window": {
    describe:
      "A SAML assertion's validity window is expired or absent, a sign the window is not enforced (replay risk).",
    how: "Reads NotBefore/NotOnOrAfter from the assertion.",
    evidence: "SAML assertion `NotOnOrAfter` is absent/expired.",
  },
  "saml-cleartext": {
    describe:
      "A SAML message traverses cleartext HTTP, exposing assertions to interception.",
    how: "Flags SAML request/response content on an http:// exchange.",
    evidence: "SAML message carried over plain `http://`.",
  },
  "saml-sensitive-attributes": {
    describe:
      "A SAML assertion carries sensitive attributes (SSN, roles, internal ids) visible to the browser.",
    how: "Parses assertion attributes and flags sensitive names/values.",
    evidence:
      "SAML assertion carries sensitive attributes (role, employee id).",
  },
  "saml-weak-sig-alg": {
    describe:
      "A SAML signature uses a weak algorithm (SHA-1), which is collision-prone and deprecated for signatures.",
    how: "Reads the SignatureMethod algorithm from the SAML message.",
    evidence: "SAML `SignatureMethod` is SHA-1 (`rsa-sha1`).",
  },
  "saml-xsw-surface": {
    describe:
      "A SAML message shows XML-signature-wrapping / comment-injection surface, where added/moved nodes can bypass signature validation.",
    how: "Flags assertion structures prone to XSW (comments in NameID, multiple assertions).",
    evidence:
      "SAML message shows XML-signature-wrapping surface (multiple assertions / NameID comment).",
  },

  // ─── Auth & tokens: credentials transport ───────────────────────────────
  "auth-password-over-http": {
    describe:
      "A password is submitted over plain HTTP, exposing it to any network observer.",
    how: "Detects a password field in an http:// request body.",
    evidence: "Password field submitted over plain `http://`.",
  },
  "auth-basic-over-http": {
    describe:
      "HTTP Basic/Digest auth is used over plain HTTP, sending credentials in near-cleartext.",
    how: "Detects an Authorization: Basic/Digest header on an http:// request.",
    evidence: "`Authorization: Basic …` sent over plain `http://`.",
  },
  "auth-bearer-over-http": {
    describe:
      "A bearer token is sent over plain HTTP, exposing the credential to interception.",
    how: "Detects Authorization: Bearer on an http:// request.",
    evidence: "`Authorization: Bearer …` sent over plain `http://`.",
  },
  "auth-credentials-in-url": {
    describe:
      "Credentials appear in the URL query string, leaking them to logs, history and Referer.",
    how: "Matches password/token-like query parameters in the request URL.",
    evidence: "Credential-like parameter (`?password=…`) in the request URL.",
  },
  "auth-form-scheme-mismatch": {
    describe:
      "A login form's action downgrades scheme (page HTTPS, action HTTP), so credentials post in cleartext.",
    how: "Compares the form action scheme to the page scheme.",
    evidence: "HTTPS login page posts to an `http://` form action.",
  },
  "auth-password-autocomplete": {
    describe:
      "A password field allows autocomplete, risking credential retention on shared machines (low severity).",
    how: "Inspects password inputs for a non-off autocomplete attribute.",
    evidence: "Password input without `autocomplete=off`.",
  },
  "auth-password-in-get": {
    describe:
      "A password is submitted via GET, placing it in the URL (logs, history, Referer).",
    how: "Detects a password parameter in a GET query.",
    evidence: "Password submitted via GET (`?password=…`).",
  },
  "auth-password-reflected": {
    describe:
      "A submitted password is reflected back in the response, risking exposure and indicating poor handling.",
    how: "Correlates the submitted password value with the response body.",
    evidence: "Submitted password value reflected in the response body.",
  },
  "auth-userinfo-in-url": {
    describe:
      "A URL carries userinfo credentials (user:pass@host), leaking them wherever the URL goes.",
    how: "Matches the user:pass@ userinfo form in request URLs.",
    evidence: "URL carries `user:pass@host` userinfo credentials.",
  },
  "auth-basic-auth-over-tls": {
    describe:
      "HTTP Basic auth is in use even over TLS — reusable base64 credentials sent on every request (hardening note).",
    how: "Detects Authorization: Basic on an https:// request.",
    evidence:
      "`Authorization: Basic …` in use over HTTPS (reusable base64 credentials).",
  },

  // ─── Cookies & sessions ─────────────────────────────────────────────────
  "cookie-session-no-httponly": {
    describe:
      "A session cookie lacks HttpOnly, so JavaScript can read it — any XSS becomes session theft.",
    how: "Inspects Set-Cookie for a session-named cookie without HttpOnly.",
    evidence:
      "Session cookie `JSESSIONID` set without HttpOnly (readable from JavaScript).",
  },
  "cookie-session-no-secure": {
    describe:
      "A session cookie lacks Secure over HTTPS, so it can leak over an http:// request.",
    how: "Inspects Set-Cookie on HTTPS for a session cookie without Secure.",
    evidence: "`Set-Cookie: session=…` on HTTPS without `Secure`.",
  },
  "cookie-no-samesite": {
    describe:
      "A session cookie has no SameSite attribute, widening CSRF exposure (browser defaults vary).",
    how: "Inspects Set-Cookie for a session cookie with no SameSite.",
    evidence: "`Set-Cookie: session=…` with no `SameSite` attribute.",
  },
  "cookie-samesite-none-insecure": {
    describe:
      "A cookie sets SameSite=None without Secure, which browsers reject and which weakens CSRF defence.",
    how: "Inspects Set-Cookie for SameSite=None missing Secure.",
    evidence: "`Set-Cookie: …; SameSite=None` missing `Secure`.",
  },
  "cookie-samesite-invalid": {
    describe:
      "A cookie has an invalid SameSite value, so the browser falls back to defaults unpredictably.",
    how: "Inspects Set-Cookie for a SameSite value outside Strict/Lax/None.",
    evidence: "`Set-Cookie: …; SameSite=Strictt` — invalid value.",
  },
  "cookie-prefix-misuse": {
    describe:
      "A __Host-/__Secure- prefixed cookie violates the prefix's requirements, voiding its guarantees.",
    how: "Checks prefixed cookies for the required Secure/Path/Domain constraints.",
    evidence:
      "`__Host-` cookie set with a `Domain` / no `Secure` (prefix rules violated).",
  },
  "cookie-broad-scope": {
    describe:
      "A session cookie is scoped to a parent domain, so every sibling subdomain can read it.",
    how: "Inspects Set-Cookie Domain against the response host.",
    evidence: "`Set-Cookie: …; Domain=.example.com` (parent-domain scope).",
  },
  "cookie-session-id-in-url": {
    describe:
      "A session id appears in the URL, leaking it to logs, history and Referer.",
    how: "Matches session-id-shaped values in the request URL.",
    evidence: "Session-id-shaped value present in the request URL.",
  },
  "cookie-session-id-in-referer": {
    describe: "A session id leaks in the Referer header to another origin.",
    how: "Matches a session id inside an outgoing Referer value.",
    evidence: "Session id leaked in an outgoing `Referer` header.",
  },
  "cookie-persistent-session": {
    describe:
      "A session cookie is persistent/long-lived (Max-Age/Expires far out), extending the theft window.",
    how: "Inspects Set-Cookie Expires/Max-Age on a session cookie.",
    evidence: "Session cookie with `Max-Age=31536000` (persistent).",
  },
  "cookie-reflected-input": {
    describe:
      "A cookie value is reflected from request input, a cookie-injection/fixation surface.",
    how: "Correlates request input with a Set-Cookie value.",
    evidence: "Request input reflected into a `Set-Cookie` value.",
  },
  "cookie-password-value": {
    describe:
      "A submitted password is stored in a cookie, persisting a credential client-side.",
    how: "Correlates the submitted password with a Set-Cookie value.",
    evidence: "Submitted password value stored in a `Set-Cookie`.",
  },
  "cookie-bigip-internal-ip": {
    describe:
      "An F5 BIG-IP persistence cookie encodes a backend IP:port, disclosing internal topology.",
    how: "Decodes the BIGipServer… cookie's encoded address.",
    evidence: "`BIGipServer…` cookie decodes to an internal `10.x.x.x:port`.",
  },
  "cookie-session-fixation": {
    describe:
      "A session id is not rotated across an auth boundary — a session-fixation tell.",
    how: "Fires when the response re-sets a session cookie to the exact value the client already presented (no rotation) — a single-exchange fixation tell.",
    evidence:
      "Response re-sets the session cookie to the value the client already sent (no rotation).",
  },
  "cookie-predictable-session-id": {
    describe:
      "A session id looks low-entropy/predictable, risking guess/brute-force of other sessions.",
    how: "Flags a session cookie whose value is purely numeric or very short (≤8 chars) — guessable. Full entropy/sequence analysis would need many samples.",
    evidence: "Session cookie value is purely numeric/short (`sid=1024`).",
  },
  "cookie-cross-site-sent": {
    describe:
      "A session cookie is sent on a cross-site request, indicating weak SameSite in practice (CSRF exposure).",
    how: "Fires when a request carrying a session cookie also sends Sec-Fetch-Site: cross-site.",
    evidence:
      "Session cookie sent on a request with `Sec-Fetch-Site: cross-site`.",
  },

  // ─── Transport & TLS ────────────────────────────────────────────────────
  "hsts-missing": {
    describe:
      "An HTTPS response has no HSTS header, so browsers may still try HTTP and be downgraded/MITM'd.",
    how: "Checks HTTPS responses for a missing Strict-Transport-Security header.",
    evidence: "HTTPS response with no `Strict-Transport-Security` header.",
  },
  "hsts-weak": {
    describe:
      "HSTS is present but weak (short max-age, no includeSubDomains), reducing its protection.",
    how: "Parses Strict-Transport-Security for a low max-age or missing directives.",
    evidence:
      "`Strict-Transport-Security: max-age=300` (short, no `includeSubDomains`).",
  },
  "hsts-over-http": {
    describe:
      "HSTS is sent over plain HTTP, where browsers ignore it — it has no effect there.",
    how: "Flags a Strict-Transport-Security header on an http:// response.",
    evidence:
      "`Strict-Transport-Security` sent on an `http://` response (ignored).",
  },
  "transport-cleartext": {
    describe:
      "A resource is served over cleartext HTTP, exposing it to interception and tampering.",
    how: "Flags http:// responses.",
    evidence: "Resource served over plain `http://`.",
  },
  "transport-mixed-content": {
    describe:
      "An HTTPS page loads sub-resources over HTTP, which can be intercepted/altered and break the security guarantee.",
    how: "Scans HTTPS HTML for http:// script/style/img/frame references.",
    evidence: "HTTPS page loads an `http://…/app.js` sub-resource.",
  },
  "transport-form-action-http": {
    describe:
      "An HTTPS page has a form posting to http://, so submitted data goes in cleartext.",
    how: "Parses form actions on an HTTPS page for http:// targets.",
    evidence: "HTTPS page form posts to `http://…`.",
  },
  "transport-form-action-cross-origin": {
    describe:
      "A form posts to a different origin, worth confirming it is intended (data exfiltration surface).",
    how: "Compares form action origin to the page origin.",
    evidence: "Form posts to a different origin (`https://other.example`).",
  },
  "transport-insecure-websocket": {
    describe:
      "An insecure ws:// WebSocket is referenced from an HTTPS page, exposing that channel to interception.",
    how: "Scans page content for ws:// WebSocket URLs.",
    evidence: "HTTPS page references a `ws://` WebSocket URL.",
  },

  // ─── Security headers ───────────────────────────────────────────────────
  "csp-missing": {
    describe:
      "No Content-Security-Policy is set, so there is no in-browser mitigation against XSS/injection.",
    how: "Checks HTML responses for a missing Content-Security-Policy header.",
    evidence: "HTML response with no `Content-Security-Policy` header.",
  },
  "csp-report-only-only": {
    describe:
      "CSP is report-only and not enforced, so violations are logged but nothing is blocked.",
    how: "Finds only Content-Security-Policy-Report-Only, no enforcing header.",
    evidence:
      "Only `Content-Security-Policy-Report-Only` present (nothing enforced).",
  },
  "csp-unsafe-inline": {
    describe:
      "CSP allows 'unsafe-inline' scripts, which largely defeats CSP's XSS protection.",
    how: "Parses script-src/default-src for 'unsafe-inline'.",
    evidence: "CSP `script-src` includes `'unsafe-inline'`.",
  },
  "csp-unsafe-eval": {
    describe:
      "CSP allows 'unsafe-eval', permitting string-to-code execution that aids XSS.",
    how: "Parses script-src/default-src for 'unsafe-eval'.",
    evidence: "CSP `script-src` includes `'unsafe-eval'`.",
  },
  "hdr-csp-meta-only": {
    describe:
      "CSP is delivered only via a <meta> tag, which cannot use report-uri/frame-ancestors and is weaker than a header.",
    how: "Finds a CSP <meta http-equiv> with no CSP response header.",
    evidence: "CSP delivered only via `<meta http-equiv>` (no header).",
  },
  "hdr-csp-missing-form-action": {
    describe:
      "CSP omits form-action, so the policy does not restrict where forms can submit.",
    how: "Parses CSP for a missing form-action directive.",
    evidence: "CSP has no `form-action` directive.",
  },
  "hdr-csp-missing-trusted-types": {
    describe:
      "CSP omits Trusted Types, missing a strong defence against DOM XSS sinks (hardening).",
    how: "Parses CSP for a missing require-trusted-types-for directive.",
    evidence: "CSP has no `require-trusted-types-for 'script'`.",
  },
  "clickjacking-missing": {
    describe:
      "No clickjacking protection (X-Frame-Options or CSP frame-ancestors), so the page can be framed for UI-redress attacks.",
    how: "Checks for both X-Frame-Options and CSP frame-ancestors being absent.",
    evidence: "Neither `X-Frame-Options` nor CSP `frame-ancestors` present.",
  },
  "xfo-weak": {
    describe:
      "X-Frame-Options is weak or invalid (e.g. ALLOW-FROM, malformed), so framing protection may not apply.",
    how: "Parses X-Frame-Options for invalid/deprecated values.",
    evidence: "`X-Frame-Options: ALLOW-FROM …` (deprecated/ineffective).",
  },
  "xcto-missing": {
    describe:
      "X-Content-Type-Options: nosniff is missing, so browsers may MIME-sniff responses into executable types.",
    how: "Checks responses for a missing/!=nosniff X-Content-Type-Options.",
    evidence: "No `X-Content-Type-Options: nosniff` on the response.",
  },
  "content-type-missing": {
    describe:
      "A response has no Content-Type, leaving interpretation to MIME sniffing.",
    how: "Flags responses with a body but no Content-Type.",
    evidence: "Response has a body but no `Content-Type`.",
  },
  "content-type-mismatch": {
    describe:
      "The Content-Type does not match the body, which can be sniffed into a dangerous type.",
    how: "Compares declared Content-Type against the sniffed body shape.",
    evidence: "`Content-Type: text/plain` on a body that sniffs as HTML.",
  },
  "content-type-html-no-charset": {
    describe:
      "An HTML response declares no charset, enabling charset-sniffing XSS in some browsers.",
    how: "Checks text/html responses for a missing charset.",
    evidence: "`Content-Type: text/html` with no `charset`.",
  },
  "referrer-policy-missing": {
    describe:
      "Referrer-Policy is missing or weak, so full URLs (with any secrets in them) may leak via Referer.",
    how: "Checks for an absent/permissive Referrer-Policy header.",
    evidence: "No (or permissive) `Referrer-Policy` header.",
  },
  "permissions-policy-missing": {
    describe:
      "Permissions-Policy is missing, so powerful features (camera, geolocation…) are not restricted (hardening).",
    how: "Checks for an absent Permissions-Policy header.",
    evidence: "No `Permissions-Policy` header.",
  },
  "hdr-permissions-policy-wildcard": {
    describe:
      "Permissions-Policy grants a sensitive feature to '*', allowing any embedded origin to use it.",
    how: "Parses Permissions-Policy for sensitive features allowlisted to *.",
    evidence: "`Permissions-Policy: geolocation=*` (any embedded origin).",
  },
  "hdr-cross-origin-isolation-missing": {
    describe:
      "COOP/COEP/CORP are absent, leaving the page without cross-origin isolation (Spectre-class hardening).",
    how: "Checks for missing Cross-Origin-Opener/Embedder/Resource-Policy headers.",
    evidence:
      "No `Cross-Origin-Opener-Policy` / `Embedder-Policy` / `Resource-Policy`.",
  },
  "hdr-timing-allow-origin-wildcard": {
    describe:
      "Timing-Allow-Origin: * exposes detailed resource-timing to any origin (minor info leak).",
    how: "Flags a wildcard Timing-Allow-Origin header.",
    evidence: "`Timing-Allow-Origin: *`.",
  },
  "hdr-server-timing-leak": {
    describe:
      "Server-Timing exposes backend timings/names that leak internal structure (minor info leak).",
    how: "Reads Server-Timing entries that disclose backend detail.",
    evidence: "`Server-Timing` exposes backend names/durations.",
  },
  "hdr-obsolete-security-header": {
    describe:
      "Obsolete/edge hardening headers are present (e.g. legacy Pragma/Expect-CT), signalling dated config.",
    how: "Flags deprecated security headers in the response.",
    evidence: "Obsolete `Expect-CT` / `X-XSS-Protection` header present.",
  },
  "hdr-clear-site-data-logout": {
    describe:
      "A logout response omits Clear-Site-Data, so cached credentials/storage may persist after logout (hardening).",
    how: "Checks logout-shaped responses for a missing Clear-Site-Data header.",
    evidence: "Logout response with no `Clear-Site-Data` header.",
  },

  // ─── CORS & caching ─────────────────────────────────────────────────────
  "cors-acao-reflects-origin": {
    describe:
      "CORS reflects the request Origin, trusting any site — combined with credentials this exposes user data cross-origin.",
    how: "Compares Access-Control-Allow-Origin to the request Origin.",
    evidence: "`Access-Control-Allow-Origin` echoes the request `Origin`.",
  },
  "cors-acao-wildcard": {
    describe:
      "CORS allows any origin (ACAO: *). Harmless for public data, risky if the endpoint returns anything sensitive.",
    how: "Flags Access-Control-Allow-Origin: *.",
    evidence: "`Access-Control-Allow-Origin: *`.",
  },
  "cors-acao-null": {
    describe:
      "CORS allows the null origin, which sandboxed iframes and some attacks can present.",
    how: "Flags Access-Control-Allow-Origin: null.",
    evidence: "`Access-Control-Allow-Origin: null`.",
  },
  "cors-credentials-reflected-origin": {
    describe:
      "CORS allows credentials with a reflected/null origin — the high-impact misconfiguration that leaks authenticated data cross-origin.",
    how: "Finds Access-Control-Allow-Credentials:true with a reflected/null ACAO.",
    evidence:
      "`Access-Control-Allow-Credentials: true` with a reflected `Origin`.",
  },
  "cors-subdomain-trust": {
    describe:
      "CORS reflects a sibling-subdomain origin; one XSS/takeover on any subdomain then reaches this endpoint.",
    how: "Matches a reflected ACAO against the response's parent domain.",
    evidence: "Reflected `Access-Control-Allow-Origin` of a sibling subdomain.",
  },
  "cors-insecure-origin-trusted": {
    describe:
      "An https resource trusts an http:// origin via CORS, so a MITM on that origin can read responses.",
    how: "Flags an http:// value in ACAO on an https resource.",
    evidence: "HTTPS resource reflects an `http://` origin in ACAO.",
  },
  "cors-permissive-methods-headers": {
    describe:
      "CORS allows over-permissive methods/headers, broadening what a trusted origin can do.",
    how: "Parses Access-Control-Allow-Methods/Headers for wildcards or risky verbs.",
    evidence: "`Access-Control-Allow-Methods: *` / broad allowed headers.",
  },
  "cors-crossdomain-policy-wildcard": {
    describe:
      "A wildcard Flash/Silverlight cross-domain policy is served, allowing any origin legacy cross-domain access.",
    how: "Parses crossdomain.xml/clientaccesspolicy.xml for allow-from *.",
    evidence: '`crossdomain.xml` with `allow-access-from domain="*"`.',
  },
  "cors-reflected-no-vary": {
    describe:
      "A reflected CORS origin is served without Vary: Origin, enabling cache poisoning of the ACAO across users.",
    how: "Finds a reflected ACAO with no Vary: Origin.",
    evidence: "Reflected ACAO with no `Vary: Origin`.",
  },
  "cors-private-network": {
    describe:
      "CORS permits Private Network Access, letting public sites reach this private/internal resource.",
    how: "Flags Access-Control-Allow-Private-Network: true.",
    evidence: "`Access-Control-Allow-Private-Network: true`.",
  },
  "cache-sensitive-cacheable": {
    describe:
      "An authenticated/sensitive response is cacheable, risking exposure via shared caches.",
    how: "Checks Cache-Control/Pragma on responses that appear authenticated.",
    evidence: "Authenticated response with `Cache-Control: public`.",
  },
  "cache-deception-shape": {
    describe:
      "The URL shape enables web cache deception (e.g. /account/x.css), where a cache may store a victim's private page.",
    how: "Flags static-looking suffixes on dynamic, authenticated paths.",
    evidence:
      "Authenticated path with a static suffix (`/account/profile.css`).",
  },
  "cache-varying-param-no-vary": {
    describe:
      "A query-varying response is cacheable without a matching Vary, a cache-poisoning/keying risk.",
    how: "Correlates query-dependent content with missing Vary.",
    evidence: "Query-dependent content cacheable with no matching `Vary`.",
  },

  // ─── Info disclosure ────────────────────────────────────────────────────
  "disclosure-server-version-banner": {
    describe:
      "A response header names the server software and exact version, handing an attacker the precise product/version to match against CVEs.",
    how: "Reads Server/X-Powered-By/X-AspNet(Mvc)-Version and reports any carrying a version.",
    evidence: "Server: Apache/2.4.49 discloses product/version.",
  },
  "disclosure-diagnostic-headers": {
    describe:
      "Verbose/internal diagnostic headers leak backend detail (hostnames, versions, debug flags).",
    how: "Flags X-Debug/X-Powered/internal diagnostic response headers.",
    evidence: "`X-Powered-By` / `X-Debug` diagnostic header present.",
  },
  "disclosure-internal-ip": {
    describe:
      "A private/internal IP is disclosed, revealing internal topology useful for pivoting.",
    how: "Matches RFC1918/loopback addresses in headers and body.",
    evidence: "Private IP (`10.0.0.5`) disclosed in a header/body.",
  },
  "disclosure-internal-hostname": {
    describe:
      "An internal hostname is disclosed, revealing naming and topology of the backend.",
    how: "Matches internal/host-style names in headers and body.",
    evidence: "Internal hostname (`web01.internal.local`) disclosed.",
  },
  "disclosure-filesystem-path": {
    describe:
      "An absolute filesystem path is disclosed, revealing OS, app layout and usernames.",
    how: "Matches /var/www, C:\\…, /home/<user> style paths in responses.",
    evidence: "Filesystem path (`/var/www/app`) disclosed in the response.",
  },
  "disclosure-stack-trace": {
    describe:
      "A stack trace / framework debug page is exposed, leaking code paths, versions and sometimes secrets.",
    how: "Matches framework stack-trace/debug signatures in the body.",
    evidence: "Framework stack trace / debug page in the response body.",
  },
  "disclosure-verbose-error": {
    describe:
      "A verbose application error message leaks internal detail useful for exploitation.",
    how: "Matches verbose error/exception patterns in the body.",
    evidence: "Verbose application error message in the body.",
  },
  "disclosure-directory-listing": {
    describe:
      "A directory listing is exposed, revealing files not meant to be enumerable.",
    how: "Matches autoindex 'Index of /' listing markup.",
    evidence: "`Index of /` autoindex listing in the response.",
  },
  "disclosure-source-code": {
    describe:
      "Application source code is disclosed (unparsed script), exposing logic and often credentials.",
    how: "Detects raw server-side source (<?php, servlet code) in the response.",
    evidence: "Raw server-side source (`<?php …`) in the response.",
  },
  "disclosure-comment-sensitive": {
    describe:
      "An HTML/JS comment contains sensitive info (credentials, endpoints, TODO security notes).",
    how: "Scans comments for secret/sensitive keywords.",
    evidence:
      "HTML comment contains a sensitive keyword (`<!-- password: … -->`).",
  },
  "disclosure-comment-inventory": {
    describe:
      "HTML comments reveal internal paths, tooling or developer notes (informational inventory).",
    how: "Collects notable HTML comments from the response.",
    evidence: "HTML comments reveal internal paths / developer notes.",
  },
  "disclosure-hash": {
    describe:
      "A hash value is disclosed that may be a password/token digest worth cracking.",
    how: "Matches MD5/SHA-style hex digests in the response.",
    evidence: "Hash-shaped digest (32-hex) disclosed in the response.",
  },
  "disclosure-unix-timestamp": {
    describe:
      "A Unix timestamp is disclosed, occasionally aiding token/session prediction (informational).",
    how: "Matches 10/13-digit epoch values in the response.",
    evidence: "Unix epoch value (`1700000000`) disclosed in the response.",
  },
  "disclosure-image-exif": {
    describe:
      "A served image retains EXIF/geo metadata, leaking device and location details.",
    how: "Greps the image bytes for textual EXIF/XMP GPS markers (e.g. in SVG/XMP); binary JPEG EXIF is not parsed offline.",
    evidence: "Served image/XMP contains a textual GPS marker.",
  },
  "disclosure-spoofable-client-ip": {
    describe:
      "A spoofable client-IP header is reflected/trusted, enabling IP-based access-control bypass.",
    how: "Detects an X-Forwarded-For/Client-IP header value reflected back in the response body.",
    evidence: "`X-Forwarded-For` value reflected back in the body.",
  },
  "disclosure-wsdl": {
    describe:
      "A WSDL/SOAP description is exposed, mapping the full service contract for attackers.",
    how: "Detects WSDL/?wsdl service descriptions.",
    evidence: "WSDL service description (`?wsdl`) exposed.",
  },
  "disclosure-aspnet-viewstate": {
    describe:
      "An unencrypted ASP.NET ViewState is exposed, revealing server-side state (and enabling tampering if unsigned).",
    how: "Detects an unencrypted __VIEWSTATE payload.",
    evidence: "Unencrypted `__VIEWSTATE` payload in the response.",
  },

  // ─── Info disclosure: PII ───────────────────────────────────────────────
  "pii-credit-card": {
    describe:
      "A credit-card number (PAN) is exposed, a serious PCI-DSS and privacy issue.",
    how: "Matches card-number patterns and validates with the Luhn checksum.",
    evidence: "Luhn-valid card number (…`4242`) in a response/parameter.",
  },
  "pii-pan-cvv": {
    describe:
      "A card PAN and CVV appear together — directly usable card data and a severe PCI violation.",
    how: "Finds a Luhn-valid PAN co-located with a CVV-shaped value.",
    evidence: "Luhn-valid PAN (…`4242`) co-located with a CVV-shaped value.",
  },
  "pii-magstripe": {
    describe:
      "Magnetic-stripe track data is exposed, i.e. fully cloneable card data.",
    how: "Matches ISO-7813 track1/track2 patterns.",
    evidence: "ISO-7813 track data present (PAN …`4242`).",
  },
  "pii-us-ssn": {
    describe: "A US Social Security Number is exposed.",
    how: "Matches SSN patterns with area/group validity filtering.",
    evidence: "US SSN (…`6789`) in the response.",
  },
  "pii-canadian-sin": {
    describe: "A Canadian Social Insurance Number is exposed.",
    how: "Matches SIN patterns and validates with the Luhn checksum.",
    evidence: "Luhn-valid Canadian SIN (…`321`).",
  },
  "pii-iban": {
    describe: "An IBAN bank-account number is exposed.",
    how: "Matches IBAN patterns and validates the mod-97 checksum.",
    evidence: "mod-97-valid IBAN (`GB…`…`1234`).",
  },
  "pii-us-routing": {
    describe: "A US bank routing (ABA) number is exposed.",
    how: "Matches 9-digit routing numbers and validates the ABA checksum.",
    evidence: "ABA-valid US routing number (…`0021`).",
  },
  "pii-email-bulk": {
    describe:
      "Many email addresses appear in one response, a sign of a data dump / enumeration leak.",
    how: "Counts distinct email addresses above a threshold in one response.",
    evidence: "47 distinct email addresses in one response (bulk).",
  },
  "pii-phone": {
    describe: "A phone number is exposed.",
    how: "Matches international/national phone-number patterns.",
    evidence: "Phone number (…`4567`) in the response.",
  },
  "pii-passport": {
    describe: "A passport / government ID number is exposed.",
    how: "Matches passport/ID document-number patterns.",
    evidence: "Passport/ID number (…`7890`) in a `passport` field.",
  },
  "pii-dob": {
    describe: "A date of birth is exposed alongside identifying context.",
    how: "Matches DOB-labelled date values.",
    evidence: "Date of birth (`dob=1988-04-12`) alongside a name.",
  },
  "pii-health": {
    describe: "A health-data identifier is exposed (HIPAA-class sensitivity).",
    how: "Matches health identifiers (MRN/NHS/Medicare-style) patterns.",
    evidence: "Health identifier (MRN …`4521`) in the response.",
  },
  "pii-geolocation": {
    describe: "Precise geolocation coordinates are exposed.",
    how: "Matches lat/long pairs with precision in the response.",
    evidence: "Precise coordinates (`45.50, -73.56`) in the response.",
  },
  "pii-mac-imei": {
    describe: "A device identifier (MAC / IMEI) is exposed.",
    how: "Matches MAC-address and Luhn-valid IMEI patterns.",
    evidence: "Luhn-valid IMEI (…`0015`) / MAC address in the response.",
  },
  "pii-csv-injection": {
    describe:
      "A CSV export embeds formula-injection payloads (=,+,-,@), which execute in spreadsheet apps.",
    how: "Detects leading formula characters in CSV cells in the response.",
    evidence: "CSV cell beginning with `=` (formula-injection payload).",
  },
  "pii-reflected-file-download": {
    describe:
      "The response shape enables Reflected File Download — a download named/typed from input that runs on the victim.",
    how: "Correlates input-controlled filename/Content-Disposition with executable extensions.",
    evidence:
      "Input-controlled download filename with an executable extension (`.bat`).",
  },
  "pii-one-time-token-url": {
    describe:
      "A one-time token (reset/verify) is in the URL, leaking it to logs and Referer where it can be replayed.",
    how: "Matches reset/verify/one-time token parameters in URLs.",
    evidence: "Password-reset token in the URL (`?reset_token=…`).",
  },
  "pii-auth-header-cleartext": {
    describe:
      "A custom auth header is sent over plain HTTP, exposing the credential.",
    how: "Detects custom auth/token headers on http:// requests.",
    evidence: "Custom `X-Api-Token` header sent over plain `http://`.",
  },
  "pii-additional-regulated": {
    describe:
      "An additional regulated identifier (tax/national-id-class) is exposed.",
    how: "Matches extra regulated-id patterns with checksum/context gating.",
    evidence: "Regulated identifier (tax id …`4567`) in the response.",
  },

  // ─── Exposed files & defaults ───────────────────────────────────────────
  "file-git-exposed": {
    describe:
      "An exposed .git repository lets an attacker reconstruct full source and history, often including secrets.",
    how: "Detects served .git/ internals (HEAD/config/index).",
    evidence: "`/.git/config` served (repository exposed).",
  },
  "file-vcs-exposed": {
    describe:
      "Exposed .svn/.hg/.bzr metadata lets an attacker reconstruct source and history.",
    how: "Detects served VCS metadata files.",
    evidence: "`/.svn/entries` metadata served.",
  },
  "file-env-exposed": {
    describe:
      "An exposed .env file leaks application secrets (keys, DB creds, tokens) wholesale.",
    how: "Detects .env content/paths served to the client.",
    evidence: "`/.env` served, containing `DB_PASSWORD=…`.",
  },
  "file-ds-store": {
    describe:
      "A served .DS_Store discloses directory contents, aiding enumeration of hidden files.",
    how: "Detects the .DS_Store binary signature in a response.",
    evidence: "`/.DS_Store` binary signature served.",
  },
  "file-backup-source": {
    describe:
      "A backup/source file (.bak, ~, .old, .zip) is served, exposing source and possibly secrets.",
    how: "Detects backup/source extensions returning source-like content.",
    evidence: "`/index.php.bak` returning source.",
  },
  "file-source-map": {
    describe:
      "A source map is exposed, reconstructing original (pre-minified) client source and comments.",
    how: "Detects .map files / sourceMappingURL served to the client.",
    evidence: "`sourceMappingURL=app.js.map` / `.map` served.",
  },
  "file-config-exposed": {
    describe:
      "A configuration file (web.config, settings, yml) is served, exposing config and often credentials.",
    how: "Detects known config filenames returning config content.",
    evidence: "`/web.config` served.",
  },
  "file-cicd-metadata": {
    describe:
      "CI/CD build metadata is served, leaking pipeline, repo and sometimes token detail.",
    how: "Detects CI config/artifact metadata in responses.",
    evidence: "`/.gitlab-ci.yml` build metadata served.",
  },
  "file-dependency-manifest": {
    describe:
      "A dependency manifest (package.json, composer.lock…) is served, revealing exact component versions to target.",
    how: "Detects served manifest/lockfiles.",
    evidence: "`/package.json` manifest served.",
  },
  "file-log-exposed": {
    describe:
      "A log/debug file is served, leaking requests, errors and sometimes credentials.",
    how: "Detects log-shaped content at log-style paths.",
    evidence: "`/debug.log` content served.",
  },
  "file-db-dump": {
    describe:
      "A database dump / data file is served — potentially the entire dataset.",
    how: "Detects SQL-dump/data-file signatures in responses.",
    evidence: "SQL dump (`CREATE TABLE …`) served.",
  },
  "file-cloud-credentials": {
    describe:
      "A cloud credential file (.aws/credentials, gcloud, k8s config) is served, granting cloud access.",
    how: "Detects cloud credential file shapes/paths.",
    evidence: "`/.aws/credentials` served.",
  },
  "file-core-dump": {
    describe:
      "A memory/heap/core dump is served, which can contain secrets and in-memory data.",
    how: "Detects core/heap-dump signatures in responses.",
    evidence: "Core/heap-dump signature served.",
  },
  "file-phpinfo": {
    describe:
      "phpinfo() output is exposed, revealing full environment, paths, modules and config.",
    how: "Detects the phpinfo() HTML signature.",
    evidence: "`phpinfo()` output page served.",
  },
  "file-server-status": {
    describe:
      "A server status/info page is exposed (Apache server-status, etc.), leaking live requests and config.",
    how: "Detects server-status/server-info page markup.",
    evidence: "Apache `/server-status` page served.",
  },
  "file-actuator": {
    describe:
      "A Spring Boot Actuator endpoint is exposed, potentially leaking env/heapdump/beans and enabling control.",
    how: "Detects /actuator endpoints and their JSON shape.",
    evidence: "`/actuator/env` JSON served.",
  },
  "file-swagger": {
    describe:
      "Swagger/OpenAPI docs are exposed, mapping every endpoint and parameter for attackers.",
    how: "Detects swagger-ui / openapi.json documents.",
    evidence: "`/swagger-ui` / `openapi.json` exposed.",
  },
  "file-well-known-leak": {
    describe: "A .well-known resource leaks internal host/config detail.",
    how: "Inspects .well-known responses for internal disclosures.",
    evidence: "`/.well-known/…` resource leaks internal config.",
  },
  "file-robots-sensitive": {
    describe:
      "robots.txt discloses sensitive paths (admin, backups), effectively a map of what to probe.",
    how: "Parses robots.txt Disallow entries for sensitive paths.",
    evidence: "`robots.txt` `Disallow: /admin/` discloses a sensitive path.",
  },
  "file-editor-artifacts": {
    describe:
      "Editor/IDE project files (.idea, .vscode, .project) are served, leaking paths and tooling.",
    how: "Detects served editor/IDE artifact files.",
    evidence: "`/.vscode/settings.json` served.",
  },
  "file-web-inf": {
    describe:
      "WEB-INF internals are served, exposing Java app descriptors, classes and config that should be protected.",
    how: "Detects WEB-INF/ content returned to the client.",
    evidence: "`/WEB-INF/web.xml` served.",
  },
  "file-bucket-listing": {
    describe:
      "An open cloud-storage bucket listing is exposed, enumerating stored objects.",
    how: "Detects S3/GCS/Azure listing XML/JSON in responses.",
    evidence: "S3 bucket `ListBucketResult` XML served.",
  },
  "file-prometheus-metrics": {
    describe:
      "A Prometheus metrics endpoint is exposed, leaking internal metrics, hostnames and sometimes tokens.",
    how: "Detects /metrics exposition-format content.",
    evidence: "`/metrics` Prometheus exposition served.",
  },
  "file-infra-service": {
    describe:
      "An unauthenticated infra/data-service API (Elasticsearch, etcd, Consul…) is exposed, often allowing data read/write.",
    how: "Detects known infra-service API shapes responding without auth.",
    evidence: "Unauthenticated Elasticsearch `/_cat/indices` responded.",
  },
  "default-server-welcome": {
    describe:
      "A default web-server welcome page is served, indicating an unconfigured/forgotten host.",
    how: "Matches stock Apache/nginx/IIS welcome markup.",
    evidence: "Stock Apache/nginx welcome page served.",
  },
  "default-sample-apps": {
    describe:
      "A default/sample application is reachable, a classic foothold with known vulns.",
    how: "Detects shipped sample-app paths/markup.",
    evidence: "Shipped sample app reachable (`/examples/`).",
  },
  "default-install-wizard": {
    describe:
      "An installer/setup wizard is reachable, which can allow takeover of an uninitialised app.",
    how: "Detects install/setup wizard pages.",
    evidence: "Setup wizard (`/install`) reachable.",
  },
  "default-admin-panel": {
    describe:
      "An admin/login panel is observed — attack surface worth noting for credential attacks.",
    how: "Detects admin/login panel markup and paths.",
    evidence: "Admin/login panel observed (`/admin`).",
  },
  "default-test-debug": {
    describe:
      "A test/debug page is reachable, often exposing diagnostics or unsafe functionality.",
    how: "Detects test/debug page markers.",
    evidence: "Test/debug page reachable (`/test.php`).",
  },

  // ─── Injection ──────────────────────────────────────────────────────────
  "csrf-missing-token": {
    describe:
      "A state-changing request lacks anti-CSRF defences (token/SameSite), so it can be forged from another site.",
    how: "Flags state-changing requests with no CSRF token and weak SameSite.",
    evidence: "State-changing POST with no CSRF token and weak SameSite.",
  },
  "csrf-token-in-url": {
    describe:
      "An anti-CSRF token is in the URL, leaking it via logs and Referer and weakening the defence.",
    how: "Matches CSRF-token-named parameters in the URL.",
    evidence: "CSRF token in the URL (`?csrf_token=…`).",
  },
  "xss-protection-enabled": {
    describe:
      "X-XSS-Protection is enabled; the legacy auditor it controls is itself exploitable, so it should be 0/absent.",
    how: "Flags an X-XSS-Protection value other than 0.",
    evidence: "`X-XSS-Protection: 1; mode=block` (legacy auditor).",
  },
  "inject-reflected-input": {
    describe:
      "Request input is reflected in the response, the precondition for reflected XSS/injection (candidate).",
    how: "Correlates request parameter values with response content.",
    evidence: "Request parameter value reflected in the response.",
  },
  "inject-reflected-html": {
    describe:
      "Input is reflected unencoded into an HTML/JS context — a strong reflected-XSS indicator.",
    how: "Finds input reflected without encoding in an executable HTML/JS context.",
    evidence: "Input reflected unencoded into an HTML context (`<b>…</b>`).",
  },
  "inject-reflected-header": {
    describe:
      "Input is reflected into a response header, a header-injection/CRLF surface.",
    how: "Correlates request input with response header values.",
    evidence: "Request input reflected into a response header value.",
  },
  "inject-open-redirect-reflected": {
    describe:
      "A redirect Location reflects input, an open-redirect used for phishing and token theft.",
    how: "Correlates input with the Location header on a redirect.",
    evidence: "`Location` header reflects an input URL.",
  },
  "inject-reflected-filename": {
    describe:
      "Input is reflected into a Content-Disposition filename, a download-naming / RFD surface.",
    how: "Correlates input with the filename in Content-Disposition.",
    evidence: "Input reflected into a `Content-Disposition` filename.",
  },
  "inject-input-transformation": {
    describe:
      "Arithmetic in input is evaluated in the response (e.g. 7*7→49), a strong SSTI/eval tell.",
    how: "Sends nothing — observes an existing request whose arithmetic input appears computed in the response.",
    evidence: "Arithmetic input computed in the response (`7*7`→`49`).",
  },
  "inject-sql-error": {
    describe:
      "A SQL error string appears in the response, a strong SQL-injection indicator.",
    how: "Matches database error signatures in the body.",
    evidence:
      "SQL error signature (`SQLSTATE` / `syntax error near`) in the body.",
  },
  "inject-nosql-error": {
    describe: "A NoSQL error string appears, a NoSQL-injection indicator.",
    how: "Matches MongoDB/NoSQL error signatures in the body.",
    evidence: "MongoDB/NoSQL error signature in the body.",
  },
  "inject-ldap-error": {
    describe: "An LDAP error string appears, an LDAP-injection indicator.",
    how: "Matches LDAP error signatures in the body.",
    evidence: "LDAP error signature in the body.",
  },
  "inject-xpath-error": {
    describe: "An XPath error string appears, an XPath-injection indicator.",
    how: "Matches XPath error signatures in the body.",
    evidence: "XPath error signature in the body.",
  },
  "inject-oscommand-error": {
    describe:
      "An OS-command error string appears, a command-injection indicator.",
    how: "Matches shell/command error signatures in the body.",
    evidence: "Shell/command error signature in the body.",
  },
  "inject-xxe-error": {
    describe:
      "An XML parser/XXE error appears, indicating XML parsing that may be XXE-vulnerable.",
    how: "Matches XML-parser/entity error signatures in the body.",
    evidence: "XML-parser/entity error signature in the body.",
  },
  "inject-ssti-error": {
    describe:
      "A template-engine error appears, a server-side template injection indicator.",
    how: "Matches Jinja/Twig/Freemarker-style template error signatures.",
    evidence: "Template-engine error signature (Jinja/Twig) in the body.",
  },
  "inject-deserialization-error": {
    describe:
      "A deserialization error appears, indicating untrusted-data deserialization (often RCE-adjacent).",
    how: "Matches serializer/deserialization error signatures in the body.",
    evidence: "Deserialization error signature in the body.",
  },
  "param-open-redirect": {
    describe:
      "A parameter looks like a redirect target (url, next, return), an open-redirect candidate.",
    how: "Flags redirect-named parameters carrying URL-shaped values.",
    evidence: "Redirect-named parameter carrying a URL (`?next=https://…`).",
  },
  "param-ssrf": {
    describe:
      "A parameter carries a URL/host, an SSRF candidate worth manual testing.",
    how: "Flags url/uri/host-named parameters with URL/host values.",
    evidence: "`url`/`uri`-named parameter carrying a URL/host.",
  },
  "param-path-traversal": {
    describe:
      "A parameter carries a path/filename, a path-traversal / LFI candidate.",
    how: "Flags file/path-named parameters with path-shaped values.",
    evidence: "`file`/`path`-named parameter with a path-shaped value.",
  },
  "param-ssti-marker": {
    describe:
      "A parameter value contains a template-expression marker ({{…}}, ${…}), an SSTI candidate.",
    how: "Matches template-expression syntax in parameter values.",
    evidence: "Parameter value contains `{{…}}` / `${…}`.",
  },
  "param-oscommand": {
    describe:
      "A parameter carries command-like content, an OS-command-injection candidate.",
    how: "Flags command/cmd/exec-named parameters with shell-ish values.",
    evidence: "`cmd`/`exec`-named parameter with shell-ish content.",
  },
  "param-deserialization": {
    describe:
      "A parameter carries a serialized-blob candidate (base64 object), a deserialization target.",
    how: "Matches serialized-object signatures inside parameter values.",
    evidence: "Parameter carries a base64 serialized-object blob.",
  },
  "param-mass-assignment": {
    describe:
      "A mass-assignment candidate field (role, isAdmin, id) is present, worth testing for privilege escalation.",
    how: "Flags sensitive assignable field names in request bodies.",
    evidence:
      "Request body includes `role` / `isAdmin` (mass-assignment candidate).",
  },
  "param-idor": {
    describe:
      "A direct object-id candidate parameter is present, worth testing for IDOR/BOLA.",
    how: "Flags id/uid/account-style numeric or guessable identifiers.",
    evidence: "Guessable object id parameter (`?id=1024`).",
  },
  "param-debug-toggle": {
    describe:
      "A debug/admin toggle parameter (debug=, test=, admin=) is present, which may unlock unsafe behaviour.",
    how: "Matches debug/admin toggle parameter names.",
    evidence: "`?debug=true` toggle parameter present.",
  },
  "param-cloud-metadata": {
    describe:
      "Input references a cloud-metadata endpoint (169.254.169.254), a strong SSRF-to-cloud-takeover signal.",
    how: "Matches cloud-metadata IPs/hostnames in parameter values.",
    evidence: "Parameter references `169.254.169.254` (cloud metadata).",
  },
  "param-prototype-pollution": {
    describe:
      "A parameter shape targets prototype pollution (__proto__, constructor.prototype).",
    how: "Matches prototype-pollution key shapes in parameters/JSON.",
    evidence: "Parameter key `__proto__[…]` present.",
  },

  // ─── API & methods ──────────────────────────────────────────────────────
  "api-no-rate-limit-headers": {
    describe:
      "An API family returns no rate-limit headers, a hint that abuse/brute-force throttling may be absent.",
    how: "Checks API responses for missing X-RateLimit/RateLimit headers.",
    evidence: "API response with no `X-RateLimit-*` / `RateLimit` headers.",
  },
  "api-verbose-error": {
    describe:
      "An API response returns a verbose error, leaking stack/implementation detail.",
    how: "Matches verbose error structures in API (JSON) responses.",
    evidence: "API JSON error includes a stack trace / implementation detail.",
  },
  "api-mass-assignment-surface": {
    describe:
      "An API accepts object fields that look mass-assignable (role, owner), a privilege-escalation surface.",
    how: "Flags sensitive assignable fields in API request/response objects.",
    evidence: "API object exposes assignable `role` / `owner` fields.",
  },
  "api-excessive-data-exposure": {
    describe:
      "An API returns more object fields than the UI needs (BOPLA), leaking data by over-fetching.",
    how: "Flags responses returning sensitive/extra object properties.",
    evidence:
      "API returns extra object fields beyond UI needs (e.g. `passwordHash`).",
  },
  "api-unauth-sensitive-shape": {
    describe:
      "An unauthenticated identity/user endpoint returns user-shaped data, a possible broken-auth leak.",
    how: "Detects user/identity response shapes on requests with no auth.",
    evidence: "User-shaped JSON returned on a request with no auth header.",
  },
  "api-bola-id-in-path": {
    describe:
      "An object id in the path is a BOLA/IDOR candidate — test whether other ids are accessible.",
    how: "Flags numeric/guessable object ids in API path segments.",
    evidence: "Numeric object id in the API path (`/api/users/1024`).",
  },
  "api-version-in-path": {
    describe:
      "API version sprawl / internal versioned endpoints are present, which may expose older, weaker routes.",
    how: "Detects multiple/internal API version segments in paths.",
    evidence:
      "Multiple/internal API versions in paths (`/api/v1`, `/internal/v0`).",
  },
  "api-deprecation-sunset": {
    describe:
      "A live endpoint advertises Deprecation/Sunset, flagging routes that may be weakly maintained.",
    how: "Reads Deprecation/Sunset headers on live API responses.",
    evidence: "Live endpoint sends `Deprecation` / `Sunset` headers.",
  },
  "api-wp-user-enum": {
    describe:
      "The WordPress REST API enumerates users, leaking valid usernames for credential attacks.",
    how: "Detects /wp-json/wp/v2/users returning user lists.",
    evidence: "`/wp-json/wp/v2/users` returns a user list.",
  },
  "graphql-endpoint": {
    describe:
      "A GraphQL endpoint is detected — note it for the GraphQL-specific checks and manual testing.",
    how: "Detects GraphQL request/response shapes and common paths.",
    evidence: "GraphQL request/response shape at `/graphql`.",
  },
  "graphql-introspection-enabled": {
    describe:
      "GraphQL introspection is enabled, exposing the full schema (types, fields, mutations) to attackers.",
    how: "Detects a successful __schema introspection response.",
    evidence: "`__schema` introspection returned the full schema.",
  },
  "graphql-field-suggestions": {
    describe:
      "GraphQL field suggestions ('did you mean') leak schema detail even with introspection off.",
    how: "Detects 'Did you mean' suggestions in GraphQL errors.",
    evidence: "GraphQL error includes a 'Did you mean' field suggestion.",
  },
  "graphql-verbose-errors": {
    describe:
      "Verbose GraphQL errors leak resolver/stack detail useful for attack.",
    how: "Matches stack/resolver detail in GraphQL error responses.",
    evidence: "GraphQL error includes resolver/stack detail.",
  },
  "graphql-batching": {
    describe:
      "GraphQL query batching is enabled, which can amplify brute-force and DoS.",
    how: "Detects array-batched GraphQL requests being accepted.",
    evidence: "Array-batched GraphQL request accepted.",
  },
  "graphql-alias-batching": {
    describe:
      "GraphQL alias-based batching is possible, enabling rate-limit bypass via many aliased fields in one query.",
    how: "Detects repeated aliased fields in a single accepted query.",
    evidence: "Many aliased fields accepted in one query (alias batching).",
  },
  "graphql-deep-query": {
    describe:
      "A deeply nested GraphQL query is accepted, a denial-of-service shape (no depth limit).",
    how: "Detects accepted queries exceeding a nesting depth.",
    evidence: "Deeply nested query accepted (no depth limit).",
  },
  "graphql-get-based": {
    describe:
      "GraphQL is served over GET, which enables CSRF and caching of sensitive queries.",
    how: "Detects GraphQL operations accepted via GET.",
    evidence: "GraphQL operation accepted over GET.",
  },
  "graphql-unauth-mutation": {
    describe:
      "A GraphQL mutation succeeds without authentication — a broken-access-control finding.",
    how: "Detects a successful mutation on a request with no auth.",
    evidence: "A mutation succeeded with no auth header.",
  },
  "graphql-ide-exposed": {
    describe:
      "A GraphQL IDE/dev console (GraphiQL/Playground) is exposed, easing schema exploration and attack.",
    how: "Detects GraphiQL/Playground HTML.",
    evidence: "GraphiQL/Playground console HTML served.",
  },
  "graphql-apollo-tracing": {
    describe:
      "Apollo tracing is exposed in responses, leaking resolver timings and internal structure.",
    how: "Detects the tracing extension in GraphQL responses.",
    evidence: "Apollo `tracing` extension present in the response.",
  },
  "jsonp-endpoint": {
    describe:
      "A JSONP endpoint returns data wrapped in a callback, which any origin can read (cross-origin data leak).",
    how: "Detects callback-wrapped responses driven by a callback parameter.",
    evidence: "Response wrapped in a caller-supplied callback (`cb({...})`).",
  },
  "jsonp-callback-xss": {
    describe:
      "A JSONP callback is reflected unvalidated, allowing script injection (XSS).",
    how: "Finds the callback value reflected unsanitised into the response.",
    evidence: "`callback` parameter reflected unsanitised into the response.",
  },
  "jsonp-xssi-no-guard": {
    describe:
      "A sensitive JSON array lacks an anti-XSSI guard, so legacy cross-site script inclusion can read it.",
    how: "Detects a top-level JSON array with no )]}' / while(1); anti-XSSI prefix.",
    evidence: "Top-level JSON array returned with no anti-XSSI prefix.",
  },
  "jsonp-json-wrong-type": {
    describe:
      "JSON is served as sniffable text/html, which can be coerced into script contexts.",
    how: "Finds JSON bodies served with an HTML/non-JSON Content-Type.",
    evidence: "JSON body served as `text/html`.",
  },
  "method-dangerous-observed": {
    describe:
      "A dangerous HTTP method (PUT/DELETE/etc.) was observed succeeding — confirm it is intended and authorised.",
    how: "Observes non-idempotent/dangerous methods returning success.",
    evidence: "`DELETE` returned `200` (dangerous method succeeded).",
  },
  "method-trace-enabled": {
    describe:
      "TRACE is enabled, enabling Cross-Site Tracing to read otherwise-protected headers.",
    how: "Detects a successful TRACE response echoing the request.",
    evidence: "`TRACE` echoed the request (Cross-Site Tracing).",
  },
  "method-verb-tampering": {
    describe:
      "Verb tampering / method-override is accepted (X-HTTP-Method-Override), which can bypass method-based access control.",
    how: "Detects override headers/params changing the effective method.",
    evidence: "`X-HTTP-Method-Override` changed the effective method.",
  },
  "method-verbose-allow": {
    describe:
      "A verbose Allow / OPTIONS list enumerates supported methods, mapping attack surface.",
    how: "Reads the Allow header / OPTIONS method list.",
    evidence: "`Allow: GET, POST, PUT, DELETE, TRACE` enumerates methods.",
  },
  "proto-smuggling-te-cl": {
    describe:
      "Both Transfer-Encoding and Content-Length are present — a request-smuggling precondition on a chain of proxies.",
    how: "Detects coexisting TE and CL headers.",
    evidence: "Both `Transfer-Encoding` and `Content-Length` present.",
  },
  "proto-te-obfuscated": {
    describe:
      "An obfuscated Transfer-Encoding header is present, a request-smuggling evasion technique.",
    how: "Detects malformed/obfuscated Transfer-Encoding values.",
    evidence: "Obfuscated `Transfer-Encoding: chunked ` header.",
  },
  "proto-duplicate-content-length": {
    describe:
      "Duplicate Content-Length headers are present, a request-smuggling/desync precondition.",
    how: "Detects more than one Content-Length header.",
    evidence: "Two `Content-Length` headers present.",
  },
  "proto-param-pollution": {
    describe:
      "HTTP parameter pollution is possible (duplicate params), which backends may parse inconsistently.",
    how: "Detects repeated parameter names in query/body.",
    evidence: "Duplicate parameter name in the query (`?id=1&id=2`).",
  },
  "proto-host-header-reflected": {
    describe:
      "The Host header is reflected/injected into the response, enabling cache poisoning and password-reset poisoning.",
    how: "Correlates the Host value with reflected content/links.",
    evidence: "`Host` value reflected into a response link.",
  },
  "proto-grpc": {
    describe:
      "A gRPC / gRPC-Web endpoint is present — note it for protocol-specific testing.",
    how: "Detects application/grpc content types and framing.",
    evidence: "`content-type: application/grpc` endpoint.",
  },
  "proto-odata": {
    describe:
      "An OData endpoint / $metadata schema is present, exposing a queryable data model.",
    how: "Detects OData $metadata / service documents.",
    evidence: "OData `$metadata` service document present.",
  },
  "proto-xml-rpc": {
    describe:
      "An XML-RPC endpoint is reachable (e.g. WordPress xmlrpc.php), a known brute-force/SSRF surface.",
    how: "Detects XML-RPC methodCall/response shapes.",
    evidence: "`xmlrpc.php` methodCall endpoint reachable.",
  },
  "proto-sse": {
    describe:
      "A Server-Sent Events stream is present — note it for streaming/authorization testing.",
    how: "Detects text/event-stream responses.",
    evidence: "`text/event-stream` response (Server-Sent Events).",
  },
  "proto-protobuf": {
    describe:
      "A Protobuf (non-gRPC) body is present — note it for binary-protocol testing.",
    how: "Detects application/x-protobuf / protobuf framing.",
    evidence: "`application/x-protobuf` body present.",
  },
  "serial-java-object": {
    describe:
      "A Java serialized object is present (magic ac ed 00 05), a high-risk deserialization-RCE indicator.",
    how: "Detects the Java-serialization magic bytes (incl. base64) in bodies/params.",
    evidence:
      "Java serialization magic (`ac ed 00 05` / `rO0AB`) in a body/param.",
  },
  "serial-php-object": {
    describe:
      "A PHP serialized object is present, a deserialization (object-injection) indicator.",
    how: "Detects the PHP serialization pattern (O:n:…) in bodies/params.",
    evidence: 'PHP serialized object (`O:8:"stdClass"…`) present.',
  },
  "serial-python-pickle": {
    describe:
      "A Python pickle is present, an unsafe-deserialization RCE indicator.",
    how: "Detects pickle opcodes/magic in bodies/params.",
    evidence: "Python pickle opcodes/magic present.",
  },
  "serial-dotnet-binaryformatter": {
    describe:
      "A .NET BinaryFormatter payload / unMAC'd ViewState is present, a deserialization-RCE indicator.",
    how: "Detects BinaryFormatter/ViewState signatures without MAC.",
    evidence: "BinaryFormatter / un-MAC'd ViewState signature present.",
  },
  "serial-ruby-marshal": {
    describe:
      "A Ruby Marshal / unsafe YAML payload is present, a deserialization-RCE indicator.",
    how: "Detects Marshal magic / unsafe YAML tags in bodies/params.",
    evidence: "Ruby Marshal magic / unsafe YAML tag present.",
  },
  "serial-node-serialize": {
    describe:
      "A node-serialize payload is present (function IIFE), a Node deserialization-RCE indicator.",
    how: "Detects node-serialize's _$$ND_FUNC$$_ / IIFE pattern.",
    evidence: "node-serialize `_$$ND_FUNC$$_` IIFE present.",
  },
  "serial-amf": {
    describe:
      "An AMF / BlazeDS endpoint is present, a Flash-era deserialization surface.",
    how: "Detects application/x-amf content and framing.",
    evidence: "`application/x-amf` body present.",
  },
  "serial-gwt-rpc": {
    describe:
      "A GWT-RPC serialized payload is present, a deserialization surface.",
    how: "Detects the GWT-RPC payload format.",
    evidence: "GWT-RPC payload format present.",
  },
  "serial-xml-doctype": {
    describe:
      "XML with a DOCTYPE/DTD is present, an XXE indicator if the parser resolves entities.",
    how: "Detects <!DOCTYPE/<!ENTITY in XML bodies.",
    evidence: "XML body contains `<!DOCTYPE … <!ENTITY` (XXE surface).",
  },
  "serial-multipart-polyglot": {
    describe:
      "A multipart polyglot upload is present, crafted to pass as multiple file types (filter bypass).",
    how: "Detects conflicting magic bytes/type markers in an uploaded part.",
    evidence: "Uploaded part with conflicting magic bytes (polyglot).",
  },

  // ─── Client-side ────────────────────────────────────────────────────────
  "client-cdn-script-no-sri": {
    describe:
      "A cross-domain script is included without Subresource Integrity, so a compromised CDN can inject code.",
    how: "Finds cross-origin <script src> without an integrity attribute.",
    evidence: "Cross-origin `<script src>` with no `integrity` attribute.",
  },
  "client-sri-weak-hash": {
    describe:
      "An SRI integrity uses a weak hash (sha256 downgraded / malformed), undermining the guarantee.",
    how: "Parses integrity attributes for weak/invalid hashes.",
    evidence: '`integrity="sha256-…"` / malformed hash (weak SRI).',
  },
  "client-malicious-script-host": {
    describe:
      "A script is loaded from a known-malicious or abandoned host, a supply-chain compromise risk.",
    how: "Matches script src hosts against a bundled bad-host list.",
    evidence: "`<script src>` host on the bundled bad-host list.",
  },
  "client-importmap-external": {
    describe:
      "An import map points a module specifier at an untrusted cross-origin URL, a code-injection path.",
    how: "Parses <script type=importmap> for cross-origin targets.",
    evidence: "Import map maps a specifier to a cross-origin URL.",
  },
  "client-dom-xss-sink": {
    describe:
      "A DOM XSS sink is present (innerHTML, document.write, eval), a client-side injection point.",
    how: "Scans inline/referenced JS for dangerous DOM sinks.",
    evidence: "DOM sink present (`element.innerHTML = …`).",
  },
  "client-dom-xss-source-sink": {
    describe:
      "A tainted source flows toward a DOM sink (location→innerHTML), a strong DOM-XSS indicator.",
    how: "Scans JS for source→sink patterns (location/hash into a sink).",
    evidence: "`location.hash` flows into `innerHTML` (source→sink).",
  },
  "client-dom-open-redirect": {
    describe:
      "A DOM open-redirect sink is present (location = input), usable for phishing/token theft.",
    how: "Scans JS for location assignments from tainted input.",
    evidence: "`location = <input>` assignment in JS.",
  },
  "client-js-uri-sink": {
    describe:
      "A javascript:/data: sink is present, executing script from attacker-controllable URIs.",
    how: "Scans markup/JS for javascript:/data: in executable positions.",
    evidence: "`javascript:` / `data:` URI in an executable position.",
  },
  "client-inline-event-handler": {
    describe:
      "Inline event handlers (onclick=…) are present, which CSP cannot easily protect and which widen XSS surface.",
    how: "Scans HTML for inline on* event-handler attributes.",
    evidence: "Inline `onclick=…` handler in the markup.",
  },
  "client-postmessage-wildcard": {
    describe:
      "postMessage targets a wildcard origin ('*'), potentially leaking data to any embedding page.",
    how: "Scans JS for postMessage(…, '*').",
    evidence: "`postMessage(data, '*')` in JS.",
  },
  "client-postmessage-no-origin": {
    describe:
      "A message listener does not check event.origin, accepting cross-origin messages that may drive sinks.",
    how: "Scans JS for message listeners lacking an origin check.",
    evidence: "`message` listener with no `event.origin` check.",
  },
  "client-target-blank-noopener": {
    describe:
      "A target=_blank link lacks rel=noopener, enabling reverse tabnabbing of the opener.",
    how: "Finds target=_blank anchors without rel=noopener/noreferrer.",
    evidence: "`target=_blank` anchor without `rel=noopener`.",
  },
  "client-storage-token": {
    describe:
      "A token/PII is stored in localStorage/sessionStorage, readable by any XSS (no HttpOnly protection).",
    how: "Scans JS for localStorage/sessionStorage writes of token/PII-shaped values.",
    evidence: "Token/PII written to `localStorage`.",
  },
  "client-iframe-no-sandbox": {
    describe:
      "An iframe embeds third-party content without sandbox, giving it more capability than needed.",
    how: "Finds cross-origin iframes with no sandbox attribute.",
    evidence: "Cross-origin `<iframe>` with no `sandbox` attribute.",
  },
  "client-sensitive-form-get": {
    describe:
      "A sensitive form submits via GET, placing its data in the URL (logs, history, Referer).",
    how: "Finds forms with sensitive fields and method=GET.",
    evidence: "Form with a password field using `method=GET`.",
  },
  "client-hidden-sensitive-field": {
    describe:
      "A hidden input carries a sensitive value, exposing it in page source.",
    how: "Finds hidden inputs with secret/PII-shaped values.",
    evidence: "Hidden input carrying a secret-shaped value.",
  },
  "client-html-comment-secret": {
    describe:
      "An HTML/JS comment contains sensitive info (credentials, endpoints, notes).",
    how: "Scans comments for secret/sensitive keywords.",
    evidence: "HTML comment contains a sensitive keyword.",
  },

  // ─── Tech stack & EOL ───────────────────────────────────────────────────
  "tech-fingerprint-substrate": {
    describe:
      "The response fingerprints a specific technology/framework, orienting an attacker's targeting.",
    how: "Matches headers/body/cookie markers against a fingerprint set.",
    evidence:
      "Header/body marker fingerprints the framework (`X-Powered-By: Express`).",
  },
  "tech-vuln-js-library": {
    describe:
      "A client JS library version matches a bundled vulnerable-library list; confirm the CVE (candidate-tier, name/version based).",
    how: "Identifies library+version from markers and checks a bundled vuln list.",
    evidence:
      "jQuery 1.7.2 detected — matches the bundled vulnerable-library list (confirm CVE).",
  },
  "tech-outdated-server": {
    describe: "The server/app version is outdated and maps to known CVEs.",
    how: "Parses the version banner and compares to bundled EOL/CVE data.",
    evidence: "`Server: Apache/2.4.49` — outdated, maps to known CVEs.",
  },
  "tech-eol-component": {
    describe:
      "An end-of-life / unmaintained component is in use, receiving no security fixes.",
    how: "Maps the detected component+version to bundled EOL dates.",
    evidence: "Detected component+version past its EOL date.",
  },
  "tech-waf-cdn-fingerprint": {
    describe:
      "A WAF/CDN/load-balancer is fingerprinted, useful context for evasion and routing (informational).",
    how: "Matches WAF/CDN header/cookie signatures.",
    evidence: "WAF/CDN signature in headers (`cf-ray`).",
  },
  "tech-etag-inode": {
    describe:
      "An ETag discloses inode/size detail (Apache FileETag), a minor info leak.",
    how: "Parses ETag for inode-style components.",
    evidence: "`ETag` exposes inode-style components (Apache FileETag).",
  },
  "tech-enterprise-surface": {
    describe:
      "An enterprise application surface is fingerprinted (SAP, Oracle, Citrix…), high-value attack context.",
    how: "Matches enterprise-product markers in responses.",
    evidence: "Enterprise-product marker fingerprinted (SAP/Oracle/Citrix).",
  },
  "tech-device-bmc-panel": {
    describe:
      "A device/BMC default-admin panel is fingerprinted (iLO, iDRAC, IPMI…), often with default creds.",
    how: "Matches device/BMC panel markers in responses.",
    evidence: "Device/BMC admin panel fingerprinted (iLO/iDRAC).",
  },
  "secret-azure-storage-key": {
    describe:
      "An Azure Storage account key is exposed. The key grants full read/write/delete over the storage account's blobs, files, queues and tables — it is the account's root credential.",
    how: "Matches a 64-byte base64 value (86 chars + `==`) preceded, within 25 chars, by a word-bounded Access/Account/Storage-Key label, so a bare base64 blob won't match. Also catches the AccountKey= of a connection string. The public Azurite emulator key is allow-listed.",
    evidence: "Azure Storage account key in body (AccountKey=…).",
  },
  "secret-azure-ad-client-secret": {
    describe:
      "An Azure AD (Entra) application client secret is exposed, letting an attacker authenticate as that app registration and reach whatever Microsoft Graph / API permissions it holds.",
    how: "Matches the Microsoft client-secret format (a `<digit>Q~` marker followed by a fixed-length body), which is distinctive enough to keep false positives low.",
    evidence: "Azure AD client secret in body (…Q~…).",
  },
  "secret-firebase-config": {
    describe:
      "A Firebase project configuration is exposed. The apiKey in it is public-by-design and not itself the risk; the disclosure matters because it reveals the project's Realtime Database / Firestore / Storage endpoints, which are protected only by Firebase Security Rules. Verify those rules are not world-readable/writable and that App Check is enabled.",
    how: "Fires on the two Firebase-unique anchors — the web appId shape (1:<num>:web:<hex>) or a Realtime-Database URL (*.firebaseio.com / *.firebasedatabase.app) — not on the apiKey alone.",
    evidence: "Firebase project config in body (appId / databaseURL).",
  },
  "csp-allowlisted-scripts": {
    describe:
      "The CSP script-src allow-lists a host known to serve JSONP endpoints or Angular/AngularJS. Either lets an attacker execute arbitrary script while still satisfying the allow-list, so the policy provides little real protection.",
    how: "Compares each script-src host against a bundled list of known-bypass hosts (Google CSP Evaluator's JSONP + Angular sets); eval-dependent hosts count only when 'unsafe-eval' is also present.",
    evidence: "script-src allow-lists a known CSP-bypass host.",
  },
  "csp-malformed-syntax": {
    describe:
      "The CSP contains an unrecognised directive name. Browsers silently ignore unknown directives, so a typo (e.g. `script-scr`) means the protection the author intended is simply absent.",
    how: "Checks each directive's name against the full set of valid CSP Level 3 directives (deprecated ones included) and flags any that is not recognised.",
    evidence: "CSP has an unknown directive (likely a typo).",
  },
  "csp-untrusted-script": {
    describe:
      "The CSP script-src allows a wildcard (`*`) or a bare URL scheme (http:/https:/data:/blob:), which lets script load from essentially any origin — defeating the point of a script allow-list.",
    how: "Inspects the effective script-src tokens for `*` or a bare-scheme source.",
    evidence: "script-src allows a wildcard/scheme source.",
  },
  "csp-untrusted-style": {
    describe:
      "The CSP style-src allows a wildcard (`*`) or a bare URL scheme, letting stylesheets load from any origin. Lower impact than script, but still weakens the policy; off by default because broad style sources are often intentional.",
    how: "Inspects the effective style-src tokens for `*` or a bare-scheme source.",
    evidence: "style-src allows a wildcard/scheme source.",
  },
  "takeover-dangling-service": {
    describe:
      "A response matches a hosting provider's 'unclaimed resource' page (GitHub Pages, S3, Pantheon, Ghost…). If a subdomain's DNS still points at that provider but the resource is unregistered, an attacker can claim it and serve content from the subdomain (subdomain takeover). Passive detection cannot see the CNAME, so this is a lead to verify, not a confirmed finding.",
    how: "Matches distinctive unclaimed-resource strings in the response body (generic 404s are excluded). Verify the host's CNAME target is actually claimable before acting.",
    evidence: "Response matches a provider's unclaimed-resource page.",
  },
};
