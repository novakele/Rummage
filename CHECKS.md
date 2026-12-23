# Rummage — passive HTTP check catalog (master list, pre-prune)

Everything flaggable from an **observed request+response pair** (Rummage sends nothing).
Synthesised from six source sweeps: OWASP WSTG, ZAP passive rules, Burp Scanner issue
definitions, nuclei/Nikto/retire.js, gitleaks/detect-secrets secret corpora, and
JWT/cookie-crypto references, then two adversarial completeness passes (§24b).
This is deliberately over-inclusive (~320 checks) — we prune from here.

## Tiers (every source converged on this split — it decides the default UX)
- **[C] Confirmed** — deterministic, low false-positive. A cracked secret, a missing
  header, a serialized-object magic byte, a stack trace. Default **on**.
- **[?] Candidate** — a heuristic that says "look here," higher FP (reflection, suspicious
  param names, DOM greps, IDOR shapes). Default **off**, behind a toggle.
- **[i] Info/hygiene** — informational or very noisy (HTML-comment inventory, timestamps,
  hashes, missing COOP/COEP). Default **off**.

## Engine principles the sweeps agreed on (carry into the build)
- **Dedupe by (rule, value-hash, host)** → one finding per issue per host, not per request.
  Maps straight onto Caido's native `dedupeKey`.
- **Match against all responses in project history**, not just live-as-you-browse — still
  sends nothing, but makes the file/exposure checks actually fire. (Design decision for you.)
- **Decode one layer** (URL / base64 / JSON-string) before matching, or most form-POST
  secrets are missed.
- **Checksum-gate PII** (Luhn, mod-97, ABA) — mandatory or §12 is unusable.
- **Weight by location, not presence** — a Bearer token in `Authorization` is normal; the
  same token in a URL or over `http://` is the finding.
- **Confirmed vs candidate labelling in the finding** — a cracked secret is *proof*;
  `alg:none`, open-redirect, smuggling are *indicators* the server may reject. Don't overclaim.
- **Surface vs finding** — `kid`/`jku`/`x5u`/`jwk`, SAML XSW shape are attack *surfaces*;
  keep them out of the findings count (or a separate "surface" view).
- **Crack HS* / known-key only** — never claim RS/ES/PS JWT is crackable.
- **Some checks fire only on an observed triggering request** (TRACE #191, introspection #232, `${7*7}` #204, unauth mutation #239, dangerous method #190) — they won't surface on normal browsing; label them so.
- No severity shown (your call). CWE + OWASP 2021 in the finding description when applicable.

Legend: **Where** r=request, R=response. OWASP = Top 10 2021.

---

## 1. Response security headers & policy
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|1|Missing CSP on HTML|C|693|A05|HTML resp, no `Content-Security-Policy`|
|2|CSP report-only only|C|693|A05|only `-Report-Only` present, nothing enforcing|
|3|CSP obsolete header name|i|693|A05|`X-Content-Security-Policy`/`X-WebKit-CSP`|
|4|CSP `unsafe-inline` in script-src|C|693|A05|and no nonce/hash present|
|5|CSP `unsafe-eval`|C|693|A05|`'unsafe-eval'` in script-src|
|6|CSP wildcard / broad source|?|693|A05|`*`, `https:`, broad host in script/default-src|
|7|CSP allows `data:`/`blob:` script|C|693|A05|script-src includes `data:`/`blob:`|
|8|CSP missing default-src|?|693|A05|no default-src and no fallback coverage|
|9|CSP missing object-src/base-uri|?|693|A05|object-src≠'none'; base-uri unset|
|10|CSP missing frame-ancestors|i|1021|A05|real gap only if `X-Frame-Options` also absent (then see #12) — don't fire when XFO present|
|11|CSP allows script from JSONP-capable host|?|693|A05|script-src lists a host serving reflected JSONP (bypass) — **your example**|
|12|Missing anti-clickjacking|C|1021|A05|no `X-Frame-Options` AND no CSP frame-ancestors on HTML|
|13|Weak/invalid X-Frame-Options|C|1021|A05|not DENY/SAMEORIGIN, or deprecated ALLOW-FROM|
|14|Missing X-Content-Type-Options|C|693|A05|no `nosniff`|
|15|Missing HSTS on HTTPS|C|319|A02|no `Strict-Transport-Security` on TLS resp|
|16|Weak HSTS|C|319|A05|max-age<~1yr / 0, no includeSubDomains|
|17|HSTS sent over plain HTTP|i|319|A05|HSTS on an http:// response (ignored)|
|18|Missing/weak Referrer-Policy|?|200|A05|absent or `unsafe-url`|
|19|Missing Permissions-Policy|i|693|A05|no Permissions-Policy on HTML|
|20|Deprecated Feature-Policy|i|16|A05|`Feature-Policy` present|
|21|X-XSS-Protection: `1; mode=block`|i|693|A05|modern guidance is `0`; the legacy auditor itself enables XS-Leaks — flag `1`, not `0`|
|22|Missing COOP/COEP/CORP|i|693|A05|site-isolation headers absent|
|23|Duplicate/conflicting security headers|?|16|A05|two differing XFO/CSP/HSTS|
|24|Content-Type missing|C|345|A05|body present, no Content-Type|
|25|Content-Type incorrectly stated|?|436|A05|declared type ≠ sniffed body|
|26|Charset missing|i|173|A05|text/html, no charset|
|27|Odd/unsafe charset|C|16|A05|UTF-7 etc. (XSS-enabling)|

## 2. CORS
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|28|ACAO reflects Origin|C|346|A01|response ACAO == request Origin verbatim|
|29|ACAO `*`|?|942|A05|wildcard (fine for truly public assets)|
|30|ACAO `null`|C|346|A01|literal `null` allowed|
|31|Credentials + reflected/broad origin|C|942|A01|ACAC:true with reflected/over-broad origin|
|32|All-subdomains trusted|?|942|A05|any `*.domain` subdomain reflected|
|33|Insecure (http) origin trusted|?|346|A05|ACAO echoes http:// origin for https resource|
|34|Over-permissive ACA-Methods/Headers|?|942|A05|`*` or sensitive methods allowed|
|35|Flash/Silverlight cross-domain policy|C|942|A05|`crossdomain.xml`/`clientaccesspolicy.xml` `domain="*"`|

## 3. Cookies & sessions
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|36|Session cookie missing HttpOnly|C|1004|A05|session-ish cookie, no HttpOnly|
|37|Cookie missing Secure (HTTPS)|C|614|A05|set over https, no Secure|
|38|Cookie missing SameSite|?|1275|A05|no SameSite attr|
|39|SameSite=None without Secure|C|1275|A05|None + no Secure|
|40|Invalid SameSite value|C|1275|A05|not Strict/Lax/None|
|41|`__Secure-`/`__Host-` prefix misuse|C|565|A05|prefix without its required attrs|
|42|Overly broad cookie Domain/Path|?|565|A05|auth cookie scoped to parent domain|
|43|Session ID in URL|C|598|A07|`jsessionid`/`phpsessid`/`sid`/`sessionid`/`CFID`/`CFTOKEN`/`ASP.NET_SessionId`/`.ASPXAUTH` in path/query|
|44|Session ID in Referer|C|598|A07|session token in outbound Referer|
|45|Persistent/long-lived session cookie|?|613|A07|far-future Expires/Max-Age on session token|
|46|Cookie value reflected from input|?|565|A03|request param value appears verbatim in Set-Cookie|
|47|Password value set in cookie|C|312|A02|submitted password appears in a cookie|
|48|F5 BIG-IP cookie leaks internal IP|C|311|A05|`BIGipServer…` decodes to internal IP:port|
|49|Session fixation indicator|?|384|A07|session cookie set pre-auth, unchanged after login (needs history)|
|50|Predictable/sequential session IDs|?|330|A07|low-entropy/sequential ids across samples (needs history)|
|51|Auth cookie sent cross-site/3rd-party|?|200|A01|cookie from origin A observed sent to host B|

## 4. Caching
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|52|Sensitive/authenticated response cacheable|?|525|A04|auth/PII response lacks no-store/private (or public)|
|53|Web cache deception shape|?|525|A05|dynamic/auth response at a static-looking path (`/x.css`) + cacheable|
|54|Cacheable response to varying param|?|524|A05|user-specific query, cacheable, no Vary|

## 5. Transport & cleartext
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|55|Resource served over HTTP|?|319|A02|http:// (amplifier for any secret/PII match)|
|56|Mixed content|C|319|A02|https page references http:// script/css/iframe/img|
|57|Form posts to http:// |C|319|A02|`<form action="http://">` on https page|
|58|Form posts cross-origin|?|346|A04|form action to a different origin|
|59|Insecure WebSocket|?|319|A02|`ws://` referenced|
|60|*(removed — merged into #92 Telerik)*|—|—|—|—|

## 6. Authentication & credentials in transit
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|61|Password submitted over HTTP|C|319|A02|password field cleartext, no TLS|
|62|Basic/Digest auth over HTTP|C|319|A02|`Authorization: Basic`/`WWW-Authenticate: Basic` on http|
|63|Bearer token over HTTP|C|319|A02|`Authorization: Bearer` on http|
|64|Credentials in URL/query|C|598|A02|`password=`/`pwd=` in query|
|65|Userinfo in URL|C|522|A02|`https://user:pass@host`|
|66|Password submitted via GET|C|598|A02|password param with method=GET (logged/cached/referer-leaked)|
|67|Password reflected in later response|?|200|A04|a submitted password value appears in a response body|
|68|Password field autocomplete on|i|522|A07|near-obsolete (browsers ignore it; password managers need it) — likely prune|
|69|Form scheme downgrade/upgrade|C|319|A02|page vs form-action scheme mismatch|
|70|Basic auth present (note, even over TLS)|i|522|A07|credentials replayed every request (base64 ≠ encryption)|

## 7. JWT
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|71|`alg:none` token|C|347|A02|header decodes to alg none/None, empty signature|
|72|**Weak/default HMAC secret ⚡ (headline)**|C|321/1391|A02|HS256/384/512 HMAC recomputes against wordlist → secret known → forgeable|
|73|RS256→HS256 alg-confusion indicator|?|347|A02|HS* token on an otherwise asymmetric issuer (candidate)|
|74|Missing `exp`|?|613|A07|no exp claim|
|75|Expired token still presented|?|613|A07|exp<now and paired resp is authenticated|
|76|Excessive lifetime|?|613|A07|exp-iat beyond threshold|
|77|Missing iat/nbf|i|613|A07|weak alone|
|78|Sensitive data in claims|?|312|A02|PII/roles/secrets in the base64 payload|
|79|`kid` present (surface)|i|347|A08|injection surface note, not a finding|
|80|`jku`/`x5u` present (surface)|i|918|A10|SSRF/key-injection surface; show the URL|
|81|`jwk` embedded in header|?|347|A08|attacker-self-signed-key pattern|
|82|JWT in URL|C|598|A07|`eyJ…` in query/path|

## 8. Framework signed/encrypted tokens — OFFLINE-crackable ⚡ (second headline)
Recognise by cookie name → value shape → test known/default key → if it verifies, forgeable.
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|83|Flask session, default/weak SECRET_KEY ⚡|C|321|A02|`.`-split itsdangerous cookie (often `eyJ`/leading `.`)|
|84|Django signed cookie, weak SECRET_KEY ⚡|C|321|A02|signed-cookie mode (distinguish from opaque DB sessionid)|
|85|Rails secret_key_base weak ⚡|C|321|A02|`_app_session`, `--` signed or iv/ct encrypted|
|86|Rack signed cookie ⚡|C|321|A02|`rack.session` base64+`--`+HMAC|
|87|Laravel APP_KEY weak ⚡|C|321|A02|`laravel_session` base64 JSON iv/value/mac → decrypt+verify|
|88|Express express-session ⚡|C|321|A02|`connect.sid` `s:`id`.`HMAC|
|89|Express cookie-session ⚡|C|321|A02|`session`+`session.sig` HMAC pair|
|90|ASP.NET ViewState, known machineKey ⚡|C|321|A08|`__VIEWSTATE` `/wE…`/`H4sI`, MAC/decrypt vs leaked keys (RCE-grade)|
|91|ASP.NET resource .axd ⚡|C|321|A02|`WebResource.axd?d=`/`ScriptResource.axd?d=`|
|92|Telerik hashKey/encryptionKey ⚡|C|321|A06|Telerik dialog/upload params, default keys|
|93|JSF/Mojarra/MyFaces ViewState ⚡|?|502|A08|`javax/jakarta.faces.ViewState`, client-state mode|
|94|Apache Shiro rememberMe default AES key ⚡|C|521/502|A02|`rememberMe` CBC blob vs default key set (RCE-grade)|
|95|PeopleSoft PS_TOKEN ⚡|C|321|A02|`PS_TOKEN` cookie, default node pw|
|96|IBM WebSphere LTPA token|i|321|A02|`LtpaToken`/`LtpaToken2` presence (default-key only)|
|97|NextAuth/Auth.js JWE session ⚡|C|321|A02|`next-auth.session-token` 5-part `dir`/`A256GCM`, default/empty secret|
|98|Yii2 signed cookie ⚡|?|321|A02|hash+urlencoded PHP serialized, vs validationKey|
|99|PAN-OS GlobalProtect default master key ⚡|C|321|A06|GlobalProtect portal cookie/params, default key|

## 9. OAuth 2.0 / OIDC
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|100|Token in URL fragment (implicit)|C|598|A07|`#access_token=`/`#id_token=` in redirect|
|101|`response_type=token`/id_token (implicit)|C|287|A04|implicit flow at /authorize|
|102|Missing `state`|?|352|A01|/authorize without state|
|103|Missing PKCE|?|287|A07|code flow without code_challenge (esp. public client)|
|104|`code_challenge_method=plain`|C|757|A02|PKCE present but plain|
|105|client_secret in front channel|C|522|A02|client_secret in a browser/URL request|
|106|Open/reflected redirect_uri|?|601|A01|redirect_uri host ≠ app origin / http / `@`-trick (candidate)|
|107|Token or code in query string|C|598|A07|`?access_token=`/`?code=` (code leaks via referer)|
|108|OIDC id_token weak (alg/claims)|C|347|A02|apply §7 JWT checks to id_token|
|109|Missing nonce (implicit/hybrid)|?|287|A07|no nonce → replay|
|110|Verbose OAuth error leak|?|209|A05|`error_description` discloses internals|

## 10. SAML
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|111|SAMLResponse without signature|?|347|A07|decoded XML lacks `<ds:Signature>` on Response/Assertion|
|112|Assertion NotOnOrAfter past/wide/missing|?|613|A07|conditions window expired/absent (needs capture time)|
|113|SAML over cleartext / token in URL|C|319|A02|`SAMLResponse=`/`SAMLart=` in query over http|
|114|Sensitive attributes in assertion|?|312|A02|PII/roles in cleartext `<AttributeStatement>`|
|115|Weak SAML signature algorithm|C|327|A02|`SignatureMethod` SHA-1/RSA-SHA1|
|116|XSW / comment-injection surface|i|347|A08|multiple Assertion/Response elements or NameID comments|

## 11. Secrets, keys & credentials (content)
Ship the **gitleaks** (MIT) prefix corpus (~220 providers) + **detect-secrets** (Apache) wholesale; don't port trufflehog verification code. Each is one finding family.
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|117|Cloud provider key|C|798|A02|AWS `AKIA/ASIA…`, GCP `AIza`/`GOCSPX-`/SA-JSON, Azure keys/SAS, DO `dop_v1_`, etc.|
|118|SaaS/API token (prefixed)|C|798|A02|Stripe `sk_live_`, GitHub `ghp_`, Slack `xox*`, SendGrid `SG.`, OpenAI/Anthropic `sk-…`, +~200 more|
|119|Private key / cert material|C|321|A02|`-----BEGIN … PRIVATE KEY-----`, PGP block, PuTTY key, PFX magic|
|120|DB / service connection string|C|798|A02|`postgres://`/`mysql://`/`mongodb://`/`redis://` with `user:pass@`, `AccountKey=`, `jdbc:`|
|121|Generic high-entropy secret|?|798|A02|`secret/token/key/password=` + high-Shannon value; placeholder allowlist + entropy gate|
|122|Hardcoded password in body|?|798|A02|`"password":"…"`, `user id=…;password=…`|
|123|API key / secret in query string|C|598|A09|`?api_key=`/`?token=`/`?sig=` (logged, referer-leaked)|
|124|Secret reflected in response|?|200|A02|a request secret value echoed in the response body|
|125|Secret in Referer leak|?|598|A02|prior-page token carried in Referer to another host|

## 12. PII / regulated data (checksum-gated)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|126|Credit-card PAN|C|311|A02|brand regex + **Luhn**|
|127|PAN+CVV together|C|311|A02|PAN + `cvv/cvc` field (PCI)|
|128|Track1/2 magstripe|C|311|A02|`%B…^…?`/`;…=…?`|
|129|US SSN|?|359|A02|`\d{3}-\d{2}-\d{4}` gated on `ssn` keyword|
|130|Canadian SIN|?|359|A02|9 digits + Luhn, keyword-gated|
|131|IBAN|C|359|A02|country regex + **mod-97**|
|132|US bank routing/ABA|?|359|A02|9 digits + ABA checksum|
|133|Email address|i|359|A01|only flag in bulk/export responses|
|134|Phone number|i|359|A01|E.164/NANP (high FP)|
|135|Passport/gov ID|?|359|A02|keyword-gated field + value|
|136|Date of birth|?|359|A02|`dob`/`birth` field + date|
|137|Health data markers|?|359|A02|ICD-10, `patient_id`/`mrn`/`npi`|
|138|Precise geolocation|i|359|A01|`lat`+`lng` precise coords in user data|
|139|MAC / IMEI|i|359|A01|MAC regex / 15-digit IMEI+Luhn|

## 13. Information disclosure
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|140|Server/tech version banner|C|497|A05|`Server`/`X-Powered-By`/`X-AspNet(-Mvc)-Version` with version|
|141|Verbose/internal diagnostic headers|?|497|A05|`X-Backend-Server`/`X-Debug*`/`X-Runtime`|
|142|Private/internal IP disclosure|?|497|A05|RFC1918/127./169.254 in body/headers|
|143|Internal hostname disclosure|?|497|A05|`*.internal`/`*.local`/non-public FQDN|
|144|Absolute path / filesystem disclosure|?|200|A05|`/var/www/`, `C:\inetpub\` in output|
|145|Stack trace / framework debug page|C|209/215|A05|Java/.NET/PHP/Python/Ruby/Node traces; Werkzeug/Django DEBUG/Whoops/YSOD|
|146|Application/verbose error message|?|209|A05|500 with internal detail|
|147|Directory listing|C|548|A05|`Index of /` / autoindex markup|
|148|Source code disclosure|C|540|A05|raw `<?php`/`<% %>`/servlet where HTML expected|
|149|HTML/JS comment with sensitive info|?|615|A05|comments w/ creds/TODO/internal URLs/keys|
|150|HTML comments inventory|i|615|A05|any `<!-- -->` (off by default)|
|151|Hash disclosure|i|200|A02|MD5/SHA/NTLM/bcrypt patterns (ETag FPs)|
|152|Unix timestamp disclosure|i|497|A05|epoch-range integers (high FP)|
|153|EXIF/geo in served image|i|200|A02|GPS/EXIF in JPEG/PNG|
|154|Spoofable client-IP reflected|?|348|A05|request `X-Forwarded-For` reflected/trusted in body|
|155|WSDL/SOAP description exposed|C|200|A05|`?wsdl`/`<wsdl:definitions>`|

## 14. Exposed files & paths (fire on observed responses / project history)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|156|Exposed `.git`|C|527|A05|`/.git/config` `[core]`, `/.git/HEAD` `ref:`|
|157|Exposed `.svn`/`.hg`/`.bzr`|C|527|A05|`/.svn/entries`, `/.hg/requires`|
|158|Exposed `.env`|C|538|A05|`/.env` with `APP_KEY=`/`DB_PASSWORD=`|
|159|`.DS_Store`|C|538|A05|magic `\0\0\0\1Bud1`|
|160|Backup/temp/source file served|?|530|A05|`.bak/.old/.orig/.swp/~/.zip/.sql` as text|
|161|Source maps exposed|C|540|A05|`sourceMappingURL` + `{"version":3,"sources":`|
|162|Config files served|?|538|A05|`web.config`/`.htpasswd`/`appsettings.json`/`settings.py`/`docker-compose.yml`|
|163|CI/CD & build metadata|?|200|A05|`.gitlab-ci.yml`/`Jenkinsfile`/`*.lock` (dep versions → §16)|
|164|Dependency manifests exposed|?|200|A05|`package.json`/`composer.json`/`requirements.txt`|
|165|Log/debug files served|?|532|A09|`error_log`/`laravel.log`/`npm-debug.log`|
|166|DB dumps / data files|C|538|A05|`.sql`/`dump.sql`/`database.sqlite`|
|167|Cloud credential files|C|538|A05|`/.aws/credentials`/`.s3cfg`/`.boto`|
|168|Core/heap dumps|C|528|A05|`/heapdump`, hprof `JAVA PROFILE`, core magic|
|169|phpinfo()|C|200|A05|`<title>phpinfo()</title>`|
|170|server-status/server-info|C|200|A05|`Apache Server Status`/`nginx_status`|
|171|Spring Boot Actuator|C|200|A05|`/actuator/env`/`/heapdump`/health JSON|
|172|Swagger/OpenAPI/API docs|?|200|A05|`swagger-ui`/`"openapi":"3`/`/v2/api-docs`|
|173|crossdomain/clientaccesspolicy|—|—|—|*(dup of #35 — dedupe, don't double-count)*|
|174|`.well-known` leaks|i|200|A05|openid-configuration internal issuer, app-site-association internal routes|
|175|robots.txt/sitemap sensitive paths|i|200|A05|`Disallow:` to `/admin`,`/backup`|
|176|Editor/IDE artifacts|C|538|A05|`/.vscode/`/`/.idea/workspace.xml`/`.project`|
|177|WEB-INF / server internals served|C|538|A05|`/WEB-INF/web.xml` etc. returned|

## 15. Default content & management interfaces
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|178|Default web-server welcome page|C|1188|A05|`Apache2 Ubuntu Default Page`/`Welcome to nginx!`/IIS/Tomcat default|
|179|Default/sample apps|C|1188|A05|Tomcat `/examples`,`/manager/html`, JBoss `/jmx-console`, phpMyAdmin setup|
|180|Install/setup wizard reachable|?|1188|A05|`wp-admin/install.php`, `/install.php`, Magento `/setup/`|
|181|Admin/login panel observed|?|284|A05|`/admin`,`/wp-login.php`, Grafana/Jenkins/Kibana login|
|182|Default-credential hint page|?|1392|A07|vendor default-cred panels (router/printer/camera UIs)|
|183|Test/debug pages|?|489|A05|`/test.php`,`/info.php`, Symfony `/_profiler`, Rails `/rails/info`|

## 16. Technology & version fingerprinting → known CVEs
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|184|Technology fingerprint (substrate)|i|200|A05|Server/X-Powered-By/meta-generator/cookie-name/JS-global/favicon-hash/CMS-path → tag host|
|185|Vulnerable JS library → CVE|?|1104|A06|retire.js uri/filename/content-version/filehash → CVE ranges|
|186|Outdated server/app → CVE|?|1035|A06|Apache 2.4.49, nginx<x, Jira/GitLab/Jenkins/WordPress version → CVE (probabilistic — "version suggests")|
|187|EOL/unmaintained component (library OR runtime), even with **no CVE**|?|1104/1329|A06|JS libs: jQuery 1.x/2.x, AngularJS (EOL 2022), Moment.js, Backbone, Bower; runtimes: PHP≤7.x, Python 2, Java 6/7, Node EOL, old .NET / ASP classic — via src/version string/banner/meta|
|188|WAF/CDN/LB fingerprint|i|200|A05|cf-ray/Incapsula/Akamai/AWSALB markers|
|189|ETag inode disclosure|i|200|A05|Apache `ETag "inode-size-time"`|

## 17. HTTP methods & protocol structure
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|190|Dangerous HTTP method observed|?|650|A05|PUT/DELETE/TRACE/TRACK/CONNECT/PATCH succeeding|
|191|TRACE enabled (XST)|C|693|A05|TRACE returns 200 echoing request|
|192|Request-smuggling precondition|?|444|A05|both Content-Length and Transfer-Encoding on one request|
|193|Obfuscated Transfer-Encoding|?|444|A05|odd casing/whitespace/duplicate TE|
|194|Duplicate Content-Length|C|444|A05|two differing CL headers|
|195|HTTP parameter pollution|?|235|A03|same param name 2+ times|
|196|Verb tampering / method override|?|650|A01|state change via GET, or `X-HTTP-Method-Override`|
|197|Host header injection/reflection|?|644|A05|Host/X-Forwarded-Host reflected into body/Location|
|198|Verbose Allow/OPTIONS method list|i|200|A05|broad method list disclosed|

## 18. Reflected input & injection indicators (candidates unless an error string)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|199|Input reflected in response|?|20|A03|param value appears verbatim in body (XSS precursor)|
|200|Reflected XSS (dangerous context)|?|79|A03|value reflected unencoded into HTML/JS/attr context|
|201|Reflected header injection / CRLF|?|113|A03|param value in a response header; escalate if raw CR/LF survive|
|202|Open redirect (reflected Location)|?|601|A01|3xx Location equals/contains a param value|
|203|Reflected into Content-Disposition filename|?|79/113|A03|filename param reflected in header|
|204|Suspicious input transformation|?|20|A03|`${7*7}`→`49`, quote-mangling (SSTI/SQLi tell)|
|205|SQL error signature|C|89|A03|ORA-/`SQL syntax`/`SQLSTATE`/`Unclosed quotation`/sqlite/pg/mssql strings|
|206|NoSQL error signature|?|943|A03|`MongoError`/`CastError`/`$where`|
|207|LDAP error signature|C|90|A03|`javax.naming.NamingException`/`LDAPException`|
|208|XPath error signature|C|643|A03|`XPathException`/`MS.Internal.Xml`|
|209|OS-command error signature|?|78|A03|`sh: 1:`/`command not found`/`not recognized as an internal`|
|210|XXE/XML parser error|C|611|A05|`DOCTYPE is disallowed`/`SAXParseException`/`Entity … not defined`|
|211|SSTI render error|C|1336|A03|`jinja2.exceptions`/`TemplateSyntaxError`/`freemarker.core`/`Twig_Error`|
|212|Deserialization error|C|502|A08|`InvalidClassException`/`ObjectInputStream`/`unserialize()`/pickle errors|

## 19. Serialized & dangerous content
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|213|Java serialized object|C|502|A08|`rO0AB`/`\xac\xed\x00\x05`, java-serialized content-type|
|214|PHP serialized object|?|502|A08|`O:<n>:"…":{`, `a:<n>:{`|
|215|Python pickle|?|502|A08|`\x80\x04`, `__reduce__`, `cos\nsystem`|
|216|.NET BinaryFormatter / ViewState no-MAC|?|502|A08|`AAEAAAD/////`, `__VIEWSTATE` without MAC|
|217|Ruby Marshal / YAML|C|502|A08|`\x04\x08`, `!ruby/object:`|
|218|XML with DOCTYPE/DTD (XXE indicator)|?|611|A05|`<!DOCTYPE`/`<!ENTITY`/`SYSTEM "file://`|
|219|Multipart polyglot upload|?|434|A05|image part whose bytes start `<?php`/`<script`/`<svg`|

## 20. Suspicious parameter candidates (all [?], default-off)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|220|Open-redirect param|?|601|A01|name∈{url,next,redirect,dest,return,continue,goto} w/ URL value|
|221|SSRF param|?|918|A10|name∈{url,uri,host,callback,webhook,proxy,image,domain,fetch} w/ URL/host|
|222|LFI/path-traversal param|?|22|A01|name∈{file,path,template,page,include}; escalate on `../`/`%2e%2e`/`file://`/`%00`|
|223|SSTI marker in value|?|1336|A03|value contains `{{ }}`/`${ }`/`#{ }`/`<%= %>`|
|224|OS-command param|?|78|A03|name∈{cmd,exec,run,ping}; escalate on `;`/`|`/`` ` ``/`$(`|
|225|Deserialization param|?|502|A08|serialized/base64 blob in data/state/object/payload|
|226|Mass-assignment param|?|915|A08|client body carries `role/isAdmin/permissions/account_id/verified/price`|
|227|IDOR/BOLA id|?|639|A01|raw sequential/numeric/GUID object id in path/query|
|228|Debug/admin toggle param|?|489|A05|`debug=`/`test=`/`admin=`/`trace=` present|
|229|Cloud-metadata reference|?|918|A10|`169.254.169.254`/`metadata.google.internal`/`100.100.100.200` present (surface, not confirmed)|
|230|Prototype-pollution param shape|?|1321|A03|`__proto__`/`constructor[prototype]` keys (presence, not confirmed)|

## 21. GraphQL
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|231|GraphQL endpoint detected|i|200|A05|`/graphql`, body `{"query":`|
|232|Introspection enabled|C|200|A05|response returns populated `__schema`|
|233|Field-suggestion leakage|C|200|A05|error `Did you mean "<field>"?`|
|234|Verbose GraphQL errors|C|209|A05|resolver paths/DB errors in `errors[]`|
|235|Query batching|?|770|A04|JSON array of operations|
|236|Alias-based batching|?|770|A07|many aliases of same op (brute-force/rate-limit bypass)|
|237|Deep/nested query (DoS shape)|?|770|A04|high nesting/cyclic selection|
|238|GET-based GraphQL (CSRF surface)|?|352|A01|`GET ?query=`|
|239|Unauth mutation succeeding|?|862|A01|`mutation{}` 2xx with no auth header|

## 22. JSONP / XSSI (your explicit example)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|240|JSONP endpoint exposes data|C|942|A05|`callback`/`jsonp`/`cb` param reflected, `application/javascript`, body `cb(...)`|
|241|JSONP user-controlled callback (XSS)|?|79|A03|callback name reflected unvalidated into JS|
|242|XSSI of sensitive data|?|200|A01|script-loadable JS/JSON with secrets, no anti-XSSI guard|
|243|JSON served as sniffable/wrong type|C|79/16|A03|JSON as `text/html`, no nosniff|

## 23. CSRF
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|244|Missing anti-CSRF token on state-change|?|352|A01|cookie-auth POST/PUT/DELETE, no token field/header, no SameSite protection|
|245|CSRF token in GET/URL|C|352|A01|`csrf`/`_token`/`authenticity_token` in query|

## 24. Client-side & content (from HTML/JS bodies)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|246|Cross-domain script include (no SRI)|?|829|A08|external `<script src>` without integrity|
|247|SRI missing (script/stylesheet)|?|353|A08|cross-origin resource lacks integrity|
|248|Reverse tabnabbing|i|1022|A05|`target="_blank"` without rel=noopener|
|249|DOM XSS sink present|?|79|A03|`document.write`/`innerHTML=`/`eval(`/`setTimeout("…")`/`new Function(`|
|250|DOM XSS source→sink|?|79|A03|`location.hash`/`document.URL`/`name` feeding a sink|
|251|DOM open-redirect sink|?|601|A01|`location=`/`location.assign(` from hash/search/param|
|252|postMessage without origin check|?|345|A08|`addEventListener('message')` with no origin check|
|253|postMessage to wildcard target|?|345|A05|`.postMessage(data,'*')`|
|254|`javascript:`/`data:` sink|?|79|A03|`.href`/`.src` set to javascript:/data:text/html from input|
|255|Browser storage of token/PII|?|922|A07|`localStorage.setItem` with token/PII-looking key|
|256|DOM cookie manipulation|?|565|A04|source → `document.cookie`|
|257|Known-malicious/abandoned script host|C|829|A08|src host in curated bad list (e.g. polyfill.io)|
|258|Insecure iframe (no sandbox)|?|1021|A05|3rd-party iframe without sandbox|
|259|Relative Path Overwrite candidate|?|20|A03|relative stylesheet refs + path URL + no nosniff|
|260|Sensitive form via GET|?|598|A04|`<form method=get>` with password/sensitive inputs|
|261|Autocomplete on sensitive non-password field|i|522|A07|CC/SSN field without autocomplete off|
|262|Cross-domain Referer leakage|?|200|A01|outbound link/image while URL carries token/session|
|263|Inline JS secrets/endpoints|?|200|A05|API keys/internal URLs/debug flags in served JS (→ §11)|

---

## 24b. Net-new from the adversarial completeness passes (two agents, deduped)
Both agents independently confirmed the above is ~95% complete; these are the genuine gaps.

### Headers / policy
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|265|**NTLM/Negotiate leaks internal AD identity** ⚡|C|200|A05|`WWW-Authenticate: NTLM <b64>` Type-2 (starts `TlRMTVNTUAAC`) decodes to NetBIOS/DNS domain+host, forest, OS — offline decode of an observed 401. Strongest single add.|
|266|Server-Timing backend leak|i|200|A05|backend/db/cache metric names or timings on unauth resp|
|267|NEL / Report-To / Reporting-Endpoints internal collector|i|200|A05|reporting endpoint is an internal/non-public host|
|268|Via / Alt-Svc / Link-preload internal host disclosure|i|497|A05|internal hostname in `Via`/`Alt-Svc`/`Link: rel=preload/preconnect`|
|269|`Timing-Allow-Origin: *`|i|200|A05|opens cross-origin resource timing (XS-Leaks)|
|270|Permissions-Policy grants sensitive feature to `*`|i|693|A05|e.g. `geolocation=*` (distinct from *missing* #19)|
|271|CSP delivered via `<meta>` only|i|693|A05|`<meta http-equiv=CSP>` → frame-ancestors/sandbox/report-uri silently ignored|
|272|CSP missing `form-action`|?|693|A05|not covered by default-src (form-hijack)|
|273|CSP missing Trusted-Types|i|79|A05|no `require-trusted-types-for 'script'`|
|274|CSP nonce weak/reused|?|330/693|A05|nonce reused across responses / <128-bit / predictable (needs history)|
|275|Clear-Site-Data absent on logout|i|613|A05|logout 200 doesn't clear cookies/storage|
|276|Obsolete/edge hardening headers|i|16/693|A05|bundle: `Expect-CT`/`Public-Key-Pins` present (obsolete); `Accept-CH` over-broad; `Origin-Agent-Cluster`/`Document-Policy`/`X-DNS-Prefetch-Control`/`X-Permitted-Cross-Domain-Policies` missing|

### CORS
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|277|Reflected ACAO without `Vary: Origin` + cacheable|?|346|A05|CORS cache poisoning|
|278|Private Network Access CORS allowed|?|346|A05|`Access-Control-Allow-Private-Network: true`|

### API security (OWASP API Top 10)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|279|Deprecation/Sunset header on live endpoint|i|477|A09|`Deprecation: true`/`Sunset:` still serving|
|280|API version sprawl / internal endpoints|i|1059|A05|`/v1 /v2 /internal /beta` of same resource in history|
|281|Missing rate-limit headers on API family|i|770|A04|no `RateLimit*`/`Retry-After` (weak; you asked)|
|282|Excessive data exposure / BOPLA fields|?|213|A01|JSON object returns `password_hash`/`is_admin`/`salt`/`ssn`/`_id` beyond need|
|283|Password hash in response body|?|522|A04|`$2a$`/`$2b$`/`$argon2`/PBKDF2/32-hex NTLM in a user object|
|284|SCIM user endpoint exposing identities|?|200|A01|`application/scim+json`, `/scim/v2/Users`|
|285|WordPress REST user enumeration|?|200|A01|`/wp-json/wp/v2/users` returns id/name/slug array (direct dump, not diff-based)|

### Protocols / content types
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|286|gRPC / gRPC-Web endpoint + verbose `grpc-message`|?|200|A05|`Content-Type: application/grpc(-web)`, `grpc-status`/`grpc-message`|
|287|OData endpoint / `$metadata` schema|?|200|A05|`OData-Version` header, `?$metadata` EDMX, `$filter/$expand`|
|288|XML-RPC endpoint reachable (+`X-Pingback`)|?|918|A10|`xmlrpc.php`/`<methodResponse>` (SSRF/brute amplification)|
|289|Server-Sent Events stream|i|200|A05|`Content-Type: text/event-stream` unauth|
|290|Protobuf body (non-gRPC)|i|200|A05|`application/x-protobuf` fingerprint|

### Exposed infra / data services (the panel+API family)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|291|Open cloud-storage bucket listing|C|266|A05|`<ListBucketResult`(S3)/`<EnumerationResults`(Azure)/GCS list XML|
|292|Prometheus `/metrics` exposed|C|200|A05|`text/plain` with `# HELP`/`# TYPE` lines|
|293|Unauth infra/data-service API — FAMILY|C/?|200|A05|Elasticsearch `"You Know, for Search"`, etcd `{"etcdserver":`, Consul `/v1/kv`, k8s `{"kind":"APIVersions"`, Docker `/version`, Kong admin, RabbitMQ `/api/overview`, Go `/debug/pprof/`, Node inspector `/json`, Firebase RTDB `.json`, Harbor/MinIO/Airflow/Spark/Hadoop — build from nuclei exposed-panels|
|294|Subdomain-takeover fingerprint|?|350|A05|dangling-service response strings (can-i-take-over-xyz corpus)|

### Secrets / config files (extend §11/§14)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|295|`terraform.tfstate`/`.tfvars` exposed|C|538|A05|`"terraform_version"` JSON — plaintext secrets inside|
|296|kubeconfig / Docker `config.json` auth|C|538|A05|kube `apiVersion: v1`+tokens, or `"auths":{…"auth":"<b64>"}`|
|297|Cred-bearing dotfiles|C|538|A05|`.npmrc` `_authToken`, `.pypirc`, `.netrc`, `.git-credentials`, `.bash_history`|
|298|App config with DB creds|C|538|A05|`wp-config.php`, Joomla `configuration.php`, Magento `local.xml`, Jenkins `credentials.xml` (enriches #162)|
|299|`.pac` proxy auto-config|?|200|A05|`function FindProxyForURL` + internal hosts|
|300|Firebase config / open RTDB URL|?|200|A05|`databaseURL:"https://*.firebaseio.com"` config object in JS|
|301|Sentry/Rollbar DSN in JS|?|—|A09|`https://<key>@o<org>.ingest.sentry.io/<proj>` (verify not already in gitleaks corpus)|
|302|Analytics/admin write keys|?|798|A02|Segment write key, Mixpanel token, **Algolia admin** (not search) key|
|303|Hardcoded crypto IV/salt/key in JS|?|329/330|A02|literal `iv:`/`salt:`/key with CryptoJS/WebCrypto|
|304|Cloud-storage bucket URL reference|i|200|A05|`s3.amazonaws.com/<bucket>`/`storage.googleapis.com`/`*.blob.core.windows.net` (open-bucket/SSRF lead)|
|305|Crypto wallet seed/mnemonic|?|312|A02|BIP-39 12/24-word mnemonic, `xprv`|

### Client-side (HTML/JS)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|306|Import map → untrusted cross-origin module|?|829|A08|`<script type="importmap">` to external CDN|
|307|SRI silently unenforced|?|353|A08|`integrity` on cross-origin resource **without `crossorigin` attr**; or `modulepreload` no integrity (refines #247)|
|308|SRI weak hash|i|328|A08|`integrity="sha1-…"`/md5|
|309|Credentialed fetch/XHR to third-party|?|200|A01|`fetch(...,{credentials:'include'})` to cross-origin host|
|310|Service-worker broad scope|?|16|A05|`register('/sw.js',{scope:'/'})` + broad `Service-Worker-Allowed`|
|311|DOM clobbering markers|?|79|A03|sink reads `document.<name>`/`window.<name>` (noisy)|

### Serialized formats (extend §19)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|312|AMF / BlazeDS endpoint|?|502|A08|`Content-Type: application/x-amf` (Flex/BlazeDS deserialization)|
|313|GWT-RPC serialized payload|i|502|A08|`text/x-gwt-rpc`, `|`-delimited `7|0|…`, `//OK`/`//EX`|
|314|node-serialize payload|C|502|A08|marker `_$$ND_FUNC$$_` in a body value|

### Output handling / PII (extend §12/§18)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|315|CSV/formula injection in export|?|1236|A03|`text/csv` cell begins `= + - @`/tab/CR from user input|
|316|Reflected File Download (RFD)|?|494|A03|reflected content + `Content-Disposition: attachment` permissive `.bat/.cmd` name (extends #203)|
|317|One-time token in URL|?|598|A07|`reset_token=`/`verify=`/`invite=` magic-link in path/query/Referer|
|318|Sensitive custom auth header over cleartext|C|319|A02|`X-Api-Key`/`apikey`/`X-Auth-Token` on `http://` (beyond Bearer #63)|
|319|Additional regulated PII|?|359|A02|driver's licence, VIN, tax ID (EIN/VAT/TIN), biometric templates (`faceprint`/`voiceprint`)|

### GraphQL / dev consoles (extend §21)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|320|GraphiQL / Playground / Altair IDE exposed|?|200|A05|IDE HTML at `/graphql` (distinct from introspection #232)|
|321|Apollo tracing / `extensions.tracing`|i|200|A05|resolver timings/paths in response `extensions`|

### Legacy / enterprise surface (extend §15/§182)
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|322|Enterprise app surface/fingerprint|?|200|A05|ColdFusion `CFID/CFTOKEN`/cfdebug, Struts `S2-`/OGNL, WebLogic `/console`//`wls-wsat`, AEM `/crx`//`system/console`, SharePoint `MicrosoftSharePointTeamServices`, Citrix/NetScaler `/vpn/`, SAP `/sap/bc/`/`MYSAPSSO2`, Lotus Domino `names.nsf`, DotNetNuke|
|323|Device/BMC default-admin panels|?|1392|A07|iLO/iDRAC/IPMI/NAS/VoIP/router/printer/camera login fingerprints (enriches #182)|

### 26. Known-secret leads (detect the artifact, refer to badsecrets)

All `info` (default-off). Each passively detects the artifact a framework signs/encrypts with a machine/secret key and points at the matching [badsecrets](https://github.com/blacklanternsecurity/badsecrets) module to confirm the key offline (RCE or auth bypass if known). We do **not** bundle key lists or crack these — badsecrets does, run outside Caido. JWT is omitted (Rummage cracks JWTs natively, §7/§8). Signatures are specific (cookie/param/path name or distinctive prefix), not badsecrets' loose crack-regexes.

| Check | CWE | OWASP | Signal | badsecrets module |
|--|--|--|--|--|
|`known-secret-aspnet-viewstate`|321|A02|`__VIEWSTATE`/`__COMPRESSEDVIEWSTATE`/`__VSTATE` field|aspnet_viewstate, aspnet_compressedviewstate|
|`known-secret-aspnet-resource`|321|A02|`(Web|Script)Resource.axd?d=`|aspnet_resource|
|`known-secret-telerik-dialog`|321|A02|`Telerik.Web.UI`/`DialogHandler.aspx`/`SerializedParameters`|telerik_encryptionkey, telerik_hashkey|
|`known-secret-jsf-viewstate`|321|A02|`javax`/`jakarta.faces.ViewState` field|jsf_viewstate|
|`known-secret-shiro-rememberme`|321|A02|`rememberMe` cookie|shiro_rememberme|
|`known-secret-ltpa`|321|A02|`LtpaToken`/`LtpaToken2` cookie|ltpa_token|
|`known-secret-peoplesoft-pstoken`|321|A02|`PS_TOKEN` cookie|peoplesoft_pstoken|
|`known-secret-nextauth`|321|A02|`next-auth`/`authjs.session-token` cookie or 5-part JWE|nextauth|
|`known-secret-flask-cookie`|321|A02|`session` cookie, dotted base64url|flask_signedcookies|
|`known-secret-django-cookie`|321|A02|`sessionid` cookie, `:`-delimited HMAC shape|django_signedcookies|
|`known-secret-laravel-cookie`|321|A02|cookie value starts `eyJpdi` (`{"iv":`)|laravel_signedcookies|
|`known-secret-express-cookie`|321|A02|`*.sig` cookie, or `s%3A` value|express_signedcookies_cs/es|
|`known-secret-rails-cookie`|321|A02|`BAh…--…` Marshal, or `_session` `data--sig`|rails_secretkeybase, rack2_signedcookies|
|`known-secret-yii2-cookie`|321|A02|cookie value `^[0-9a-f]{64}a%3A`|yii2_signedcookies|
|`known-secret-symfony-fragment`|321|A02|`/_fragment…_hash=` URL|symfony_signedurl|
|`known-secret-globalprotect`|321|A02|`/global-protect/` portal|globalprotect (active)|

---

## 25. Explicitly OUT — not reliably passive (don't promise these)
- Blind/2nd-order/time-based injection (SQLi/SSRF/cmd/XXE-OOB) — only the candidate param survives.
- Request smuggling *confirmation* (timing/desync) — we flag only the CL+TE precondition.
- IDOR/BOLA, mass assignment, broken function-level authz *confirmation* — need cross-session/role diffing (candidate only; possible future "auth-diff" mode).
- User/account enumeration, login error differential — need valid-vs-invalid comparison.
- Logout/session-invalidation, CSRF-token rotation/predictability — need before/after pairs.
- Rate-limiting / brute-force exposure — not visible in a pair.
- Business-logic flaws (price tampering, workflow bypass, coupon/OTP reuse, races).
- Cache-poisoning *confirmation* (unkeyed-input proof) — flag only cacheable+reflected-unkeyed-header.
- TLS cipher/protocol/cert validity — needs the handshake, not the HTTP pair.

## Data to bundle (maintenance, not checks)
- JWT weak-secret wordlist (wallarm jwt-secrets) + framework default-key sets (badsecrets coverage, **reimplemented**, not copied — AGPL).
- gitleaks (MIT) + detect-secrets (Apache) regex corpora.
- retire.js `jsrepository.json` + a server/app version→CVE table + favicon-hash DB.
All need periodic refresh; version→CVE hits are probabilistic ("version suggests").

## 0.2.0 additions — passive-gap parity with caido-community/scanner
Net-new checks closing the passive gaps found comparing against caido-community/scanner.
| # | Check | id | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|--|
|§11|Azure Storage account key|`secret-azure-storage-key`|C|798|A02|`AccountKey=`/`…Key` label within 25 chars of an 86–88-char base64 (Azurite emulator key allow-listed)|
|§11|Azure AD client secret|`secret-azure-ad-client-secret`|C|798|A02|Microsoft `<digit>Q~` secret format|
|§11|Firebase project config|`secret-firebase-config`|C|200|A05|web `appId` (`1:<num>:web:<hex>`) or RTDB URL (`*.firebaseio.com`/`*.firebasedatabase.app`); apiKey is public-by-design — verify Security Rules|
|§1|CSP allow-lists a bypass host|`csp-allowlisted-scripts`|C|693|A05|script-src host ∈ Google CSP-Evaluator JSONP/Angular set (eval-gated hosts need `'unsafe-eval'`)|
|§1|CSP unknown directive|`csp-malformed-syntax`|C|693|A05|a directive name not in the CSP3 set (typo → silently ignored)|
|§1|CSP untrusted script source|`csp-untrusted-script`|C|693|A05|script-src has `*` or a bare scheme (`http:`/`https:`/`data:`/`blob:`)|
|§1|CSP untrusted style source|`csp-untrusted-style`|i|693|A05|style-src has `*` or a bare scheme (candidate; inline style often intentional)|
|§13|Possible dangling service (subdomain takeover)|`takeover-dangling-service`|i|284|A05|body carries a provider's distinctive unclaimed-resource string; passive = no CNAME, so a lead to verify|
