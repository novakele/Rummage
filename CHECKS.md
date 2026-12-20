# Rummage — passive HTTP check catalog (master list, pre-prune)

Everything flaggable from an **observed request+response pair** (Rummage sends nothing).
Synthesised from six source sweeps: OWASP WSTG, ZAP passive rules, Burp Scanner issue
definitions, nuclei/Nikto/retire.js, gitleaks/detect-secrets secret corpora, and
JWT/cookie-crypto references. This is deliberately over-inclusive — we prune from here.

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
|10|CSP missing frame-ancestors|C|1021|A05|no frame-ancestors (clickjacking gap)|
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
|21|X-XSS-Protection: 0|i|693|A05|legacy filter explicitly off|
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
|43|Session ID in URL|C|598|A07|`jsessionid`/`phpsessid`/`sid`/`sessionid` in path/query|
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
|60|Weak crypto/signature marker|i|327|A02|known weak-sig token markers (e.g. Telerik)|

## 6. Authentication & credentials in transit
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|61|Password submitted over HTTP|C|319|A02|password field cleartext, no TLS|
|62|Basic/Digest auth over HTTP|C|319|A02|`Authorization: Basic`/`WWW-Authenticate: Basic` on http|
|63|Bearer token over HTTP|C|319|A02|`Authorization: Bearer` on http|
|64|Credentials in URL/query|C|598|A02|`password=`/`pwd=` in query|
|65|Userinfo in URL|C|522|A02|`https://user:pass@host`|
|66|Password submitted via GET|C|598|A04|password param with method=GET|
|67|Password reflected in later response|?|200|A04|a submitted password value appears in a response body|
|68|Password field autocomplete on|i|522|A07|`type=password` without autocomplete off/new-password|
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
|173|crossdomain/clientaccesspolicy|C|942|A05|(see §2)|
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
|187|EOL/unmaintained JS library|?|1104/1329|A06|lib at an end-of-life version even with **no CVE**: jQuery 1.x/2.x, AngularJS (1.x, EOL 2022), Moment.js (legacy/deprecated), Backbone, Bower-delivered libs, Flash/Silverlight widgets|
|187b|EOL/unsupported runtime/platform|?|1104/1329|A06|PHP≤7.x, Python 2, Java 6/7, Node EOL, old .NET, ASP classic — via banner/meta/path|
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
|229|Cloud-metadata reference|C|918|A10|`169.254.169.254`/`metadata.google.internal`/`100.100.100.200`|
|230|Prototype-pollution param shape|C|1321|A03|`__proto__`/`constructor[prototype]` keys in input|

## 21. GraphQL
| # | Check | Tier | CWE | OWASP | Signal |
|--|--|--|--|--|--|
|231|GraphQL endpoint detected|i|—|—|`/graphql`, body `{"query":`|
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
