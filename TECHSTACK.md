# Rummage — Technology-Stack Detection Catalog (HTTP fingerprinting)

> Agent-generated catalog (swarm, overnight). NOT verified live. Passive (P) =
> from observed traffic, sends nothing. Active (A) = 1–few sent requests, behind
> the Active toggle, targeted (only confirm-paths for techs passive already
> suspects). Every detection yielding `product+version` feeds EOL enrichment.
> Banners (`Server`/`X-Powered-By`) are spoofable → Med at best unless corroborated
> by error pages, cookie names, path structure, or favicon hash. Emit confidence
> per-signal and **combine** (several Med → High).

## 1. Web servers
Apache `Server: Apache/2.4.58` (+`<address>` footer on error pages = version even when
banner stripped); nginx `nginx/1.25.3` (hidden → `<center>nginx</center>` 404 body);
IIS `Microsoft-IIS/10.0` (+`X-AspNet*` headers); LiteSpeed `X-LiteSpeed-Cache`; OpenResty
`openresty/x`; Caddy (no Server by default); lighttpd; Tengine; GWS/ATS `ATS/9.1`.
**Header order/casing classifier** distinguishes Apache/nginx/IIS when banners stripped.

## 2. App servers
Tomcat `Server: Apache-Coyote/1.1` (version in error-page footer `Apache Tomcat/9.0.83`);
Jetty `Jetty(11.0.18)`; Gunicorn `gunicorn/21.2.0`; Puma/Unicorn/thin (Ruby); uWSGI;
Kestrel (.NET, no version); WEBrick `WEBrick/1.7.0 (Ruby/3.2.0)`; **Werkzeug
`Werkzeug/3.0.1 Python/3.11.5` = Flask dev server in prod → finding**; WildFly/JBoss/
WebLogic/WebSphere (version in banner/error); GlassFish/Payara; Phusion Passenger
`Phusion_Passenger/6.0.18`; waitress.

## 3. Languages / runtimes
PHP `X-Powered-By: PHP/8.2.12` or `PHPSESSID` cookie (`.php` paths); Python `Python/3.11`
in Server/Werkzeug; Ruby in WEBrick/thin banner; Java `JSESSIONID` cookie + `.jsp`/`.do`/
`.action`; Node `X-Powered-By: Express` + `connect.sid`; .NET `X-AspNet-Version`
(=CLR), `ASP.NET_SessionId`, `__VIEWSTATE`; .NET Core `.AspNetCore.*` cookies; **Go exact
`404 page not found\n` body**; Perl `.cgi`/`mod_perl`; ColdFusion `CFID`/`CFTOKEN`/`.cfm`.

## 4. Frameworks (version signals bolded)
Django `csrftoken`+`sessionid` cookies, `/admin/`, DEBUG traceback=version; Flask `session`
itsdangerous cookie + Werkzeug; Rails `_app_session`, `X-Runtime`, **`/rails/info/properties`
(dev)**; Laravel `laravel_session`+`XSRF-TOKEN`, **Ignition page=version**, `/telescope`;
Symfony `X-Debug-Token-Link: /_profiler/`, **profiler=version**; CodeIgniter `ci_session`;
Express `X-Powered-By`; Koa/Hapi/**Fastify 404 JSON** `{"message":"Route...not found",...}`;
Spring Boot **Whitelabel** `no explicit mapping for /error`, `/actuator/info`=build.version,
`/actuator/health` `{"status":"UP"}`; ASP.NET `__VIEWSTATE`/**`X-AspNetMvc-Version`**;
ASP.NET Core `.AspNetCore.Antiforgery.*`; Next.js `X-Powered-By: Next.js`, `__NEXT_DATA__`,
`/_next/static/<buildId>/`, `x-nextjs-*`; Nuxt `window.__NUXT__`, `/_nuxt/`; **Angular
`ng-version="17.0.2"` attr = exact**; React `data-reactroot`/devtools hook; Vue `data-v-<hash>`;
Svelte `svelte-<hash>`, `/_app/immutable/`; Ember; Blazor `_framework/blazor.boot.json`=
assembly versions; Remix `__remixContext`; **Astro generator meta `Astro v4.x`**; Gatsby
`/page-data/`.

## 5. CMS / e-commerce (generator meta + version endpoints)
WordPress **`<meta generator="WordPress 6.4.2">`**, `/wp-json/`, `/wp-content/`,
`wordpress_*` cookies, `Link: ...wp-json/; rel="https://api.w.org/"`; **plugin/theme
versions via `?ver=X.Y` on enqueued assets** and `style.css` `Version:` header; Drupal
**`X-Generator: Drupal 10`**, `X-Drupal-Cache`, `/core/CHANGELOG.txt`; Joomla generator,
`/administrator/manifests/files/joomla.xml`=version; Magento `X-Magento-*`, `/static/version<ts>/`,
`/magento_version`; Shopify `X-ShopId`/`X-Sorting-Hat-ShopId`/`_shopify_*` (SaaS);
WooCommerce (WP+`woocommerce_*`); PrestaShop; OpenCart `route=`+`OCSESSID`; **Ghost generator**;
TYPO3 `/typo3/`+`fe_typo_user`; Sitecore `/sitecore/`+`SC_ANALYTICS_GLOBAL_COOKIE`; AEM
`/etc.clientlibs/`,`/libs/granite/`; Strapi `X-Powered-By: Strapi`; **SharePoint
`MicrosoftSharePointTeamServices: 16.0.0.x` header = exact**; Umbraco; MediaWiki generator +
`/api.php?action=query&meta=siteinfo`; **Confluence/Jira `ajs-version-number` meta = build**.

## 6. CDNs / WAFs / edge
Cloudflare `CF-RAY`/`__cf_bm`/challenge page; Akamai `AkamaiGHost`/`X-Akamai-*`; Fastly
`X-Served-By: cache-`/`Fastly-*`; Varnish `Via: 1.1 varnish`/`X-Varnish`; Imperva `X-Iinfo`/
`incap_ses_*`; Sucuri `X-Sucuri-ID`; CloudFront `X-Amz-Cf-Id`; AWS ALB/ELB `AWSALB`/`awselb/2.0`;
API Gateway `X-Amz-Apigw-Id`/`x-amzn-RequestId`; Azure `X-Azure-Ref`/`ARRAffinity`; GCLB
`Via: 1.1 google`/`Google Frontend`; **F5 BIG-IP `BIGipServer<pool>` cookie decodes to
internal IP:port → finding**; Citrix `NSC_`/`citrix_ns_id`; Barracuda/FortiWeb;
ModSecurity (behavioural). Parse the **whole `Via`/`X-Cache` chain** (stacked proxies).

## 7. Reverse proxies / gateways
Kong `Via: kong/3.4.2`/`X-Kong-*`; Traefik `/dashboard/`; Envoy `Server: envoy`/
`X-Envoy-Upstream-Service-Time`; Istio (Envoy + `x-b3-*`); Apigee `X-Apigee-*`; HAProxy
`SERVERID`; Squid `Via: ... (squid/5.7)`; nginx Ingress; Spring Cloud Gateway `reactor-netty`.

## 8. Analytics / third-party JS
GA4/UA `gtag`/`_ga`/`G-`vs`UA-`; GTM `GTM-`; Adobe `s_cc`/`AppMeasurement.js`; Segment;
FB Pixel `_fbp`; Hotjar/FullStory/Mixpanel/Amplitude/Matomo `_pk_*`; Hubspot/Intercom/
Drift/Zendesk. (Also `Report-To`/`NEL`/CSP `report-uri` hosts reveal Sentry/Datadog/ReportURI.)

## 9. Databases via error strings (→ two findings: tech + verbose-error misconfig)
MySQL/MariaDB `You have an error in your SQL syntax`; PostgreSQL `PSQLException`/`ERROR: ...
at character`; MSSQL `SqlException`/`Incorrect syntax near`; Oracle `ORA-#####`; MongoDB
`E11000`; **Elasticsearch `X-elastic-product` + `/` root `{"version":{"number":"8.11.1"}}`**;
SQLite `SQLite3::SQLException`.

## 10. Favicon-hash fingerprinting (mmh3 / Shodan-style)
Fetch `/favicon.ico`, base64 the Shodan way (76-col + trailing `\n`), `mmh3.hash`→signed
int, match hash→product table. Also SHA-256 + perceptual hash as secondary keys. Identifies
banner-stripped appliances/panels: GitLab, Jenkins, Grafana, Jira, pfSense, Fortinet, Citrix,
VMware vCenter, phpMyAdmin, Webmin, OWA, Jupyter, Spring/Tomcat defaults (default icons = Med).
**Ship our own curated subset + user-importable lists — public mmh3 lists have murky provenance.**

## 11. SPA build tooling
webpack `self.webpackChunk<name>`/`runtime.<hash>.js`; Vite `/@vite/client`(dev)+`/assets/
index-<hash>.js`; Parcel/Rollup/esbuild; CRA `/static/js/main.<hash>.chunk.js`; `__NEXT_DATA__`/
`__NUXT__`/`__remixContext`; **source maps `.map` reachable = full source + `node_modules/
react/18.2.0/` paths → version goldmine AND a finding**; module federation `remoteEntry.js`.

## 12. Front-end libraries (EOL-prone)
jQuery filename/banner/`jQuery.fn.jquery`; jQuery UI/Migrate; Bootstrap banner `/*! Bootstrap
v5.3.2 */`; **AngularJS 1.x `angular.version.full` (EOL Jan 2022)**; Moment.js (maintenance);
Lodash `_.VERSION`; Prototype/MooTools/Dojo/ExtJS/YUI globals; D3 `d3.version`/Chart.js/Three
`THREE.REVISION`/Leaflet; Font Awesome; TinyMCE/CKEditor `CKEDITOR.version`; Swagger UI/Redoc;
**Polyfill.io reference = finding (2024 supply-chain compromise)**. Every versioned lib → EOL.

## 13. Misc high-value tells
HTTP/2-3 via `Alt-Svc: h3`; OAuth/OIDC `/.well-known/openid-configuration`; SAML `SAMLRequest`/
`/adfs/ls/`; GraphQL `/graphql`; gRPC-Web `application/grpc-web+proto`; WebSocket `Upgrade:`;
SSTI engine error pages (Jinja2/Twig/Freemarker/Velocity/Thymeleaf); cloud origin `X-Amz-*`/
`x-goog-*`/`x-ms-*`/bucket URLs; package-manager leaks `/package.json`/`composer.lock`/
`Gemfile.lock`/`yarn.lock` → exact dep versions.

## 14. Active probe set (behind toggle; 1 request each, targeted only)
`GET /favicon.ico` (hash); `/robots.txt`+`/sitemap.xml` (path leaks); `GET /<random-404>`
(error fingerprint); `GET /` no cookies (Set-Cookie fingerprint); per-candidate confirm paths
(`/wp-json/`, joomla.xml, `/core/CHANGELOG.txt`, `/actuator/info`, `/_profiler`,
`/magento_version`, `/server-status`, openid-config, `/swagger.json`); `OPTIONS /` (Allow/CORS);
odd `Accept`/`Accept-Encoding` (Vary/proxy); product root for ES/CouchDB version.
**Keep targeted — only fetch confirm-paths for passively-suspected techs; not a scanner.**

## 15. Keeping the fingerprint DB current — LICENSING (verify before bundling)
- **Wappalyzer** went commercial/closed in 2023. Only the **pre-2023 MIT snapshot**
  (`technologies/*.json`, `categories.json`, `groups.json`) is bundleable, with attribution.
  The current commercial dataset is **NOT redistributable** — do not bundle.
- **Nuclei/httpx tech templates** (ProjectDiscovery, MIT) — reusable, maintained.
- **WhatWeb** plugins are **GPL** — reference to reimplement, never copy into our (MIT) plugin.
- Favicon/FOFA/Shodan hash lists — murky provenance → ship our own curated subset.

**Architecture:** ship an MIT-snapshot-derived `fingerprints.json` normalised into Rummage's
own `{signal-type, pattern, tech, category, version-regex, passive|active, confidence}` schema
(decoupled from upstream churn), + `favicons.json` (hash→tech, provenance per entry) +
`active-probes.json` (path→pattern→tech, each toggleable). Update via a **pinned, hash-verified
bundle from the Rummage repo** (store bans live self-update) with a changelog — never live-pull
Wappalyzer. Data-driven so community PRs extend coverage without code changes. Every
`product+version` tuple → `{vendor, product, version, cpe?}` → EOL enrichment (release/EOL/latest).
Product-only hits (no version) still flag EOL-candidate products (e.g. AngularJS 1.x).

**Out of scope (named, not built):** full TLS/JA3/JA4 (needs TLS layer, not HTTP), timing-based
OS fingerprinting, multi-request active scanning (that's the vuln scanner's job).
