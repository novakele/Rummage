/**
 * §16 Technology & version fingerprinting → known CVEs, plus §24b "Legacy /
 * enterprise surface". PASSIVE only — product+version read out of observed
 * headers/cookies/body/meta/paths. One `defineCheck` per CHECKS.md row (ids
 * stable), each iterating a small data table of signals and emitting per match.
 * Every version-bearing match feeds EOL/CVE enrichment downstream (via evidence).
 *
 * Signal regexes are NON-GLOBAL on purpose: a module-level /g RegExp keeps
 * `lastIndex` between exchanges and would desync. decodeURIComponent is the only
 * decoder used (in observe); nothing here touches network/Node/DOM globals.
 */
import { defineCheck, type RunArgs } from "../define";
import { enrichEol } from "../eol";
import { hashValue, hasTextBody } from "../helpers";
import type { Check, Confidence, Observed } from "../types";

/** Where a signal is read from; exactly one key. `*Re` group 1, if any, = version. */
type Src =
  | { header: string; headerRe?: RegExp }
  | { cookie: RegExp }
  | { path: RegExp }
  | { body: RegExp }
  | { generator: RegExp };

interface Sig {
  product: string;
  /** Human source label for evidence, e.g. "Server header". */
  source: string;
  confidence: Confidence;
  where: Src;
  notes?: string[];
}

/** Cookie names seen on the request and in Set-Cookie. */
function cookieNames(o: Observed): string[] {
  return [
    ...o.reqCookies.map((c) => c.name),
    ...o.setCookies.map((c) => c.name),
  ];
}

/** `content` of every `<meta name="generator">` in an HTML body. */
function metaGeneratorContent(body: string): string[] {
  const out: string[] = [];
  const re = /<meta\b[^>]*\bname\s*=\s*["']?generator["']?[^>]*>/gi;
  for (let m = re.exec(body); m !== null; m = re.exec(body)) {
    const c = /\bcontent\s*=\s*["']([^"']*)["']/i.exec(m[0]);
    if (c?.[1] !== undefined && c[1] !== "") out.push(c[1]);
  }
  return out;
}

/** Try one signal. Returns `{version?}` on a hit (version may be absent), else undefined. */
function matchSig(o: Observed, w: Src): { version?: string } | undefined {
  if ("header" in w) {
    const v = o.resHeaders.get(w.header);
    if (v === undefined) return undefined;
    if (w.headerRe === undefined) return {};
    const m = w.headerRe.exec(v);
    return m ? { version: m[1] } : undefined;
  }
  if ("cookie" in w) {
    for (const n of cookieNames(o)) if (w.cookie.test(n)) return {};
    return undefined;
  }
  if ("path" in w) {
    const m = w.path.exec(o.path);
    return m ? { version: m[1] } : undefined;
  }
  if ("body" in w) {
    if (!hasTextBody(o)) return undefined;
    const m = w.body.exec(o.resBody);
    return m ? { version: m[1] } : undefined;
  }
  if (!o.isHtml) return undefined;
  for (const c of metaGeneratorContent(o.resBody)) {
    const m = w.generator.exec(c);
    if (m) return { version: m[1] };
  }
  return undefined;
}

/** Iterate a signal table and emit one finding per match (deduped by product+version). */
function emitTable(sigs: readonly Sig[], prefix: string, a: RunArgs): void {
  for (const s of sigs) {
    const m = matchSig(a.o, s.where);
    if (m === undefined) continue;
    const ver = m.version;
    const eol = enrichEol(s.product, ver);
    const notes = eol !== undefined ? [...(s.notes ?? []), eol] : s.notes;
    a.emit({
      dedupe: hashValue(s.product + (ver ?? "")),
      confidence: s.confidence,
      title: `${prefix}: ${s.product}${ver !== undefined ? ` ${ver}` : ""}`,
      evidence: `Detected ${s.product}${ver !== undefined ? `/${ver}` : ""} (${s.source})`,
      notes,
    });
  }
}

// --- §16/184 substrate: server/runtime/framework/CMS identity (no version → still tags host)
const substrateSigs: readonly Sig[] = [
  {
    product: "PHP",
    source: "PHPSESSID cookie",
    confidence: "medium",
    where: { cookie: /^phpsessid$/i },
  },
  {
    product: "Java (servlet container)",
    source: "JSESSIONID cookie",
    confidence: "medium",
    where: { cookie: /^jsessionid$/i },
  },
  {
    product: "Django (Python)",
    source: "csrftoken cookie",
    confidence: "medium",
    where: { cookie: /^csrftoken$/i },
  },
  {
    product: "Laravel (PHP)",
    source: "laravel_session cookie",
    confidence: "medium",
    where: { cookie: /^laravel_session$/i },
  },
  {
    product: "CodeIgniter (PHP)",
    source: "ci_session cookie",
    confidence: "medium",
    where: { cookie: /^ci_session$/i },
  },
  {
    product: "ASP.NET",
    source: "ASP.NET_SessionId cookie",
    confidence: "medium",
    where: { cookie: /^asp\.net_sessionid$/i },
  },
  {
    product: "ASP.NET Core",
    source: "AspNetCore cookie",
    confidence: "medium",
    where: { cookie: /^\.aspnetcore/i },
  },
  {
    product: "Express (Node.js)",
    source: "connect.sid cookie",
    confidence: "medium",
    where: { cookie: /^connect\.sid$/i },
  },
  {
    product: "Express (Node.js)",
    source: "X-Powered-By header",
    confidence: "medium",
    where: { header: "x-powered-by", headerRe: /Express/i },
  },
  {
    product: "ASP.NET",
    source: "X-Powered-By header",
    confidence: "medium",
    where: { header: "x-powered-by", headerRe: /ASP\.NET/i },
  },
  {
    product: "ASP.NET (CLR)",
    source: "X-AspNet-Version header",
    confidence: "medium",
    where: { header: "x-aspnet-version", headerRe: /([\d.]+)/ },
  },
  {
    product: "ASP.NET MVC",
    source: "X-AspNetMvc-Version header",
    confidence: "medium",
    where: { header: "x-aspnetmvc-version", headerRe: /([\d.]+)/ },
  },
  {
    product: "Next.js",
    source: "X-Powered-By header",
    confidence: "medium",
    where: { header: "x-powered-by", headerRe: /Next\.js/i },
  },
  {
    product: "Next.js",
    source: "/_next/ asset path",
    confidence: "medium",
    where: { path: /^\/_next\// },
  },
  {
    product: "Nuxt.js",
    source: "/_nuxt/ asset path",
    confidence: "medium",
    where: { path: /^\/_nuxt\// },
  },
  {
    product: "Angular",
    source: "ng-version attribute",
    confidence: "high",
    where: { body: /ng-version="([\d.]+)"/ },
  },
  {
    product: "React",
    source: "data-reactroot marker",
    confidence: "low",
    where: { body: /data-reactroot/ },
  },
  {
    product: "Vue.js",
    source: "data-v scoped-style marker",
    confidence: "low",
    where: { body: /data-v-[0-9a-f]{6,10}\b/ },
  },
  {
    product: "WordPress",
    source: "/wp-content/ path",
    confidence: "medium",
    where: { path: /\/wp-content\// },
  },
  {
    product: "WordPress",
    source: "meta generator",
    confidence: "high",
    where: { generator: /WordPress\s+([\d.]+)/i },
  },
  {
    product: "Drupal",
    source: "meta generator",
    confidence: "high",
    where: { generator: /Drupal\s+([\d.]+)/i },
  },
  {
    product: "Drupal",
    source: "X-Generator header",
    confidence: "medium",
    where: { header: "x-generator", headerRe: /Drupal(?:\s+([\d.]+))?/i },
  },
  {
    product: "Joomla",
    source: "meta generator",
    confidence: "high",
    where: { generator: /Joomla!?\s*-?\s*([\d.]+)?/i },
  },
  {
    product: "Ghost",
    source: "meta generator",
    confidence: "high",
    where: { generator: /Ghost\s+([\d.]+)/i },
  },
  {
    product: "Shopify (SaaS)",
    source: "X-ShopId header",
    confidence: "high",
    where: { header: "x-shopid" },
  },
];

// --- §16/185 front-end libraries with a version → retire.js-style CVE lookup
const vulnJsSigs: readonly Sig[] = [
  {
    product: "jQuery",
    source: "library banner",
    confidence: "high",
    where: { body: /jQuery\s+v(\d+\.\d+(?:\.\d+)?)/i },
  },
  {
    product: "jQuery",
    source: "asset filename",
    confidence: "high",
    where: { body: /jquery-(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i },
  },
  {
    product: "jQuery UI",
    source: "asset filename",
    confidence: "high",
    where: { body: /jquery-ui-(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i },
  },
  {
    product: "Bootstrap",
    source: "library banner",
    confidence: "high",
    where: { body: /Bootstrap\s+v(\d+\.\d+(?:\.\d+)?)/i },
  },
  {
    product: "Lodash",
    source: "asset reference",
    confidence: "high",
    where: { body: /lodash[@-](\d+\.\d+\.\d+)/i },
  },
  {
    product: "Chart.js",
    source: "library banner",
    confidence: "high",
    where: { body: /Chart\.js\s+v?(\d+\.\d+\.\d+)/i },
  },
  {
    product: "Font Awesome",
    source: "asset reference",
    confidence: "high",
    where: { body: /font-?awesome[@/-](\d+\.\d+\.\d+)/i },
  },
  {
    product: "Polyfill.io (supply-chain risk)",
    source: "script reference",
    confidence: "medium",
    where: { body: /\bpolyfill\.io\b/i },
    notes: ["cdn.polyfill.io was compromised in 2024 — remove the reference."],
  },
];

// --- §16/186 server/app banner carrying a version → "version suggests known CVEs"
const outdatedServerSigs: readonly Sig[] = [
  {
    product: "Apache httpd",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /Apache\/([\d.]+)/ },
  },
  {
    product: "nginx",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /nginx\/([\d.]+)/ },
  },
  {
    product: "Microsoft IIS",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /Microsoft-IIS\/([\d.]+)/ },
  },
  {
    product: "OpenResty",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /openresty\/([\d.]+)/ },
  },
  {
    product: "LiteSpeed",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /LiteSpeed(?:\/([\d.]+))?/ },
  },
  {
    product: "Apache Tomcat",
    source: "error-page footer",
    confidence: "medium",
    where: { body: /Apache Tomcat\/([\d.]+)/ },
  },
  {
    product: "Jetty",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /Jetty\(([\d.]+)/ },
  },
  {
    product: "Gunicorn",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /gunicorn\/([\d.]+)/ },
  },
  {
    product: "Werkzeug (Flask dev server)",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /Werkzeug\/([\d.]+)/ },
    notes: [
      "Werkzeug is Flask's development server — not meant to face production.",
    ],
  },
  {
    product: "Phusion Passenger",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /Phusion_Passenger\/([\d.]+)/ },
  },
  {
    product: "PHP",
    source: "X-Powered-By header",
    confidence: "medium",
    where: { header: "x-powered-by", headerRe: /PHP\/([\d.]+)/ },
  },
  {
    product: "Jenkins",
    source: "X-Jenkins header",
    confidence: "high",
    where: { header: "x-jenkins", headerRe: /([\d.]+)/ },
  },
  {
    product: "Atlassian (Jira/Confluence)",
    source: "ajs-version-number meta",
    confidence: "high",
    where: { body: /ajs-version-number"\s+content="([\d.]+)"/i },
  },
];

// --- §16/187 EOL / unmaintained (version-gated regexes; product-level for dead libs)
const eolSigs: readonly Sig[] = [
  {
    product: "AngularJS",
    source: "library banner",
    confidence: "high",
    where: { body: /angular(?:\.js)?\s+v?(1\.\d+\.\d+)/i },
    notes: [
      "AngularJS (1.x) reached end-of-life in January 2022 — no security fixes.",
    ],
  },
  {
    product: "jQuery",
    source: "asset filename",
    confidence: "high",
    where: { body: /jquery-([12]\.\d+(?:\.\d+)?)(?:\.min)?\.js/i },
    notes: [
      "jQuery 1.x/2.x are end-of-life; upgrade to 3.x (and audit for CVE-2020-11022/11023).",
    ],
  },
  {
    product: "Moment.js",
    source: "asset reference",
    confidence: "medium",
    where: { body: /\bmoment(?:\.min)?\.js\b/i },
    notes: [
      "Moment.js is in maintenance mode (no new development) — prefer Luxon/date-fns.",
    ],
  },
  {
    product: "PHP (EOL branch)",
    source: "X-Powered-By header",
    confidence: "medium",
    where: { header: "x-powered-by", headerRe: /PHP\/([0-7]\.\d+(?:\.\d+)?)/ },
    notes: ["PHP 7.x and earlier are end-of-life — no security support."],
  },
  {
    product: "Python 2 (EOL)",
    source: "Server header",
    confidence: "high",
    where: { header: "server", headerRe: /Python\/(2\.\d+(?:\.\d+)?)/ },
    notes: ["Python 2 reached end-of-life on 2020-01-01."],
  },
];

// --- §16/188 WAF / CDN / load-balancer markers
const wafSigs: readonly Sig[] = [
  {
    product: "Cloudflare",
    source: "CF-RAY header",
    confidence: "high",
    where: { header: "cf-ray" },
  },
  {
    product: "Cloudflare",
    source: "__cf_bm cookie",
    confidence: "medium",
    where: { cookie: /^__cf_bm$/i },
  },
  {
    product: "Akamai",
    source: "Server header",
    confidence: "high",
    where: { header: "server", headerRe: /AkamaiGHost/i },
  },
  {
    product: "Fastly",
    source: "X-Fastly-Request-ID header",
    confidence: "high",
    where: { header: "x-fastly-request-id" },
  },
  {
    product: "Fastly/Varnish edge",
    source: "X-Served-By header",
    confidence: "medium",
    where: { header: "x-served-by", headerRe: /cache-/i },
  },
  {
    product: "Varnish",
    source: "X-Varnish header",
    confidence: "high",
    where: { header: "x-varnish" },
  },
  {
    product: "Imperva Incapsula",
    source: "X-Iinfo header",
    confidence: "high",
    where: { header: "x-iinfo" },
  },
  {
    product: "Imperva Incapsula",
    source: "incap_ses cookie",
    confidence: "medium",
    where: { cookie: /^(incap_ses|visid_incap)/i },
  },
  {
    product: "Sucuri",
    source: "X-Sucuri-ID header",
    confidence: "high",
    where: { header: "x-sucuri-id" },
  },
  {
    product: "Amazon CloudFront",
    source: "X-Amz-Cf-Id header",
    confidence: "high",
    where: { header: "x-amz-cf-id" },
  },
  {
    product: "AWS ALB",
    source: "AWSALB cookie",
    confidence: "high",
    where: { cookie: /^awsalb/i },
  },
  {
    product: "Azure Front Door",
    source: "X-Azure-Ref header",
    confidence: "high",
    where: { header: "x-azure-ref" },
  },
  {
    product: "Azure App Service",
    source: "ARRAffinity cookie",
    confidence: "medium",
    where: { cookie: /^arraffinity/i },
  },
  {
    product: "Google Frontend",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /^(gws|Google Frontend)/i },
  },
  {
    product: "F5 BIG-IP",
    source: "BIGipServer cookie",
    confidence: "high",
    where: { cookie: /^bigipserver/i },
    notes: [
      "A BIGipServer cookie value can decode to an internal backend IP:port.",
    ],
  },
  {
    product: "Citrix NetScaler",
    source: "NetScaler cookie",
    confidence: "high",
    where: { cookie: /^(nsc_|citrix_ns_id)/i },
  },
  {
    product: "Kong Gateway",
    source: "Via header",
    confidence: "high",
    where: { header: "via", headerRe: /kong\/([\d.]+)/i },
  },
  {
    product: "Envoy proxy",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /envoy/i },
  },
  {
    product: "Squid",
    source: "Via header",
    confidence: "medium",
    where: { header: "via", headerRe: /squid\/([\d.]+)/i },
  },
];

// --- §24b/322 legacy / enterprise application surface
const enterpriseSigs: readonly Sig[] = [
  {
    product: "Adobe ColdFusion",
    source: "CFID/CFTOKEN cookie",
    confidence: "high",
    where: { cookie: /^(cfid|cftoken)$/i },
  },
  {
    product: "Adobe ColdFusion",
    source: ".cfm path",
    confidence: "medium",
    where: { path: /\.cfm$/i },
  },
  {
    product: "Apache Struts (Java)",
    source: ".action path",
    confidence: "low",
    where: { path: /\.action$/i },
  },
  {
    product: "Oracle WebLogic",
    source: "wls-wsat path",
    confidence: "medium",
    where: { path: /wls-wsat/i },
  },
  {
    product: "Adobe AEM",
    source: "CRX/console path",
    confidence: "medium",
    where: { path: /^\/(crx|system\/console)(\/|$)|\/etc\.clientlibs\//i },
  },
  {
    product: "Microsoft SharePoint",
    source: "MicrosoftSharePointTeamServices header",
    confidence: "high",
    where: { header: "microsoftsharepointteamservices", headerRe: /([\d.]+)/ },
  },
  {
    product: "Citrix Gateway/NetScaler",
    source: "/vpn/ path",
    confidence: "medium",
    where: { path: /^\/vpn\// },
  },
  {
    product: "SAP NetWeaver",
    source: "/sap/bc/ path",
    confidence: "medium",
    where: { path: /^\/sap\/bc\// },
  },
  {
    product: "SAP NetWeaver",
    source: "MYSAPSSO2 cookie",
    confidence: "high",
    where: { cookie: /^mysapsso2$/i },
  },
  {
    product: "IBM Lotus Domino",
    source: ".nsf path",
    confidence: "medium",
    where: { path: /\.nsf(\/|$)/i },
  },
  {
    product: "DotNetNuke",
    source: "DNN cookie",
    confidence: "medium",
    where: { cookie: /^(dnn_|dnnpersonalization)/i },
  },
];

// --- §24b/323 device / BMC default-admin panels (CWE-1392 default creds)
const deviceSigs: readonly Sig[] = [
  {
    product: "HP iLO (BMC)",
    source: "Server header",
    confidence: "high",
    where: { header: "server", headerRe: /HP-iLO-Server(?:\/([\d.]+))?/i },
  },
  {
    product: "Dell iDRAC (BMC)",
    source: "Server header",
    confidence: "medium",
    where: { header: "server", headerRe: /Mbedthis-Appweb/i },
  },
  {
    product: "Dell iDRAC (BMC)",
    source: "page body",
    confidence: "medium",
    where: { body: /\biDRAC\b/ },
  },
  {
    product: "Supermicro IPMI (BMC)",
    source: "page body",
    confidence: "medium",
    where: { body: /ATEN\s+International|Supermicro/i },
  },
];

const A05 = "A05:2021 Security Misconfiguration";
const A06 = "A06:2021 Vulnerable and Outdated Components";
const A07 = "A07:2021 Identification and Authentication Failures";

export const fingerprintChecks: Check[] = [
  defineCheck(
    {
      id: "tech-fingerprint-substrate",
      title: "Technology fingerprint",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    { run: (a) => emitTable(substrateSigs, "Technology detected", a) },
  ),
  defineCheck(
    {
      id: "tech-vuln-js-library",
      title: "Vulnerable JS library → CVE",
      tier: "candidate",
      cwe: ["CWE-1104"],
      owasp: A06,
    },
    {
      when: hasTextBody,
      run: (a) =>
        emitTable(vulnJsSigs, "JS library version detected (verify CVEs)", a),
    },
  ),
  defineCheck(
    {
      id: "tech-outdated-server",
      title: "Outdated server/app → CVE",
      tier: "candidate",
      cwe: ["CWE-1035"],
      owasp: A06,
    },
    { run: (a) => emitTable(outdatedServerSigs, "Outdated server/app", a) },
  ),
  defineCheck(
    {
      id: "tech-eol-component",
      title: "EOL/unmaintained component",
      tier: "candidate",
      cwe: ["CWE-1104", "CWE-1329"],
      owasp: A06,
    },
    { run: (a) => emitTable(eolSigs, "EOL / unmaintained component", a) },
  ),
  defineCheck(
    {
      id: "tech-waf-cdn-fingerprint",
      title: "WAF/CDN/LB fingerprint",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    { run: (a) => emitTable(wafSigs, "Edge / WAF / LB", a) },
  ),
  defineCheck(
    {
      id: "tech-etag-inode",
      title: "ETag inode disclosure",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        const etag = o.resHeaders.get("etag");
        if (etag === undefined) return;
        // Apache default inode-size-mtime ETag: three hex groups.
        if (/^(?:W\/)?"[0-9a-f]+-[0-9a-f]+-[0-9a-f]+"$/i.test(etag.trim()))
          emit({
            // One FileETag misconfig per host — every static asset has a distinct
            // inode ETag, so keying on the value would report one dupe per file.
            dedupe: "inode",
            confidence: "medium",
            evidence: `ETag \`${etag}\` looks like Apache inode-size-mtime (discloses filesystem metadata).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "tech-enterprise-surface",
      title: "Enterprise app surface/fingerprint",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    { run: (a) => emitTable(enterpriseSigs, "Enterprise app surface", a) },
  ),
  defineCheck(
    {
      id: "tech-device-bmc-panel",
      title: "Device/BMC default-admin panels",
      tier: "candidate",
      cwe: ["CWE-1392"],
      owasp: A07,
    },
    { run: (a) => emitTable(deviceSigs, "Device / BMC panel", a) },
  ),
];
