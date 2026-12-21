/**
 * §13 Information disclosure. Verbose server/framework error pages & stack
 * traces, internal IP/hostname/path leaks, version banners, diagnostic headers,
 * directory listings, source-code disclosure, sensitive comments, hashes,
 * timestamps, EXIF, spoofable client-IP reflection and WSDL exposure.
 *
 * Style mirrors headers.ts: one `defineCheck` per CHECKS.md row, a cheap `when`,
 * a small `run` that calls `emit`. IDs are kebab-case with a `disclosure-`
 * prefix; tiers come straight from the §13 [C]/[?]/[i] column. Pure code only —
 * no network/Node/DOM globals. Evidence is always a short redaction-safe label;
 * a trace/body is never dumped.
 */
import { base64urlDecode } from "../crypto/bytes";
import { defineCheck } from "../define";
import { hashValue, hasTextBody, RFC1918_RE } from "../helpers";
import type { Check, Observed } from "../types";

const text = (o: Observed): boolean => hasTextBody(o);
const html = (o: Observed): boolean => o.isHtml && o.resBody !== "";

/** First whole match of a (non-global) regex, or undefined. */
const matched = (re: RegExp, s: string): string | undefined => re.exec(s)?.[0];

/** A version token like `2.4.49` or `/2.4`. */
const VERSION_RE = /\d+\.\d+/;

/** Language-tagged stack-trace / debug-page signatures (deliberately distinctive). */
const STACK_SIGNS: Array<{ lang: string; re: RegExp }> = [
  {
    lang: "Java",
    re: /\bat (?:[\w$]+\.)+[\w$<>]+\([\w$]+\.java:\d+\)|Exception in thread "/,
  },
  {
    lang: "PHP",
    re: /(?:Fatal error|Parse error|Uncaught \w*Error|Warning|Notice)[^\n]*?\b(?:on line \d+|Stack trace:)|Whoops\\|<title>Whoops/i,
  },
  {
    lang: "Python",
    re: /Traceback \(most recent call last\):|Werkzeug Debugger|You're seeing this error because you have[\s\S]{0,60}DEBUG\s*=\s*True|Django Version:/,
  },
  {
    lang: "Ruby",
    re: /\.rb:\d+:in ['`]|ActionController::|ActionView::Template::Error|Rails\.root/,
  },
  {
    lang: ".NET",
    re: /Server Error in '[^']*' Application|System\.[\w.]+(?:Exception|Error):|\bat System\.Web\.|<title>Runtime Error|Microsoft\.AspNetCore\./,
  },
  {
    lang: "Node.js",
    re: /\n\s+at (?:Object\.<anonymous>|Module\._compile|[^\n(]+\((?:\/|[A-Za-z]:\\)[^\n)]*node_modules[^\n)]*\))/,
  },
];

/** Internal (non-public) hostname suffixes. */
// Bounded label count/length (DNS labels ≤63, ≤10 of them) so a long dotted
// string with no valid suffix can't backtrack O(n²) against the final group.
const INTERNAL_HOST_RE =
  /\b(?:[a-z0-9-]{1,63}\.){1,10}(?:internal|intranet|localdomain|corp|lan|svc|cluster\.local)\b/i;

/** Absolute filesystem path (unix or windows). */
// `home`/`app` omitted: they collide with common SPA route prefixes (/app/…, /home/…).
const FS_PATH_RE =
  /(?:\/(?:var|etc|usr|opt|srv|root|tmp|www)\/[\w./-]{2,})|(?:[A-Za-z]:\\(?:inetpub|windows|users|xampp|wwwroot|program files|laragon)[\w\\ .-]*)/i;

/** Crypt-style password hashes only — bare hex is skipped (ETag FP, per §13 note). */
const HASH_RE =
  /\$2[abxy]?\$\d\d\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$[\w$+/=,.-]+|\$6\$[./A-Za-z0-9]{8,}\$[./A-Za-z0-9]{20,}|\$1\$[./A-Za-z0-9]{8}\$/;

const hashType = (m: string): string =>
  m.startsWith("$2")
    ? "bcrypt"
    : m.startsWith("$argon2")
      ? "argon2"
      : m.startsWith("$6$")
        ? "sha512crypt"
        : "md5crypt";

/** Request headers that carry a (spoofable) client IP. */
const CLIENT_IP_HEADERS = [
  "x-forwarded-for",
  "x-real-ip",
  "x-client-ip",
  "x-originating-ip",
  "true-client-ip",
];

export const infodiscChecks: Check[] = [
  // #140
  defineCheck(
    {
      id: "disclosure-server-version-banner",
      title: "Server/technology version banner",
      tier: "confirmed",
      cwe: ["CWE-497"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const hit = (
          name: string,
          label: string,
          requireVersion: boolean,
        ): void => {
          const v = o.resHeaders.get(name);
          if (v === undefined || v.trim() === "") return;
          if (requireVersion && !VERSION_RE.test(v)) return;
          emit({
            dedupe: hashValue(`${name}:${v}`),
            confidence: "high",
            title: `${label} header exposes ${v.trim()}`,
            evidence: `\`${label}: ${v.trim()}\` discloses product/version.`,
          });
        };
        hit("server", "Server", true);
        hit("x-powered-by", "X-Powered-By", true);
        hit("x-aspnet-version", "X-AspNet-Version", false);
        hit("x-aspnetmvc-version", "X-AspNetMvc-Version", false);
      },
    },
  ),
  // #141
  defineCheck(
    {
      id: "disclosure-diagnostic-headers",
      title: "Verbose/internal diagnostic headers",
      tier: "candidate",
      cwe: ["CWE-497"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const seen = new Set<string>();
        for (const [name] of o.resHeaders.entries()) {
          const diag =
            name === "x-backend-server" ||
            name === "x-runtime" ||
            name === "x-application-context" ||
            name.startsWith("x-debug");
          if (!diag || seen.has(name)) continue;
          seen.add(name);
          // NOTE: evidence is the header NAME only; values (e.g. x-backend-server)
          // can carry internal hostnames and must not be dumped.
          emit({
            dedupe: name,
            confidence: "medium",
            title: `Diagnostic header '${name}' exposed`,
            evidence: `Diagnostic header \`${name}\` present on the response.`,
          });
        }
      },
    },
  ),
  // #142
  defineCheck(
    {
      id: "disclosure-internal-ip",
      title: "Private/internal IP disclosure",
      tier: "candidate",
      cwe: ["CWE-497"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        for (const [name, value] of o.resHeaders.entries()) {
          const ip = matched(RFC1918_RE, value);
          if (ip !== undefined)
            emit({
              dedupe: hashValue(ip),
              confidence: "medium",
              title: `Internal IP ${ip} disclosed in '${name}' header`,
              evidence: `Internal IP ${ip} in \`${name}\` header.`,
            });
        }
        if (hasTextBody(o)) {
          const ip = matched(RFC1918_RE, o.resBody);
          if (ip !== undefined)
            emit({
              dedupe: hashValue(ip),
              confidence: "low",
              title: `Internal IP ${ip} disclosed in response body`,
              evidence: `Internal IP ${ip} in response body.`,
            });
        }
      },
    },
  ),
  // #143
  defineCheck(
    {
      id: "disclosure-internal-hostname",
      title: "Internal hostname disclosure",
      tier: "candidate",
      cwe: ["CWE-497"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        for (const [name, value] of o.resHeaders.entries()) {
          const host = matched(INTERNAL_HOST_RE, value);
          if (host !== undefined) {
            emit({
              dedupe: hashValue(host),
              confidence: "medium",
              title: `Internal hostname ${host} disclosed in '${name}' header`,
              evidence: `Internal hostname \`${host}\` in \`${name}\` header.`,
            });
            return;
          }
        }
        if (hasTextBody(o)) {
          const host = matched(INTERNAL_HOST_RE, o.resBody);
          if (host !== undefined)
            emit({
              dedupe: hashValue(host),
              confidence: "low",
              title: `Internal hostname ${host} disclosed in response body`,
              evidence: `Internal hostname \`${host}\` in response body.`,
            });
        }
      },
    },
  ),
  // #144
  defineCheck(
    {
      id: "disclosure-filesystem-path",
      title: "Absolute path / filesystem disclosure",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: text,
      run: ({ o, emit }) => {
        const p = matched(FS_PATH_RE, o.resBody);
        if (p !== undefined)
          emit({
            dedupe: hashValue(p),
            confidence: "medium",
            title: `Filesystem path ${p} disclosed in body`,
            evidence: `Server filesystem path \`${p}\` disclosed in body.`,
          });
      },
    },
  ),
  // #145
  defineCheck(
    {
      id: "disclosure-stack-trace",
      title: "Stack trace / framework debug page",
      tier: "confirmed",
      cwe: ["CWE-209", "CWE-215"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: text,
      run: ({ o, emit }) => {
        for (const { lang, re } of STACK_SIGNS)
          if (re.test(o.resBody))
            emit({
              dedupe: lang,
              confidence: "high",
              // NOTE: label only — the trace itself is never emitted.
              title: `${lang} stack trace / debug page exposed`,
              evidence: `${lang} stack trace / debug page in response body.`,
            });
      },
    },
  ),
  // #146
  defineCheck(
    {
      id: "disclosure-verbose-error",
      title: "Application/verbose error message",
      tier: "candidate",
      cwe: ["CWE-209"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      // NOTE: softer net than #145 (no language stack). Gated to 5xx to cut FP;
      // may overlap #145 — distinct dedupe so both can surface.
      when: (o) => o.status >= 500 && o.status < 600 && hasTextBody(o),
      run: ({ o, emit }) => {
        if (
          /\b(?:exception|stack trace|unhandled|SQLSTATE|undefined (?:index|variable|method)|internal server error — )\b/i.test(
            o.resBody,
          )
        )
          emit({
            dedupe: "err",
            confidence: "low",
            title: `HTTP ${o.status} exposes an internal error detail`,
            evidence: `HTTP ${o.status} response exposes an internal error detail.`,
          });
      },
    },
  ),
  // #147
  defineCheck(
    {
      id: "disclosure-directory-listing",
      title: "Directory listing",
      tier: "confirmed",
      cwe: ["CWE-548"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: html,
      run: ({ o, emit }) => {
        if (
          /<title>Index of \/|<h1>Index of \/|Directory Listing (?:For|of)|\[To Parent Directory\]/i.test(
            o.resBody,
          )
        )
          emit({
            dedupe: "dirlist",
            confidence: "high",
            title: `Directory listing served at ${o.path}`,
            evidence: "Autoindex directory listing (`Index of /`) served.",
          });
      },
    },
  ),
  // #148
  defineCheck(
    {
      id: "disclosure-source-code",
      title: "Source code disclosure",
      tier: "confirmed",
      cwe: ["CWE-540"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) =>
        o.resBody !== "" &&
        (o.isHtml || o.mime === "text/plain" || o.mime === ""),
      run: ({ o, emit }) => {
        // Anchor the open tag near the body start: a served source file BEGINS with
        // it; a page merely *displaying* code has it buried after <html>…<pre>.
        if (
          /^\uFEFF?\s*<\?php\b/i.test(o.resBody) &&
          /<\?php\b[\s\S]{0,300}?(?:\$_(?:GET|POST|REQUEST|SERVER|SESSION|COOKIE)\b|mysqli?_\w+\s*\(|require(?:_once)?\s*[\s(]|include(?:_once)?\s*[\s(]|echo\s|function\s+\w+\s*\()/i.test(
            o.resBody,
          )
        )
          emit({
            dedupe: "php",
            confidence: "high",
            title: `Raw PHP source returned at ${o.path}`,
            evidence: "Raw PHP source returned instead of executed.",
          });
        else if (
          /^\uFEFF?\s*<%/.test(o.resBody) &&
          /<%@\s*page\b|<%[\s\S]{0,160}?(?:out\.print|request\.getParameter|System\.)/i.test(
            o.resBody,
          )
        )
          emit({
            dedupe: "jsp",
            confidence: "high",
            title: `Raw JSP/servlet source returned at ${o.path}`,
            evidence: "Raw JSP/servlet source returned instead of executed.",
          });
      },
    },
  ),
  // #149
  defineCheck(
    {
      id: "disclosure-comment-sensitive",
      title: "HTML/JS comment with sensitive info",
      tier: "candidate",
      cwe: ["CWE-615"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: text,
      run: ({ o, emit }) => {
        const strong =
          /\b(?:password|passwd|pwd|secret|api[_-]?key|credential|backdoor|private[_-]?key|token)\b/i;
        const weak =
          /\b(?:TODO|FIXME|HACK|XXX|BUG|internal only|do not ship)\b/i;
        const comments = [
          ...(o.resBody.match(/<!--[\s\S]*?-->/g) ?? []),
          ...(o.resBody.match(/\/\*[\s\S]*?\*\//g) ?? []),
        ];
        const fired = new Set<string>();
        for (const c of comments) {
          const s = matched(strong, c);
          const kw = (s ?? matched(weak, c))?.toLowerCase();
          if (kw === undefined || fired.has(kw)) continue;
          fired.add(kw);
          emit({
            dedupe: kw,
            confidence: s === undefined ? "low" : "medium",
            title: `Source comment mentions '${kw}'`,
            evidence: `Source comment mentions \`${kw}\`.`,
          });
        }
      },
    },
  ),
  // #150
  defineCheck(
    {
      id: "disclosure-comment-inventory",
      title: "HTML comments inventory",
      tier: "info",
      cwe: ["CWE-615"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: html,
      run: ({ o, emit }) => {
        const all = o.resBody.match(/<!--[\s\S]*?-->/g) ?? [];
        const real = all.filter(
          (c) => c.length > 7 && !/^<!--\s*\[if\b/i.test(c),
        );
        if (real.length > 0)
          emit({
            dedupe: "comments",
            confidence: "low",
            title: `${real.length} HTML comment(s) in the response`,
            evidence: `${real.length} HTML comment(s) present in the response.`,
          });
      },
    },
  ),
  // #151
  defineCheck(
    {
      id: "disclosure-hash",
      title: "Hash disclosure",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      // NOTE: crypt-style ($2a$/$argon2/$6$) only; bare hex skipped to avoid ETag FP.
      when: text,
      run: ({ o, emit }) => {
        const h = matched(HASH_RE, o.resBody);
        if (h !== undefined)
          emit({
            dedupe: hashValue(h),
            confidence: "medium",
            title: `Password hash (${hashType(h)}) in response body`,
            evidence: `Password hash (${hashType(h)}) present in response body.`,
          });
      },
    },
  ),
  // #152
  defineCheck(
    {
      id: "disclosure-unix-timestamp",
      title: "Unix timestamp disclosure",
      tier: "info",
      cwe: ["CWE-497"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      // NOTE: high-FP by nature; gated to a JSON time-ish field with a 10-digit
      // epoch (~2001–2033) to stay quiet. Default-off info tier regardless.
      when: (o) => o.isJson && o.resBody !== "",
      run: ({ o, emit }) => {
        if (
          /"[\w]*(?:_at|time|timestamp|epoch|_ts)"\s*:\s*1\d{9}\b/i.test(
            o.resBody,
          )
        )
          emit({
            dedupe: "ts",
            confidence: "low",
            evidence: "Unix epoch timestamp exposed in a JSON field.",
          });
      },
    },
  ),
  // #153
  defineCheck(
    {
      id: "disclosure-image-exif",
      title: "EXIF/geo in served image",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      // NOTE: binary EXIF cannot be parsed offline without byte access; this only
      // fires on textual XMP/metadata (e.g. SVG or a metadata JSON sidecar).
      when: (o) => o.mime.startsWith("image/") && o.resBody !== "",
      run: ({ o, emit }) => {
        if (/GPSLatitude|GPSLongitude|exif:GPS|<exif:|geo:lat/i.test(o.resBody))
          emit({
            dedupe: "exif",
            confidence: "low",
            title: `GPS/EXIF metadata in image at ${o.path}`,
            evidence: "GPS/EXIF metadata present in served image.",
          });
      },
    },
  ),
  // #154
  defineCheck(
    {
      id: "disclosure-spoofable-client-ip",
      title: "Spoofable client-IP reflected",
      tier: "candidate",
      cwe: ["CWE-348"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: text,
      run: ({ o, emit }) => {
        for (const name of CLIENT_IP_HEADERS) {
          const v = o.reqHeaders.get(name);
          if (v === undefined) continue;
          const first = (v.split(",")[0] ?? "").trim();
          if (first.length < 7) continue;
          if (o.resBody.includes(first)) {
            emit({
              dedupe: "xff",
              confidence: "medium",
              title: `Spoofable client IP from '${name}' reflected in body`,
              evidence: `Client IP from \`${name}\` reflected into the response body (spoofable).`,
            });
            return;
          }
        }
      },
    },
  ),
  // #155
  defineCheck(
    {
      id: "disclosure-wsdl",
      title: "WSDL/SOAP description exposed",
      tier: "confirmed",
      cwe: ["CWE-200"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      run: ({ o, emit }) => {
        const inUrl =
          (/[?&]wsdl\b/i.test(o.url) ||
            o.query.some((q) => /^wsdl$/i.test(q.name))) &&
          o.status >= 200 &&
          o.status < 300;
        const inBody =
          hasTextBody(o) &&
          /<wsdl:definitions\b|xmlns:wsdl=|schemas\.xmlsoap\.org\/wsdl\//i.test(
            o.resBody,
          );
        if (inUrl || inBody)
          emit({
            dedupe: "wsdl",
            confidence: "high",
            title: `WSDL/SOAP description exposed at ${o.path}`,
            evidence: "WSDL/SOAP service description exposed.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "disclosure-aspnet-viewstate",
      title: "Unencrypted ASP.NET ViewState",
      tier: "confirmed",
      cwe: ["CWE-200"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) => o.isHtml && o.resBody.includes("__VIEWSTATE"),
      run: ({ o, emit }) => {
        // ASP.NET renders <input ... name="__VIEWSTATE" ... value="<base64>">.
        const m = /name="__VIEWSTATE"[^>]*?\bvalue="([^"]+)"/i.exec(o.resBody);
        if (m === null) return;
        // An *unencrypted* (LosFormatter) ViewState base64-decodes to bytes that
        // begin with the format marker 0xFF 0x01; an encrypted ViewState is
        // opaque and does not, so we only flag the readable (disclosing) case.
        // Decoding the first few base64 chars is enough for the 2-byte marker.
        const bytes = base64urlDecode((m[1] ?? "").slice(0, 8));
        if (bytes === undefined || bytes.length < 2) return;
        if (bytes[0] === 0xff && bytes[1] === 0x01)
          emit({
            dedupe: "viewstate",
            confidence: "low",
            title: `Unencrypted ASP.NET ViewState at ${o.path}`,
            evidence:
              "`__VIEWSTATE` is unencrypted (readable server-side state) and its contents can be decoded. ViewState MAC/tamper-protection can't be confirmed passively.",
          });
      },
    },
  ),
];
