/**
 * §18 Reflected input & injection indicators + §20 Suspicious parameter
 * candidates. Same shape as headers.ts: one `defineCheck` per CHECKS.md row.
 *
 * Passive-only philosophy (CHECKS.md §18 header, §25): we never send the probe,
 * so almost everything here is a *candidate* ([?]) — it flags attack *surface*
 * from one observed exchange, not a confirmation. The two signals that are
 * genuinely reliable passively:
 *   (a) a request param VALUE reflected verbatim in the body → injection surface
 *       (low/medium confidence — reflection ≠ exploitability);
 *   (b) a known DB/parser/interpreter ERROR STRING in the body → that one is
 *       [C] confirmed/high (a stack-level error is proof the input reached it).
 */
import { defineCheck } from "../define";
import { hashValue, hasTextBody } from "../helpers";
import type { Check, Confidence, Observed, QueryParam } from "../types";

// --- shared helpers -------------------------------------------------------

/** decodeURIComponent that never throws (mirrors observe.ts). */
function dec(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

/** Query params + form-encoded body params. JSON bodies are scanned separately
 *  (by key regex) since they aren't name=value pairs. */
function paramsOf(o: Observed): QueryParam[] {
  const out = [...o.query];
  const b = o.reqBody;
  // Only treat the body as form-encoded when it isn't JSON/array-shaped.
  if (b !== "" && !/^\s*[[{]/.test(b)) {
    for (const pair of b.split("&")) {
      if (pair === "") continue;
      const eq = pair.indexOf("=");
      const name = eq === -1 ? pair : pair.slice(0, eq);
      const value = eq === -1 ? "" : pair.slice(eq + 1);
      out.push({ name: dec(name), value: dec(value) });
    }
  }
  return out;
}

/**
 * Reflection FP gate: a value counts as "reflected" only when it is ≥6 chars and
 * appears verbatim in the body. Requiring a *verbatim* match is the encoded-context
 * guard — if the app HTML-encodes the value (`&lt;` for `<`) the raw string is no
 * longer present, so safe output does not fire. shortcut: 6-char floor trims
 * common-word noise; raise it if a target echoes long boilerplate strings.
 */
const REFLECT_MIN = 6;
function reflectedParams(o: Observed): QueryParam[] {
  if (o.resBody === "") return [];
  return paramsOf(o).filter(
    (p) => p.value.length >= REFLECT_MIN && o.resBody.includes(p.value),
  );
}

/** A value that looks like a URL (any scheme) or protocol-relative. */
const urlish = (v: string): boolean => /:\/\//.test(v) || v.startsWith("//");

const has = (set: Set<string>, name: string): boolean =>
  set.has(name.toLowerCase());

const refHash = (name: string, o: Observed): string => hashValue(name + o.host);

/** [C] error-signature check factory: a known error string is a confirmed tell. */
function errSig(
  meta: { id: string; title: string; cwe: string[]; owasp: string },
  re: RegExp,
  evidence: string,
  tier: "confirmed" | "candidate" = "confirmed",
  confidence: Confidence = tier === "confirmed" ? "high" : "medium",
): Check {
  return defineCheck(
    { id: meta.id, title: meta.title, tier, cwe: meta.cwe, owasp: meta.owasp },
    {
      when: hasTextBody,
      run: ({ o, emit }) => {
        if (re.test(o.resBody))
          emit({
            dedupe: hashValue(o.path),
            confidence,
            title: `${meta.title} at ${o.path}`,
            evidence,
          });
      },
    },
  );
}

// --- §20 name sets --------------------------------------------------------

const OPEN_REDIRECT_NAMES = new Set([
  "url",
  "next",
  "redirect",
  "redir",
  "dest",
  "destination",
  "return",
  "returnurl",
  "return_to",
  "returnto",
  "continue",
  "goto",
  "target",
  "to",
  "out",
  "forward",
]);
const SSRF_NAMES = new Set([
  "url",
  "uri",
  "host",
  "callback",
  "webhook",
  "proxy",
  "image",
  "img",
  "domain",
  "fetch",
  "feed",
  "site",
  "open",
  "source",
  "src",
  "load",
  "remote",
]);
const TRAVERSAL_NAMES = new Set([
  "file",
  "path",
  "template",
  "page",
  "include",
  "doc",
  "document",
  "folder",
  "root",
  "pg",
  "style",
  "pdf",
  "dir",
  "download",
  "filename",
  "view",
]);
const CMD_NAMES = new Set([
  "cmd",
  "exec",
  "execute",
  "run",
  "ping",
  "command",
  "jump",
  "code",
  "func",
  "daemon",
]);
const DEBUG_NAMES = new Set([
  "debug",
  "test",
  "trace",
  "verbose",
  "dev",
  "admin",
  "beta",
  "staging",
]);
// `state`/`session` omitted: they almost always carry benign opaque base64
// (OAuth state, SPA router state, CSRF tokens).
const DESER_NAMES = new Set([
  "data",
  "object",
  "payload",
  "input",
  "ser",
  "blob",
  "obj",
  "viewstate",
]);
const MASSASSIGN_RE =
  /"(role|roles|is_admin|isadmin|admin|is_superuser|superuser|permissions|account_id|user_id|verified|is_verified|approved|price|balance|credit|owner|grant)"\s*:/i;

const TRAVERSAL_VAL =
  /\.\.[/\\]|%2e%2e|%252e|file:\/\/|%00|\/etc\/passwd|\\windows\\/i;
const CMD_META = /[;|`&]|\$\(|%0a|\n/;
const SSTI_MARKER = /\{\{[^}]+\}\}|\$\{[^}]+\}|#\{[^}]+\}|<%[^%]*%>/;
const METADATA =
  /169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|metadata\.azure\.com/i;
const PROTO_NAME = /^(?:__proto__|constructor|prototype)$/i;
const PROTO_JSON = /"(?:__proto__|constructor|prototype)"\s*:/;
const BASE64ISH = /^[A-Za-z0-9+/_-]{20,}={0,2}$/;
/** `${7*7}` / `{{7*7}}` / `#{7*7}` / `<%= 7*7 %>` */
const EXPR_EVAL =
  /(?:\$\{|\{\{|#\{|<%=?\s*)\s*(\d{1,4})\s*\*\s*(\d{1,4})\s*(?:\}|%>)/;

const hasInput = (o: Observed): boolean =>
  o.query.length > 0 || o.reqBody !== "";

export const injectionChecks: Check[] = [
  // ---------------------------------------------------------------- §18 ----
  defineCheck(
    {
      id: "inject-reflected-input",
      title: "Request input reflected in response",
      tier: "candidate",
      cwe: ["CWE-20"],
      owasp: "A03:2021 Injection",
    },
    {
      when: (o) => o.resBody !== "" && hasInput(o),
      run: ({ o, emit }) => {
        for (const p of reflectedParams(o))
          emit({
            dedupe: refHash(p.name, o),
            confidence: "low",
            title: `Parameter '${p.name}' reflected in response body`,
            evidence: `Parameter \`${p.name}\` value reflected verbatim in the response body (XSS/injection precursor).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "inject-reflected-html",
      title: "Input reflected unencoded in HTML/JS context",
      tier: "candidate",
      cwe: ["CWE-79"],
      owasp: "A03:2021 Injection",
    },
    {
      when: (o) => (o.isHtml || o.isJs) && o.resBody !== "" && hasInput(o),
      run: ({ o, emit }) => {
        for (const p of paramsOf(o)) {
          // Dangerous only when HTML-significant chars survive UNENCODED.
          if (p.value.length < 3 || !/[<>"']/.test(p.value)) continue;
          if (o.resBody.includes(p.value))
            emit({
              dedupe: refHash(p.name, o),
              confidence: "medium",
              title: `Parameter '${p.name}' reflected unencoded in ${o.isJs ? "JS" : "HTML"}`,
              evidence: `Parameter \`${p.name}\` reflected with \`<>"'\` unencoded in ${o.isJs ? "JS" : "HTML"} response.`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "inject-reflected-header",
      title: "Input reflected into a response header (CRLF surface)",
      tier: "candidate",
      cwe: ["CWE-113"],
      owasp: "A03:2021 Injection",
    },
    {
      when: hasInput,
      run: ({ o, emit }) => {
        const params = paramsOf(o);
        // Auto-generated headers carry numbers/epochs/ids that substring-match
        // numeric params (e.g. ?id=1234 in Content-Length) — skip them.
        const SKIP = new Set([
          "set-cookie",
          "content-type",
          "content-length",
          "date",
          "age",
          "expires",
          "last-modified",
          "etag",
          "content-range",
          "x-request-id",
          "x-trace-id",
          "cf-ray",
        ]);
        for (const [name, value] of o.resHeaders.entries()) {
          if (SKIP.has(name)) continue;
          for (const p of params) {
            if (p.value.length >= REFLECT_MIN && value.includes(p.value)) {
              // NOTE: adapters usually strip raw CR/LF, so this flags the
              // reflection surface; true CRLF-split can't be confirmed passively.
              const crlf = /[\r\n]/.test(p.value);
              emit({
                dedupe: refHash(p.name + name, o),
                confidence: crlf ? "medium" : "low",
                title: `Parameter '${p.name}' reflected into '${name}' response header`,
                evidence: `Parameter \`${p.name}\` reflected into response header \`${name}\`${crlf ? " with raw CR/LF" : ""}.`,
              });
            }
          }
        }
      },
    },
  ),
  defineCheck(
    {
      id: "inject-open-redirect-reflected",
      title: "Reflected redirect Location (open redirect)",
      tier: "candidate",
      cwe: ["CWE-601"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: (o) => o.status >= 300 && o.status < 400 && hasInput(o),
      run: ({ o, emit }) => {
        const loc = o.resHeaders.get("location");
        if (loc === undefined || loc === "") return;
        for (const p of paramsOf(o)) {
          if (p.value.length < 4) continue;
          // Only an EXTERNAL / protocol-relative target is an open redirect;
          // a same-host redirect (e.g. ?next=/dashboard) is normal.
          const external = p.value.startsWith("//")
            ? true
            : /^https?:\/\//i.test(p.value) &&
              !p.value
                .replace(/^https?:\/\//i, "")
                .toLowerCase()
                .startsWith(o.host.toLowerCase());
          if (external && loc.includes(p.value))
            emit({
              dedupe: refHash(p.name, o),
              confidence: "medium",
              title: `Parameter '${p.name}' reflected into redirect Location`,
              evidence: `Parameter \`${p.name}\` (external URL) reflected into the \`Location\` header of a ${o.status} redirect.`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "inject-reflected-filename",
      title: "Input reflected into Content-Disposition filename",
      tier: "candidate",
      cwe: ["CWE-79"],
      owasp: "A03:2021 Injection",
    },
    {
      when: hasInput,
      run: ({ o, emit }) => {
        const cd = o.resHeaders.get("content-disposition");
        if (cd === undefined) return;
        for (const p of paramsOf(o))
          if (p.value.length >= REFLECT_MIN && cd.includes(p.value))
            emit({
              dedupe: refHash(p.name, o),
              confidence: "low",
              title: `Parameter '${p.name}' reflected into Content-Disposition filename`,
              evidence: `Parameter \`${p.name}\` reflected into the \`Content-Disposition\` header.`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "inject-input-transformation",
      title: "Input arithmetic evaluated in response (SSTI/eval tell)",
      tier: "candidate",
      cwe: ["CWE-1336"],
      owasp: "A03:2021 Injection",
    },
    {
      when: (o) => o.resBody !== "" && hasInput(o),
      run: ({ o, emit }) => {
        for (const p of paramsOf(o)) {
          const m = EXPR_EVAL.exec(p.value);
          if (!m) continue;
          const a = Number(m[1]);
          const b = Number(m[2]);
          if (!Number.isFinite(a) || !Number.isFinite(b)) continue;
          const product = String(a * b);
          // Fire only if the PRODUCT is present (on a digit boundary, so it isn't
          // a substring of a larger number — a price/date/count) and the literal
          // expression is not — i.e. the template engine actually evaluated it.
          const hasProduct = new RegExp(`(^|[^0-9])${product}([^0-9]|$)`).test(
            o.resBody,
          );
          if (a * b > 1 && hasProduct && !o.resBody.includes(m[0]))
            emit({
              dedupe: refHash(p.name, o),
              confidence: "medium",
              title: `Parameter '${p.name}' expression evaluated to ${product} (SSTI/eval)`,
              evidence: `Parameter \`${p.name}\` expression \`${m[0]}\` evaluated to \`${product}\` in the response (template/eval injection).`,
            });
        }
      },
    },
  ),
  errSig(
    {
      id: "inject-sql-error",
      title: "SQL error string in response",
      cwe: ["CWE-89"],
      owasp: "A03:2021 Injection",
    },
    /\bORA-\d{5}\b|You have an error in your SQL syntax|Unclosed quotation mark after the character string|SQLSTATE\[|SQLiteException|org\.postgresql\.util\.PSQLException|System\.Data\.SqlClient|Microsoft OLE DB Provider for SQL Server|Incorrect syntax near|supplied argument is not a valid MySQL|Warning: \s*mysqli?_|PG::SyntaxError|Npgsql\./i,
    "A database error string (SQL syntax/driver) appears in the response body.",
  ),
  errSig(
    {
      id: "inject-nosql-error",
      title: "NoSQL error string in response",
      cwe: ["CWE-943"],
      owasp: "A03:2021 Injection",
    },
    /MongoError|MongoServerError|BSONError|E11000 duplicate key|CastError|MongoParseError/,
    "A NoSQL driver error string (MongoDB) appears in the response body.",
    "candidate",
  ),
  errSig(
    {
      id: "inject-ldap-error",
      title: "LDAP error string in response",
      cwe: ["CWE-90"],
      owasp: "A03:2021 Injection",
    },
    /javax\.naming\.(?:Naming|InvalidName|PartialResult)Exception|LDAPException|com\.sun\.jndi\.ldap|LdapErr: DSID|Invalid DN syntax|OpenLDAP:/i,
    "An LDAP error string appears in the response body.",
  ),
  errSig(
    {
      id: "inject-xpath-error",
      title: "XPath error string in response",
      cwe: ["CWE-643"],
      owasp: "A03:2021 Injection",
    },
    /XPathException|MS\.Internal\.Xml|System\.Xml\.XPath|org\.apache\.xpath|xmlXPathEval|Expression must evaluate to a node-set/i,
    "An XPath error string appears in the response body.",
  ),
  errSig(
    {
      id: "inject-oscommand-error",
      title: "OS-command error string in response",
      cwe: ["CWE-78"],
      owasp: "A03:2021 Injection",
    },
    /\bsh: \d+:|: command not found|is not recognized as an internal or external command|\/bin\/(?:sh|bash): |unexpected EOF while looking for matching/i,
    "A shell/OS-command error string appears in the response body.",
    "candidate",
  ),
  errSig(
    {
      id: "inject-xxe-error",
      title: "XML parser / XXE error in response",
      cwe: ["CWE-611"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    /DOCTYPE is disallowed|SAXParseException|xmlParseEntityRef|Entity '[^']+' (?:was referenced but )?not defined|undefined entity|org\.xml\.sax\.|premature end of data in tag/i,
    "An XML parser error (XXE/entity) appears in the response body.",
  ),
  errSig(
    {
      id: "inject-ssti-error",
      title: "Template-engine error in response (SSTI)",
      cwe: ["CWE-1336"],
      owasp: "A03:2021 Injection",
    },
    /jinja2\.exceptions|TemplateSyntaxError|freemarker\.core|Twig_Error|org\.apache\.velocity|TemplateNotFound|Smarty_Compiler|SmartyCompilerException|FreeMarker template error|Liquid::SyntaxError/i,
    "A template-engine error string appears in the response body (SSTI surface).",
  ),
  errSig(
    {
      id: "inject-deserialization-error",
      title: "Deserialization error in response",
      cwe: ["CWE-502"],
      owasp: "A08:2021 Software and Data Integrity Failures",
    },
    /java\.io\.(?:InvalidClassException|StreamCorruptedException|OptionalDataException)|invalid stream header|unserialize\(\): Error at offset|unexpected end of serialized data/i,
    "A deserialization error string (Java/PHP/Python) appears in the response body.",
  ),

  // ---------------------------------------------------------------- §20 ----
  // All [?] / default-off: these flag a param NAME+VALUE SHAPE from one request.
  // They are surface, never confirmation (CHECKS.md §25).
  defineCheck(
    {
      id: "param-open-redirect",
      title: "Open-redirect candidate parameter",
      tier: "candidate",
      cwe: ["CWE-601"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: hasInput,
      run: ({ o, emit }) => {
        for (const p of paramsOf(o))
          if (has(OPEN_REDIRECT_NAMES, p.name) && urlish(p.value))
            emit({
              dedupe: refHash(p.name, o),
              confidence: "low",
              title: `Open-redirect candidate parameter '${p.name}'`,
              evidence: `Redirect-shaped parameter \`${p.name}\` carries a URL value.`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "param-ssrf",
      title: "SSRF candidate parameter",
      tier: "candidate",
      cwe: ["CWE-918"],
      owasp: "A10:2021 Server-Side Request Forgery",
    },
    {
      when: hasInput,
      run: ({ o, emit }) => {
        for (const p of paramsOf(o))
          if (has(SSRF_NAMES, p.name) && urlish(p.value))
            emit({
              dedupe: refHash(p.name, o),
              confidence: "low",
              title: `SSRF candidate parameter '${p.name}'`,
              evidence: `Fetch-shaped parameter \`${p.name}\` carries a URL/host value (SSRF surface).`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "param-path-traversal",
      title: "Path-traversal / LFI candidate parameter",
      tier: "candidate",
      cwe: ["CWE-22"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: hasInput,
      run: ({ o, emit }) => {
        for (const p of paramsOf(o)) {
          const trav = TRAVERSAL_VAL.test(p.value);
          if (!has(TRAVERSAL_NAMES, p.name) && !trav) continue;
          emit({
            dedupe: refHash(p.name, o),
            confidence: trav ? "medium" : "low",
            title: `Path-traversal / LFI candidate parameter '${p.name}'`,
            evidence: trav
              ? `Parameter \`${p.name}\` value contains a path-traversal sequence.`
              : `File-shaped parameter \`${p.name}\` (LFI surface).`,
          });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "param-ssti-marker",
      title: "Template-expression marker in a parameter value",
      tier: "candidate",
      cwe: ["CWE-1336"],
      owasp: "A03:2021 Injection",
    },
    {
      when: hasInput,
      run: ({ o, emit }) => {
        for (const p of paramsOf(o))
          if (SSTI_MARKER.test(p.value))
            emit({
              dedupe: refHash(p.name, o),
              confidence: "low",
              title: `Template-expression marker in parameter '${p.name}'`,
              evidence: `Parameter \`${p.name}\` value contains a template-expression marker (\`{{ }}\`/\`\${ }\`/\`<% %>\`).`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "param-oscommand",
      title: "OS-command candidate parameter",
      tier: "candidate",
      cwe: ["CWE-78"],
      owasp: "A03:2021 Injection",
    },
    {
      when: hasInput,
      run: ({ o, emit }) => {
        for (const p of paramsOf(o)) {
          if (!has(CMD_NAMES, p.name)) continue;
          const meta = CMD_META.test(p.value);
          emit({
            dedupe: refHash(p.name, o),
            confidence: meta ? "medium" : "low",
            title: `OS-command candidate parameter '${p.name}'`,
            evidence: meta
              ? `Command-shaped parameter \`${p.name}\` value contains a shell metacharacter.`
              : `Command-shaped parameter \`${p.name}\` observed.`,
          });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "param-deserialization",
      title: "Serialized-blob candidate parameter",
      tier: "candidate",
      cwe: ["CWE-502"],
      owasp: "A08:2021 Software and Data Integrity Failures",
    },
    {
      when: hasInput,
      run: ({ o, emit }) => {
        for (const p of paramsOf(o)) {
          // NOTE: heuristic — a serialized marker, or a base64-ish blob in a
          // deserialization-shaped param name. Not decoded/confirmed.
          const marked = /^(?:rO0|AAEAAAD\/\/\/\/)|^O:\d+:"|^a:\d+:\{/.test(
            p.value,
          );
          if (!marked && !(has(DESER_NAMES, p.name) && BASE64ISH.test(p.value)))
            continue;
          emit({
            dedupe: refHash(p.name, o),
            confidence: "low",
            title: `Serialized-blob candidate parameter '${p.name}'`,
            evidence: marked
              ? `Parameter \`${p.name}\` value carries a serialized-object marker.`
              : `Deserialization-shaped parameter \`${p.name}\` carries a base64 blob.`,
          });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "param-mass-assignment",
      title: "Mass-assignment candidate field",
      tier: "candidate",
      cwe: ["CWE-915"],
      owasp: "A08:2021 Software and Data Integrity Failures",
    },
    {
      when: (o) => o.reqBody !== "" || o.query.length > 0,
      run: ({ o, emit }) => {
        // NOTE: presence of a privilege/price field in client input only — the
        // server may ignore it; cannot confirm binding passively.
        const names = new Set([
          "role",
          "roles",
          "is_admin",
          "isadmin",
          "admin",
          "is_superuser",
          "superuser",
          "permissions",
          "account_id",
          "user_id",
          "verified",
          "is_verified",
          "approved",
          "price",
          "balance",
          "credit",
          "owner",
          "grant",
        ]);
        for (const p of paramsOf(o))
          if (names.has(p.name.toLowerCase())) {
            emit({
              dedupe: refHash(p.name, o),
              confidence: "low",
              title: `Mass-assignment candidate field '${p.name}'`,
              evidence: `Client input carries privilege/value field \`${p.name}\` (mass-assignment candidate).`,
            });
            return;
          }
        if (MASSASSIGN_RE.test(o.reqBody))
          emit({
            dedupe: hashValue("json" + o.host + o.path),
            confidence: "low",
            evidence:
              "Request JSON body carries a privilege/value field (mass-assignment candidate).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "param-idor",
      title: "Direct object-id candidate parameter",
      tier: "candidate",
      cwe: ["CWE-639"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: hasInput,
      run: ({ o, emit }) => {
        // NOTE: very noisy — flags a raw numeric/GUID id in an id-shaped param.
        // Confirmation needs cross-account diffing (out of scope, CHECKS.md §25).
        for (const p of paramsOf(o)) {
          const n = p.name.toLowerCase();
          const idName = n === "id" || /(?:^|_)id$/.test(n) || n === "uid";
          if (!idName) continue;
          const guid =
            /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
              p.value,
            );
          if (/^\d{1,}$/.test(p.value) || guid)
            emit({
              dedupe: refHash(p.name, o),
              confidence: "low",
              title: `Object-id parameter '${p.name}' (IDOR/BOLA candidate)`,
              evidence: `Object-id parameter \`${p.name}\` carries a raw ${guid ? "GUID" : "numeric"} id (IDOR/BOLA candidate).`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "param-debug-toggle",
      title: "Debug/admin toggle parameter",
      tier: "candidate",
      cwe: ["CWE-489"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: hasInput,
      run: ({ o, emit }) => {
        for (const p of paramsOf(o))
          if (has(DEBUG_NAMES, p.name))
            emit({
              dedupe: refHash(p.name, o),
              confidence: "low",
              title: `Debug/admin toggle parameter '${p.name}'`,
              evidence: `Debug/admin toggle parameter \`${p.name}\` present.`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "param-cloud-metadata",
      title: "Cloud-metadata endpoint referenced in input",
      tier: "candidate",
      cwe: ["CWE-918"],
      owasp: "A10:2021 Server-Side Request Forgery",
    },
    {
      when: (o) => hasInput(o),
      run: ({ o, emit }) => {
        for (const p of paramsOf(o))
          if (METADATA.test(p.value)) {
            emit({
              dedupe: refHash(p.name, o),
              confidence: "medium",
              title: `Parameter '${p.name}' references a cloud-metadata endpoint`,
              evidence: `Parameter \`${p.name}\` references a cloud-metadata endpoint (SSRF surface).`,
            });
            return;
          }
        if (METADATA.test(o.reqBody))
          emit({
            dedupe: hashValue("meta" + o.host + o.path),
            confidence: "medium",
            evidence:
              "Request body references a cloud-metadata endpoint (SSRF surface).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "param-prototype-pollution",
      title: "Prototype-pollution parameter shape",
      tier: "candidate",
      cwe: ["CWE-1321"],
      owasp: "A03:2021 Injection",
    },
    {
      when: (o) => o.query.length > 0 || o.reqBody !== "",
      run: ({ o, emit }) => {
        for (const p of paramsOf(o))
          if (
            PROTO_NAME.test(p.name) ||
            /(?:^|[.[])(?:__proto__|constructor|prototype)(?:$|[.\]])/i.test(
              p.name,
            )
          ) {
            emit({
              dedupe: refHash(p.name, o),
              confidence: "low",
              title: `Parameter '${p.name}' targets the object prototype`,
              evidence: `Parameter name \`${p.name}\` targets the object prototype (prototype-pollution shape).`,
            });
            return;
          }
        if (PROTO_JSON.test(o.reqBody))
          emit({
            dedupe: hashValue("proto" + o.host + o.path),
            confidence: "low",
            evidence:
              "Request JSON body contains a `__proto__`/`constructor`/`prototype` key (prototype-pollution shape).",
          });
      },
    },
  ),
];
