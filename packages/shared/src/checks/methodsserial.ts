/**
 * §17 HTTP methods & protocol structure, §19 serialized & dangerous content, and
 * the §24b "Serialized formats" / "Protocols & content types" subsections. Same
 * shape as headers.ts: one `defineCheck` per CHECKS.md row, cheap `when`, tiny
 * `run`. Pure — only string/RegExp work, no network/Node/DOM. Serialized-magic
 * matchers scan request + response bodies (plus one URL-decoded layer of the
 * request body, since form-POSTed payloads are percent-encoded).
 */
import { defineCheck } from "../define";
import { hashValue } from "../helpers";
import type { Check, Observed } from "../types";

const A05 = "A05:2021 Security Misconfiguration";
const A03 = "A03:2021 Injection";
const A01 = "A01:2021 Broken Access Control";
const A08 = "A08:2021 Software and Data Integrity Failures";
const A10 = "A10:2021 Server-Side Request Forgery (SSRF)";

/** decodeURIComponent that never throws (malformed `%` sequences pass through). */
function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

/** Request + response bodies, plus a URL-decoded view of the request body. */
function bodyTexts(o: Observed): string[] {
  const t = [o.reqBody, o.resBody];
  const d = safeDecode(o.reqBody);
  if (d !== o.reqBody) t.push(d);
  return t;
}
function bodyHas(o: Observed, needle: string): boolean {
  return bodyTexts(o).some((t) => t.includes(needle));
}
function bodyMatch(o: Observed, re: RegExp): boolean {
  return bodyTexts(o).some((t) => re.test(t));
}

/** Both request and response Content-Type values, lower-cased, joined. */
function contentTypes(o: Observed): string {
  return `${o.reqHeaders.get("content-type") ?? ""} ${
    o.resHeaders.get("content-type") ?? ""
  }`.toLowerCase();
}

const DANGEROUS_METHODS = new Set([
  "PUT",
  "DELETE",
  "TRACE",
  "TRACK",
  "CONNECT",
  "PROPFIND",
  "PROPPATCH",
  "MKCOL",
  "COPY",
  "MOVE",
  "LOCK",
  "UNLOCK",
  "SEARCH",
]);
const METHOD_TOKEN = /[A-Z]+/g;
/** Dangerous methods named in an `Allow` / `Access-Control-Allow-Methods` value. */
function dangerousInList(v: string): string[] {
  const found = (v.toUpperCase().match(METHOD_TOKEN) ?? []).filter((m) =>
    DANGEROUS_METHODS.has(m),
  );
  return [...new Set(found)];
}

// --- raw serialization magic (non-ASCII bytes, built so the source stays ASCII) ---
const JAVA_MAGIC = String.fromCharCode(0xac, 0xed, 0x00, 0x05);
const RUBY_MAGIC = String.fromCharCode(0x04, 0x08);

export const methodsSerialChecks: Check[] = [
  // ------------------------------- §17 -------------------------------
  defineCheck(
    {
      id: "method-dangerous-observed",
      title: "Dangerous HTTP method observed",
      tier: "candidate",
      cwe: ["CWE-650"],
      owasp: A05,
    },
    {
      // NOTE: fires on an observed request or on an advertised method list; it
      // won't surface on ordinary GET browsing.
      run: ({ o, emit }) => {
        if (
          DANGEROUS_METHODS.has(o.method) &&
          o.status >= 200 &&
          o.status < 300
        )
          emit({
            dedupe: `req:${o.method}`,
            confidence: "medium",
            title: `Dangerous method ${o.method} returned ${o.status}`,
            evidence: `Observed \`${o.method}\` request returned ${o.status}.`,
          });
        const advertised = new Set<string>();
        for (const h of ["allow", "access-control-allow-methods"])
          for (const v of o.resHeaders.all(h))
            for (const m of dangerousInList(v)) advertised.add(m);
        if (advertised.size > 0) {
          const list = [...advertised].sort().join(", ");
          emit({
            dedupe: `adv:${list}`,
            confidence: "low",
            title: `Response advertises dangerous method(s): ${list}`,
            evidence: `Response advertises dangerous method(s): \`${list}\`.`,
          });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "method-trace-enabled",
      title: "TRACE enabled (Cross-Site Tracing)",
      tier: "confirmed",
      cwe: ["CWE-693"],
      owasp: A05,
    },
    {
      when: (o) => o.method === "TRACE",
      run: ({ o, emit }) => {
        if (o.status >= 200 && o.status < 300)
          emit({
            dedupe: "trace",
            confidence: "high",
            evidence: `\`TRACE\` returned ${o.status} (Cross-Site Tracing).`,
          });
      },
    },
  ),
  defineCheck(
    {
      id: "proto-smuggling-te-cl",
      title: "Request-smuggling precondition (TE + CL)",
      tier: "candidate",
      cwe: ["CWE-444"],
      owasp: A05,
    },
    {
      when: (o) => o.reqHeaders.has("transfer-encoding"),
      run: ({ o, emit }) => {
        if (o.reqHeaders.has("content-length"))
          emit({
            dedupe: "te-cl",
            confidence: "medium",
            evidence:
              "Request carries both `Transfer-Encoding` and `Content-Length`.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "proto-te-obfuscated",
      title: "Obfuscated Transfer-Encoding",
      tier: "candidate",
      cwe: ["CWE-444"],
      owasp: A05,
    },
    {
      when: (o) => o.reqHeaders.has("transfer-encoding"),
      run: ({ o, emit }) => {
        const vals = o.reqHeaders.all("transfer-encoding");
        if (vals.length > 1) {
          emit({
            dedupe: "te-dup",
            confidence: "medium",
            evidence: "Duplicate `Transfer-Encoding` request headers.",
          });
          return;
        }
        const raw = vals[0] ?? "";
        const norm = raw.trim().toLowerCase();
        // Clean value is exactly "chunked"; anything else touching "chunk" is a tell.
        if (norm !== "chunked" && /chunk/i.test(raw))
          emit({
            dedupe: hashValue(raw),
            confidence: "medium",
            evidence: `Odd \`Transfer-Encoding: ${raw}\` (not a clean \`chunked\`).`,
          });
        else if (raw !== raw.trim() && norm === "chunked")
          emit({
            dedupe: "te-ws",
            confidence: "medium",
            evidence: "`Transfer-Encoding` value has surrounding whitespace.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "proto-duplicate-content-length",
      title: "Duplicate Content-Length",
      tier: "confirmed",
      cwe: ["CWE-444"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        for (const [where, hm] of [
          ["request", o.reqHeaders],
          ["response", o.resHeaders],
        ] as const) {
          const vals = hm.all("content-length");
          const distinct = new Set(vals.map((v) => v.trim()));
          if (vals.length > 1 && distinct.size > 1)
            emit({
              dedupe: `${where}:${[...distinct].sort().join(",")}`,
              confidence: "high",
              evidence: `Differing \`Content-Length\` values on the ${where}: \`${[
                ...distinct,
              ].join("`, `")}\`.`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "proto-param-pollution",
      title: "HTTP parameter pollution",
      tier: "candidate",
      cwe: ["CWE-235"],
      owasp: A03,
    },
    {
      run: ({ o, emit }) => {
        const counts = new Map<string, number>();
        for (const q of o.query)
          counts.set(q.name, (counts.get(q.name) ?? 0) + 1);
        if (/urlencoded/.test(contentTypes(o)))
          for (const pair of o.reqBody.split("&")) {
            if (pair === "") continue;
            const name = safeDecode(pair.split("=")[0] ?? "");
            counts.set(name, (counts.get(name) ?? 0) + 1);
          }
        for (const [name, n] of counts)
          if (n >= 2 && name !== "")
            emit({
              dedupe: `hpp:${name}`,
              confidence: "low",
              title: `Parameter '${name}' appears ${n} times (HTTP parameter pollution)`,
              evidence: `Parameter \`${name}\` appears ${n} times in one request.`,
            });
      },
    },
  ),
  defineCheck(
    {
      id: "method-verb-tampering",
      title: "Verb tampering / method override",
      tier: "candidate",
      cwe: ["CWE-650"],
      owasp: A01,
    },
    {
      run: ({ o, emit }) => {
        for (const h of [
          "x-http-method-override",
          "x-http-method",
          "x-method-override",
        ]) {
          const v = o.reqHeaders.get(h);
          if (v !== undefined && v !== "")
            emit({
              dedupe: `override:${h}`,
              confidence: "medium",
              title: `Method-override header '${h}' present`,
              evidence: `Method-override header \`${h}: ${v}\`.`,
            });
        }
        // State change via GET: a mutating action carried on a GET query param.
        if (o.method === "GET")
          for (const q of o.query)
            if (
              /^(action|do|op|cmd|mode|method)$/i.test(q.name) &&
              /^(delete|remove|destroy|drop|update|create|edit|save|add)$/i.test(
                q.value,
              )
            )
              emit({
                dedupe: `get:${q.name}=${q.value}`,
                confidence: "low",
                title: `GET carries mutating param '${q.name}'`,
                evidence: `GET request carries a mutating param \`${q.name}=${q.value}\`.`,
              });
      },
    },
  ),
  defineCheck(
    {
      id: "proto-host-header-reflected",
      title: "Host header injection / reflection",
      tier: "candidate",
      cwe: ["CWE-644"],
      owasp: A05,
    },
    {
      // NOTE: plain `Host` reflection is self-referential and normal, so this
      // keys off `X-Forwarded-Host`/`X-Host` — a value the app should not trust.
      when: (o) =>
        o.reqHeaders.has("x-forwarded-host") || o.reqHeaders.has("x-host"),
      run: ({ o, emit }) => {
        const loc = o.resHeaders.get("location") ?? "";
        for (const h of ["x-forwarded-host", "x-host"]) {
          const v = o.reqHeaders.get(h);
          if (v === undefined || v === "") continue;
          // A proxy may legitimately set XFH to the real host → benign echo.
          if (v.toLowerCase() === o.host.toLowerCase()) continue;
          if (loc.includes(v) || o.resBody.includes(v))
            emit({
              dedupe: `${h}:${hashValue(v)}`,
              confidence: "medium",
              title: `'${h}' header reflected into response (Host injection)`,
              evidence: `\`${h}\` value is reflected into the response (Location/body).`,
            });
        }
      },
    },
  ),
  defineCheck(
    {
      id: "method-verbose-allow",
      title: "Verbose Allow / OPTIONS method list",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    {
      when: (o) => o.resHeaders.has("allow"),
      run: ({ o, emit }) => {
        const v = o.resHeaders.get("allow") ?? "";
        const methods = v.toUpperCase().match(METHOD_TOKEN) ?? [];
        if (new Set(methods).size >= 5)
          emit({
            dedupe: hashValue(v),
            confidence: "low",
            evidence: `Broad method list disclosed: \`Allow: ${v}\`.`,
          });
      },
    },
  ),

  // ------------------------------- §19 -------------------------------
  defineCheck(
    {
      id: "serial-java-object",
      title: "Java serialized object",
      tier: "confirmed",
      cwe: ["CWE-502"],
      owasp: A08,
    },
    {
      run: ({ o, emit }) => {
        if (
          contentTypes(o).includes("application/x-java-serialized-object") ||
          bodyMatch(o, /rO0AB[A-Za-z0-9+/]/) ||
          bodyHas(o, JAVA_MAGIC)
        )
          emit({
            dedupe: "java",
            confidence: "high",
            evidence: "Java serialized-object marker (`rO0AB` / `\\xac\\xed`).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "serial-php-object",
      title: "PHP serialized object",
      tier: "candidate",
      cwe: ["CWE-502"],
      owasp: A08,
    },
    {
      run: ({ o, emit }) => {
        if (
          bodyMatch(o, /O:\d+:"[^"]+":\d+:\{/) ||
          bodyMatch(o, /a:\d+:\{[is]:/)
        )
          emit({
            dedupe: "php",
            confidence: "medium",
            evidence: 'PHP serialized value (`O:<n>:"…":{` / `a:<n>:{`).',
          });
      },
    },
  ),
  defineCheck(
    {
      id: "serial-python-pickle",
      title: "Python pickle",
      tier: "candidate",
      cwe: ["CWE-502"],
      owasp: A08,
    },
    {
      run: ({ o, emit }) => {
        if (
          bodyHas(o, "__reduce__") ||
          bodyHas(o, "cos\nsystem") ||
          bodyHas(o, "cposix\nsystem") ||
          bodyMatch(o, /gASV[A-Za-z0-9+/]/) // base64 of \x80\x04\x95 (pickle proto 4)
        )
          emit({
            dedupe: "pickle",
            confidence: "medium",
            evidence: "Python pickle marker (`__reduce__` / `gASV…`).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "serial-dotnet-binaryformatter",
      title: ".NET BinaryFormatter / ViewState without MAC",
      tier: "candidate",
      cwe: ["CWE-502"],
      owasp: A08,
    },
    {
      // NOTE: MAC presence can't be proven passively; ViewState is flagged as a
      // surface to verify, the `AAEAAAD/////` marker is the strong BinaryFormatter tell.
      run: ({ o, emit }) => {
        if (bodyHas(o, "AAEAAAD/////"))
          emit({
            dedupe: "binaryformatter",
            confidence: "medium",
            evidence: ".NET BinaryFormatter marker (`AAEAAAD/////`).",
          });
        else if (
          bodyHas(o, "__VIEWSTATE") ||
          o.query.some((q) => q.name === "__VIEWSTATE")
        )
          emit({
            dedupe: "viewstate",
            confidence: "low",
            evidence: "`__VIEWSTATE` present — verify EnableViewStateMac.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "serial-ruby-marshal",
      title: "Ruby Marshal / unsafe YAML",
      tier: "confirmed",
      cwe: ["CWE-502"],
      owasp: A08,
    },
    {
      run: ({ o, emit }) => {
        if (bodyMatch(o, /!ruby\/(object|hash|struct|string):/)) {
          emit({
            dedupe: "yaml",
            confidence: "high",
            evidence: "Unsafe YAML tag (`!ruby/object:`).",
          });
          return;
        }
        if (bodyTexts(o).some((t) => t.startsWith(RUBY_MAGIC)))
          emit({
            dedupe: "marshal",
            confidence: "medium",
            evidence: "Ruby Marshal magic (`\\x04\\x08`) at body start.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "serial-xml-doctype",
      title: "XML with DOCTYPE / DTD (XXE indicator)",
      tier: "candidate",
      cwe: ["CWE-611"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        // `<!ENTITY` and external SYSTEM refs are strong; bare `<!DOCTYPE html>` is not.
        if (
          bodyHas(o, "<!ENTITY") ||
          bodyMatch(o, /SYSTEM\s+["']file:/i) ||
          bodyMatch(o, /<!DOCTYPE(?!\s+html[\s>])/i)
        )
          emit({
            dedupe: "xxe",
            confidence: "medium",
            evidence:
              "XML DOCTYPE/DTD present (`<!ENTITY` / external `SYSTEM`).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "serial-multipart-polyglot",
      title: "Multipart polyglot upload",
      tier: "candidate",
      cwe: ["CWE-434"],
      owasp: A05,
    },
    {
      when: (o) =>
        (o.reqHeaders.get("content-type") ?? "")
          .toLowerCase()
          .includes("multipart/form-data"),
      run: ({ o, emit }) => {
        if (
          /content-type:\s*image\/[^\r\n]*\r?\n[^\S\r\n]*\r?\n\s*(<\?php|<script|<svg)/i.test(
            o.reqBody,
          )
        )
          emit({
            dedupe: "polyglot",
            confidence: "medium",
            evidence:
              "Upload part declared `image/*` but body starts with markup/code.",
          });
      },
    },
  ),

  // ---------------------- §24b serialized formats ----------------------
  defineCheck(
    {
      id: "serial-amf",
      title: "AMF / BlazeDS endpoint",
      tier: "candidate",
      cwe: ["CWE-502"],
      owasp: A08,
    },
    {
      run: ({ o, emit }) => {
        if (contentTypes(o).includes("application/x-amf"))
          emit({
            dedupe: "amf",
            confidence: "medium",
            evidence: "`Content-Type: application/x-amf` (Flex/BlazeDS).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "serial-gwt-rpc",
      title: "GWT-RPC serialized payload",
      tier: "info",
      cwe: ["CWE-502"],
      owasp: A08,
    },
    {
      run: ({ o, emit }) => {
        if (
          contentTypes(o).includes("text/x-gwt-rpc") ||
          /^\/\/(OK|EX)/.test(o.resBody) ||
          /^\d+\|\d+\|/.test(o.reqBody)
        )
          emit({
            dedupe: "gwt",
            confidence: "low",
            evidence: "GWT-RPC payload (`text/x-gwt-rpc` / `//OK` / `n|n|…`).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "serial-node-serialize",
      title: "node-serialize payload",
      tier: "confirmed",
      cwe: ["CWE-502"],
      owasp: A08,
    },
    {
      run: ({ o, emit }) => {
        if (bodyHas(o, "_$$ND_FUNC$$_"))
          emit({
            dedupe: "node-serialize",
            confidence: "high",
            evidence:
              "node-serialize marker (`_$$ND_FUNC$$_`) — RCE on unserialize.",
          });
      },
    },
  ),

  // ------------------- §24b protocols / content types -------------------
  defineCheck(
    {
      id: "proto-grpc",
      title: "gRPC / gRPC-Web endpoint",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        if (!contentTypes(o).includes("application/grpc")) return;
        const verbose =
          (o.resHeaders.get("grpc-message") ?? "") !== "" ||
          o.resHeaders.has("grpc-status");
        emit({
          dedupe: "grpc",
          confidence: verbose ? "medium" : "low",
          evidence: verbose
            ? "gRPC endpoint exposing `grpc-status`/`grpc-message` (verbose errors)."
            : "gRPC endpoint (`Content-Type: application/grpc`).",
        });
      },
    },
  ),
  defineCheck(
    {
      id: "proto-odata",
      title: "OData endpoint / $metadata schema",
      tier: "candidate",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        const hasVer =
          o.resHeaders.has("odata-version") ||
          o.reqHeaders.has("odata-version");
        const hasQ = o.query.some((q) =>
          /^\$(metadata|filter|expand|select|orderby)/i.test(q.name),
        );
        const hasEdmx =
          o.resBody.includes("edmx:Edmx") ||
          o.resBody.includes("edmx:DataServices");
        if (hasVer || hasQ || hasEdmx)
          emit({
            dedupe: "odata",
            confidence: "low",
            evidence:
              "OData surface (`OData-Version` / `$metadata` / `$filter`).",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "proto-xml-rpc",
      title: "XML-RPC endpoint reachable",
      tier: "candidate",
      cwe: ["CWE-918"],
      owasp: A10,
    },
    {
      run: ({ o, emit }) => {
        if (
          o.path.toLowerCase().endsWith("xmlrpc.php") ||
          o.resHeaders.has("x-pingback") ||
          bodyHas(o, "<methodCall") ||
          bodyHas(o, "<methodResponse")
        )
          emit({
            dedupe: "xmlrpc",
            confidence: "medium",
            title: `XML-RPC endpoint reachable at ${o.path}`,
            evidence:
              "XML-RPC endpoint (`xmlrpc.php` / `<methodCall>` / `X-Pingback`) — SSRF/brute amplification.",
          });
      },
    },
  ),
  defineCheck(
    {
      id: "proto-sse",
      title: "Server-Sent Events stream",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    {
      // NOTE: can't prove it's unauthenticated passively; reported as a surface.
      when: (o) => o.mime === "text/event-stream",
      run: ({ emit }) => {
        emit({
          dedupe: "sse",
          confidence: "low",
          evidence: "`Content-Type: text/event-stream` (SSE stream).",
        });
      },
    },
  ),
  defineCheck(
    {
      id: "proto-protobuf",
      title: "Protobuf body (non-gRPC)",
      tier: "info",
      cwe: ["CWE-200"],
      owasp: A05,
    },
    {
      run: ({ o, emit }) => {
        const ct = contentTypes(o);
        if (
          !ct.includes("application/grpc") &&
          (ct.includes("application/x-protobuf") ||
            ct.includes("application/protobuf") ||
            ct.includes("application/vnd.google.protobuf"))
        )
          emit({
            dedupe: "protobuf",
            confidence: "low",
            evidence: "Protobuf body (`application/x-protobuf`).",
          });
      },
    },
  ),
];
