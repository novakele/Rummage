import { headerMap } from "./headers";
import type {
  CookiePair,
  Observed,
  QueryParam,
  RawExchange,
  SetCookie,
} from "./types";

/** decodeURIComponent that never throws (malformed % sequences pass through). */
function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

/** Split a URL (full or path-only) into path + parsed query. Fragment dropped. */
function splitUrl(url: string): { path: string; query: QueryParam[] } {
  let rest = url;
  const scheme = rest.indexOf("://");
  if (scheme !== -1) rest = afterAuthority(rest.slice(scheme + 3));
  // Protocol-relative URL (//host/path): strip the authority too, else the
  // host leaks into `path`.
  else if (rest.startsWith("//")) rest = afterAuthority(rest.slice(2));
  const hash = rest.indexOf("#");
  if (hash !== -1) rest = rest.slice(0, hash);
  const q = rest.indexOf("?");
  let path = q === -1 ? rest : rest.slice(0, q);
  if (path === "") path = "/"; // e.g. "https://host?a=1" — authority then query
  const query = q === -1 ? [] : parseQuery(rest.slice(q + 1));
  return { path, query };
}

/** Everything from the first `/`, `?` or `#` after the authority (else "/"). */
function afterAuthority(afterHost: string): string {
  const m = /[/?#]/.exec(afterHost);
  return m ? afterHost.slice(m.index) : "/";
}

function parseQuery(qs: string): QueryParam[] {
  const out: QueryParam[] = [];
  for (const pair of qs.split("&")) {
    if (pair === "") continue;
    const eq = pair.indexOf("=");
    const name = eq === -1 ? pair : pair.slice(0, eq);
    const value = eq === -1 ? "" : pair.slice(eq + 1);
    out.push({ name: safeDecode(name), value: safeDecode(value) });
  }
  return out;
}

function parseCookies(header: string | undefined): CookiePair[] {
  if (header === undefined || header === "") return [];
  const out: CookiePair[] = [];
  for (const part of header.split(";")) {
    const p = part.trim();
    if (p === "") continue;
    const eq = p.indexOf("=");
    if (eq === -1) {
      out.push({ name: p, value: "" });
    } else {
      out.push({ name: p.slice(0, eq).trim(), value: p.slice(eq + 1).trim() });
    }
  }
  return out;
}

function parseSetCookie(raw: string): SetCookie {
  const parts = raw.split(";");
  const first = parts[0] ?? "";
  const eq = first.indexOf("=");
  const name = eq === -1 ? first.trim() : first.slice(0, eq).trim();
  const value = eq === -1 ? "" : first.slice(eq + 1).trim();
  const c: SetCookie = { name, value, secure: false, httpOnly: false, raw };
  for (let i = 1; i < parts.length; i++) {
    const p = (parts[i] ?? "").trim();
    const e = p.indexOf("=");
    const an = (e === -1 ? p : p.slice(0, e)).toLowerCase();
    const av = e === -1 ? "" : p.slice(e + 1).trim();
    if (an === "secure") c.secure = true;
    else if (an === "httponly") c.httpOnly = true;
    else if (an === "samesite") c.sameSite = av.toLowerCase();
    else if (an === "domain") c.domain = av;
    else if (an === "path") c.path = av;
    else if (an === "max-age") {
      const n = Number(av);
      if (Number.isFinite(n)) c.maxAge = n;
    } else if (an === "expires") c.expires = av;
  }
  return c;
}

/** Build the parsed `Observed` a check sees from a raw exchange. Pure, never throws. */
export function observe(raw: RawExchange): Observed {
  const reqHeaders = headerMap(raw.reqHeaders);
  const resHeaders = headerMap(raw.resHeaders);
  const { path, query } = splitUrl(raw.url);
  const reqCookies = parseCookies(reqHeaders.get("cookie"));
  const setCookies = resHeaders.all("set-cookie").map(parseSetCookie);
  const ct = resHeaders.get("content-type") ?? "";
  const mime = (ct.split(";")[0] ?? "").trim().toLowerCase();
  const isHtml = mime === "text/html" || mime === "application/xhtml+xml";
  const isJs =
    /javascript|ecmascript/.test(mime) ||
    mime === "text/js" ||
    mime === "module";
  const isJson = mime === "application/json" || mime.endsWith("+json");
  return {
    method: raw.method.toUpperCase(),
    url: raw.url,
    host: raw.host,
    port: raw.port,
    tls: raw.tls,
    path,
    query,
    reqHeaders,
    reqBody: raw.reqBody,
    reqCookies,
    status: raw.status,
    resHeaders,
    setCookies,
    mime,
    resBody: raw.resBody,
    isHtml,
    isJs,
    isJson,
  };
}
