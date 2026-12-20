import { shortHash } from "./hash";
import type { Observed } from "./types";

/** Cookie names that usually carry a session/auth token. */
export const SESSION_COOKIE_NAMES = new Set([
  "session",
  "sessionid",
  "sess",
  "sid",
  "phpsessid",
  "jsessionid",
  "asp.net_sessionid",
  "connect.sid",
  "laravel_session",
  "rack.session",
  "auth",
  "token",
  "access_token",
  "jwt",
  "remember_token",
  "rememberme",
  "cfid",
  "cftoken",
  ".aspxauth",
  "ps_token",
  "ltpatoken",
  "ltpatoken2",
  "next-auth.session-token",
]);

export function isLikelySessionCookie(name: string): boolean {
  const n = name.toLowerCase();
  return (
    SESSION_COOKIE_NAMES.has(n) ||
    n.endsWith("_session") ||
    n.endsWith("session")
  );
}

/** Private / loopback / link-local IPv4 literals. */
export const RFC1918_RE =
  /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.0\.0\.1|169\.254\.\d{1,3}\.\d{1,3})\b/;

/** True when the response body is text we can usefully grep (html/js/json/plain/xml). */
export function hasTextBody(o: Observed): boolean {
  return (
    o.resBody !== "" &&
    (o.isHtml ||
      o.isJs ||
      o.isJson ||
      o.mime.startsWith("text/") ||
      o.mime.includes("xml"))
  );
}

/** Dedupe component for "this exact value" findings. */
export function hashValue(v: string): string {
  return shortHash(v);
}
