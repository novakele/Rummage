/**
 * Check-id prefix → category ("family"), the single source of truth used by the
 * backend (findings reporter grouping) and the frontend (config-UI sections).
 * Subcategories live in subcategory.ts; their display order is SUBCATEGORY_ORDER.
 */
const FAMILY: Record<string, string> = {
  secret: "Secrets",
  known: "Secrets",
  jwt: "Auth & tokens",
  oauth: "Auth & tokens",
  saml: "Auth & tokens",
  auth: "Auth & tokens",
  cookie: "Cookies & sessions",
  cors: "CORS & caching",
  cache: "CORS & caching",
  transport: "Transport & TLS",
  hsts: "Transport & TLS",
  hdr: "Security headers",
  csp: "Security headers",
  xfo: "Security headers",
  xcto: "Security headers",
  referrer: "Security headers",
  permissions: "Security headers",
  clickjacking: "Security headers",
  content: "Security headers",
  pii: "Info disclosure",
  disclosure: "Info disclosure",
  takeover: "Info disclosure",
  file: "Exposed files & defaults",
  default: "Exposed files & defaults",
  inject: "Injection",
  xss: "Injection",
  param: "Injection",
  csrf: "Injection",
  graphql: "API & methods",
  jsonp: "API & methods",
  api: "API & methods",
  method: "API & methods",
  serial: "API & methods",
  proto: "API & methods",
  client: "Client-side",
  tech: "Tech stack & EOL",
};

/** Display order of categories in the config UI; unmapped prefixes fall to "Other". */
export const CATEGORY_ORDER = [
  "Secrets",
  "Auth & tokens",
  "Cookies & sessions",
  "Transport & TLS",
  "Security headers",
  "CORS & caching",
  "Info disclosure",
  "Exposed files & defaults",
  "Injection",
  "API & methods",
  "Client-side",
  "Tech stack & EOL",
  "Other",
];

/** The check's category, e.g. "Secrets"; "Other" when its prefix is unmapped. */
export function familyOf(checkId: string): string {
  return FAMILY[checkId.split("-", 1)[0] ?? ""] ?? "Other";
}

/** The grouped finding reporter, e.g. "Rummage: Secrets". */
export function familyReporter(checkId: string): string {
  const family = familyOf(checkId);
  return family === "Other" ? "Rummage" : `Rummage: ${family}`;
}
