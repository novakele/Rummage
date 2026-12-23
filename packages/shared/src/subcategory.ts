/**
 * Second-level grouping for the config UI: every check gets a subcategory
 * within its category, so each category collapses into themed sub-sections.
 *
 * Most families split cleanly by the id's leading token (TOKEN_SUB). The rest
 * (secrets, cookies, client-side, exposed files, security headers, tech) are
 * thematic and mapped per id (SECRET_SUBFAMILY + EXPLICIT). The subcategory
 * test asserts every check maps — a new check with no rule fails it.
 */

/** Secret-check id → subcategory; `known-*` group by prefix below. */
const SECRET_SUBFAMILY: Record<string, string> = {
  "secret-aws-access-key-id": "Cloud providers",
  "secret-google-api-key": "Cloud providers",
  "secret-gcp-oauth-client-secret": "Cloud providers",
  "secret-gcp-service-account-json": "Cloud providers",
  "secret-digitalocean-token": "Cloud providers",
  "secret-azure-storage-key": "Cloud providers",
  "secret-azure-ad-client-secret": "Cloud providers",
  "secret-firebase-config": "Cloud providers",

  "secret-github-token": "Source control & packages",
  "secret-github-fine-grained-pat": "Source control & packages",
  "secret-gitlab-pat": "Source control & packages",
  "secret-npm-token": "Source control & packages",
  "secret-pypi-token": "Source control & packages",

  "secret-slack-token": "Third-party / SaaS APIs",
  "secret-slack-webhook": "Third-party / SaaS APIs",
  "secret-stripe-secret-key": "Third-party / SaaS APIs",
  "secret-twilio-api-key": "Third-party / SaaS APIs",
  "secret-sendgrid-key": "Third-party / SaaS APIs",
  "secret-openai-key": "Third-party / SaaS APIs",
  "secret-anthropic-key": "Third-party / SaaS APIs",
  "secret-shopify-token": "Third-party / SaaS APIs",
  "secret-square-token": "Third-party / SaaS APIs",
  "secret-mailchimp-key": "Third-party / SaaS APIs",
  "secret-postman-key": "Third-party / SaaS APIs",
  "secret-telegram-bot-token": "Third-party / SaaS APIs",
  "secret-atlassian-token": "Third-party / SaaS APIs",
  "secret-databricks-token": "Third-party / SaaS APIs",
  "secret-planetscale-token": "Third-party / SaaS APIs",
  "secret-doppler-token": "Third-party / SaaS APIs",
  "secret-vault-token": "Third-party / SaaS APIs",
  "secret-newrelic-key": "Third-party / SaaS APIs",
  "secret-dynatrace-token": "Third-party / SaaS APIs",
  "secret-grafana-token": "Third-party / SaaS APIs",

  "secret-private-key": "Credentials & crypto material",
  "secret-db-connection-string": "Credentials & crypto material",
  "secret-basic-auth-url": "Credentials & crypto material",
  "secret-jwt-in-body": "Credentials & crypto material",
  "secret-hardcoded-password": "Credentials & crypto material",
  "secret-env-app-key": "Credentials & crypto material",
  "secret-env-secret-line": "Credentials & crypto material",
  "secret-api-key-in-query": "Credentials & crypto material",
  "secret-generic-api-key": "Credentials & crypto material",
};

/** Leading id token → subcategory, for families that split cleanly by it. */
const TOKEN_SUB: Record<string, string> = {
  // Auth & tokens
  jwt: "JWT",
  oauth: "OAuth / OIDC",
  saml: "SAML",
  auth: "Credentials transport",
  // CORS & caching
  cors: "CORS",
  cache: "Caching",
  // Transport & TLS
  hsts: "HSTS",
  transport: "Cleartext & mixed content",
  // Info disclosure
  disclosure: "Server & error disclosure",
  takeover: "Subdomain takeover",
  pii: "PII & regulated data",
  // API & methods
  api: "REST / API design",
  graphql: "GraphQL",
  jsonp: "JSONP / XSSI",
  method: "HTTP methods",
  proto: "Protocol & smuggling",
  serial: "Deserialization",
  // Injection
  csrf: "CSRF",
  inject: "Reflection & error signals",
  xss: "Reflection & error signals",
  param: "Suspicious parameters",
  // Security headers (clean tokens; mixed hdr-* handled in EXPLICIT)
  csp: "Content-Security-Policy",
  clickjacking: "Framing & clickjacking",
  xfo: "Framing & clickjacking",
  xcto: "Content-type & MIME",
  content: "Content-type & MIME",
  referrer: "Referrer, permissions & other",
  permissions: "Referrer, permissions & other",
  // Exposed files & defaults
  default: "Default & sample content",
};

/** Per-id subcategory for the thematic families (no clean token split). */
const EXPLICIT: Record<string, string> = {
  // Cookies & sessions
  "cookie-session-no-httponly": "Cookie flags & scope",
  "cookie-session-no-secure": "Cookie flags & scope",
  "cookie-no-samesite": "Cookie flags & scope",
  "cookie-samesite-none-insecure": "Cookie flags & scope",
  "cookie-samesite-invalid": "Cookie flags & scope",
  "cookie-prefix-misuse": "Cookie flags & scope",
  "cookie-broad-scope": "Cookie flags & scope",
  "cookie-session-id-in-url": "Session management",
  "cookie-session-id-in-referer": "Session management",
  "cookie-persistent-session": "Session management",
  "cookie-session-fixation": "Session management",
  "cookie-predictable-session-id": "Session management",
  "cookie-cross-site-sent": "Session management",
  "cookie-reflected-input": "Cookie content leaks",
  "cookie-password-value": "Cookie content leaks",
  "cookie-bigip-internal-ip": "Cookie content leaks",

  // Client-side
  "client-cdn-script-no-sri": "Third-party scripts & SRI",
  "client-sri-weak-hash": "Third-party scripts & SRI",
  "client-malicious-script-host": "Third-party scripts & SRI",
  "client-importmap-external": "Third-party scripts & SRI",
  "client-dom-xss-sink": "DOM XSS & dangerous sinks",
  "client-dom-xss-source-sink": "DOM XSS & dangerous sinks",
  "client-dom-open-redirect": "DOM XSS & dangerous sinks",
  "client-js-uri-sink": "DOM XSS & dangerous sinks",
  "client-inline-event-handler": "DOM XSS & dangerous sinks",
  "client-postmessage-wildcard": "DOM XSS & dangerous sinks",
  "client-postmessage-no-origin": "DOM XSS & dangerous sinks",
  "client-target-blank-noopener": "Page & form hygiene",
  "client-storage-token": "Page & form hygiene",
  "client-iframe-no-sandbox": "Page & form hygiene",
  "client-sensitive-form-get": "Page & form hygiene",
  "client-hidden-sensitive-field": "Page & form hygiene",
  "client-html-comment-secret": "Page & form hygiene",

  // Exposed files (default-* handled by TOKEN_SUB)
  "file-git-exposed": "Source & VCS exposure",
  "file-vcs-exposed": "Source & VCS exposure",
  "file-backup-source": "Source & VCS exposure",
  "file-source-map": "Source & VCS exposure",
  "file-ds-store": "Source & VCS exposure",
  "file-editor-artifacts": "Source & VCS exposure",
  "file-web-inf": "Source & VCS exposure",
  "file-env-exposed": "Config, dumps & credentials",
  "file-config-exposed": "Config, dumps & credentials",
  "file-cloud-credentials": "Config, dumps & credentials",
  "file-db-dump": "Config, dumps & credentials",
  "file-log-exposed": "Config, dumps & credentials",
  "file-core-dump": "Config, dumps & credentials",
  "file-dependency-manifest": "Config, dumps & credentials",
  "file-cicd-metadata": "Config, dumps & credentials",
  "file-phpinfo": "Diagnostic & management endpoints",
  "file-server-status": "Diagnostic & management endpoints",
  "file-actuator": "Diagnostic & management endpoints",
  "file-swagger": "Diagnostic & management endpoints",
  "file-prometheus-metrics": "Diagnostic & management endpoints",
  "file-infra-service": "Diagnostic & management endpoints",
  "file-bucket-listing": "Diagnostic & management endpoints",
  "file-well-known-leak": "Diagnostic & management endpoints",
  "file-robots-sensitive": "Diagnostic & management endpoints",

  // Security headers — mixed hdr-* token
  "hdr-cross-origin-isolation-missing": "Cross-origin isolation",
  "hdr-timing-allow-origin-wildcard": "Cross-origin isolation",
  "hdr-server-timing-leak": "Cross-origin isolation",
  "hdr-csp-meta-only": "Content-Security-Policy",
  "hdr-csp-missing-form-action": "Content-Security-Policy",
  "hdr-csp-missing-trusted-types": "Content-Security-Policy",
  "hdr-obsolete-security-header": "Referrer, permissions & other",
  "hdr-permissions-policy-wildcard": "Referrer, permissions & other",
  "hdr-clear-site-data-logout": "Referrer, permissions & other",

  // Tech stack & EOL
  "tech-fingerprint-substrate": "Fingerprinting",
  "tech-waf-cdn-fingerprint": "Fingerprinting",
  "tech-etag-inode": "Fingerprinting",
  "tech-enterprise-surface": "Fingerprinting",
  "tech-device-bmc-panel": "Fingerprinting",
  "tech-vuln-js-library": "Outdated & EOL",
  "tech-outdated-server": "Outdated & EOL",
  "tech-eol-component": "Outdated & EOL",
};

/** Display order for every subcategory (UI only), grouped by category. */
export const SUBCATEGORY_ORDER = [
  // Secrets
  "Cloud providers",
  "Source control & packages",
  "Third-party / SaaS APIs",
  "Credentials & crypto material",
  "Framework & default secrets",
  "Other secrets",
  // Auth & tokens
  "JWT",
  "OAuth / OIDC",
  "SAML",
  "Credentials transport",
  // Cookies & sessions
  "Cookie flags & scope",
  "Session management",
  "Cookie content leaks",
  // Transport & TLS
  "HSTS",
  "Cleartext & mixed content",
  // Security headers
  "Content-Security-Policy",
  "Framing & clickjacking",
  "Content-type & MIME",
  "Cross-origin isolation",
  "Referrer, permissions & other",
  // CORS & caching
  "CORS",
  "Caching",
  // Info disclosure
  "Server & error disclosure",
  "Subdomain takeover",
  "PII & regulated data",
  // Exposed files & defaults
  "Source & VCS exposure",
  "Config, dumps & credentials",
  "Diagnostic & management endpoints",
  "Default & sample content",
  // Injection
  "CSRF",
  "Reflection & error signals",
  "Suspicious parameters",
  // API & methods
  "REST / API design",
  "GraphQL",
  "JSONP / XSSI",
  "HTTP methods",
  "Protocol & smuggling",
  "Deserialization",
  // Client-side
  "Third-party scripts & SRI",
  "DOM XSS & dangerous sinks",
  "Page & form hygiene",
  // Tech stack & EOL
  "Fingerprinting",
  "Outdated & EOL",
];

/** Subcategory for a check, or undefined if nothing maps it (test flags this). */
export function subfamilyOf(checkId: string): string | undefined {
  if (checkId.startsWith("known-")) return "Framework & default secrets";
  if (checkId.startsWith("secret-"))
    return SECRET_SUBFAMILY[checkId] ?? "Other secrets";
  if (checkId in EXPLICIT) return EXPLICIT[checkId];
  return TOKEN_SUB[checkId.split("-", 1)[0] ?? ""];
}
