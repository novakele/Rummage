/**
 * §11 + §24b — secrets, keys & credentials in content. One `defineCheck` per
 * provider/shape row (ids prefixed `secret-`); copy of the headers.ts style.
 *
 * REDACTION (this family's whole risk): a finding must name WHAT leaked and
 * WHERE, never the raw secret and never its length. `evidence` shows a provider
 * label + a FIXED short prefix (e.g. `AKIA…`) or the safe field NAME only. The
 * matched value is used solely as the dedupe hash (`hashValue`), never shown,
 * and we never set `secret` at this tier (that field renders as "key recovered").
 *
 * ~40 high-signal, prefix-anchored patterns, hand-written. The full gitleaks
 * (MIT) + detect-secrets (Apache) prefix corpus (~220 providers) is a DATA file
 * to load later (see CHECKS.md §11 "Data to bundle"); upgrade to a table-driven
 * loader when that corpus lands rather than growing this list by hand.
 */
import { defineCheck } from "../define";
import { hashValue } from "../helpers";
import type { Check, Confidence, Observed, Tier } from "../types";

/** Text locations a check scans. Body + query always; headers only on request. */
function locations(
  o: Observed,
  opts: { headers: boolean; query: boolean },
): Array<{ where: string; text: string }> {
  const out: Array<{ where: string; text: string }> = [];
  if (o.resBody !== "")
    out.push({ where: "the response body", text: o.resBody });
  if (o.reqBody !== "")
    out.push({ where: "the request body", text: o.reqBody });
  if (opts.query)
    for (const q of o.query)
      if (q.value !== "")
        out.push({ where: "query param `" + q.name + "`", text: q.value });
  if (opts.headers) {
    for (const [name, value] of o.reqHeaders.entries())
      out.push({ where: "request header `" + name + "`", text: value });
    for (const [name, value] of o.resHeaders.entries())
      out.push({ where: "response header `" + name + "`", text: value });
  }
  return out;
}

/** Obvious non-secrets: placeholders, docs, masked values. Keeps generic FPs down. */
const PLACEHOLDER =
  /^(?:x+|0+|null|undefined|none|false|true|changeme|change_me|example|examples?|sample|test(?:ing)?|your[_-]?\w*|my[_-]?\w*|placeholder|redacted|hidden|secret|password|passwd|string|value|\.{3}|…|\*+|<[^>]*>|\$\{?\w+\}?)$/i;

/**
 * Cheap entropy proxy for the generic (name-based) checks: long enough, not a
 * placeholder, and either mixed alnum or clearly key-shaped. shortcut: a
 * character-mix heuristic, not true Shannon entropy — upgrade if FP rate bites.
 */
function looksSecret(v: string): boolean {
  if (v.length < 12 || PLACEHOLDER.test(v)) return false;
  const hasAlpha = /[A-Za-z]/.test(v);
  const hasDigit = /[0-9]/.test(v);
  return (hasAlpha && hasDigit) || v.length >= 24;
}

interface Pat {
  id: string;
  title: string;
  tier: Tier;
  cwe: string[];
  owasp: string;
  confidence: Confidence;
  /** Global regex. Group `secretGroup` is the dedupe value; `fieldGroup` (if any) a safe name. */
  re: RegExp;
  label: string;
  /** Fixed, length-free prefix to display when there's no field name. */
  show: string;
  secretGroup?: number;
  fieldGroup?: number;
  gate?: (v: string) => boolean;
  /** Scan request/response header values too (specific provider prefixes only). */
  scanHeaders?: boolean;
  /** Scan query param values (default true; off for body-only shapes). */
  scanQuery?: boolean;
  /** Override the dedupe key (default = hash of the matched value). Use for a
   *  pattern whose matched value rotates per request (e.g. a JWT) so it would
   *  otherwise spam one finding per request. */
  dedupe?: (o: Observed, value: string) => string;
}

function patCheck(p: Pat): Check {
  const sg = p.secretGroup ?? 1;
  const query = p.scanQuery ?? true;
  const headers = p.scanHeaders ?? false;
  // scanHeaders checks run on every exchange; the rest gate on a body/query.
  const when = headers
    ? undefined
    : query
      ? (o: Observed) =>
          o.resBody !== "" || o.reqBody !== "" || o.query.length > 0
      : (o: Observed) => o.resBody !== "" || o.reqBody !== "";
  return defineCheck(
    { id: p.id, title: p.title, tier: p.tier, cwe: p.cwe, owasp: p.owasp },
    {
      when,
      run: ({ o, emit }) => {
        for (const loc of locations(o, { headers, query })) {
          for (const m of loc.text.matchAll(p.re)) {
            const value = m[sg] ?? m[0];
            if (EXAMPLE_SECRETS.has(value)) continue; // documented placeholders
            if (p.gate && !p.gate(value)) continue;
            const field =
              p.fieldGroup !== undefined ? m[p.fieldGroup] : undefined;
            const what =
              field !== undefined && field !== ""
                ? "`" + field + "`"
                : "`" + p.show + "`";
            emit({
              dedupe: p.dedupe ? p.dedupe(o, value) : hashValue(value),
              confidence: p.confidence,
              // Name the provider + where it leaked; titles are plain text, so
              // strip the evidence backticks.
              title: `${p.label} found in ${loc.where.replace(/`/g, "'")}`,
              evidence: `${p.label} (${what}) found in ${loc.where}.`,
            });
          }
        }
      },
    },
  );
}

const A02 = "A02:2021 Cryptographic Failures";
const A05 = "A05:2021 Security Misconfiguration";
const A07 = "A07:2021 Identification and Authentication Failures";
const A09 = "A09:2021 Security Logging and Monitoring Failures";

/** Documented placeholder values every scanner allowlists (AWS docs' sample
 * keys). Exact-match only — real keys are random and won't collide. */
const EXAMPLE_SECRETS = new Set<string>([
  "AKIAIOSFODNN7EXAMPLE",
  "ASIAIOSFODNN7EXAMPLE",
  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
]);

const PATTERNS: Pat[] = [
  // --- §11 row 117: cloud provider keys (C / CWE-798 / A02) ---
  {
    id: "secret-aws-access-key-id",
    title: "AWS access key id exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16})\b/g,
    label: "AWS access key id",
    show: "AKIA…",
    scanHeaders: true,
  },
  {
    id: "secret-google-api-key",
    title: "Google API key exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    label: "Google API key",
    show: "AIza…",
    scanHeaders: true,
  },
  {
    id: "secret-gcp-oauth-client-secret",
    title: "Google OAuth client secret exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(GOCSPX-[0-9A-Za-z_-]{28})\b/g,
    label: "Google OAuth client secret",
    show: "GOCSPX-…",
    scanHeaders: true,
  },
  {
    id: "secret-gcp-service-account-json",
    title: "Google service-account key JSON exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    // Both the type marker AND a private key within a short window → not a doc snippet.
    re: /"type"\s*:\s*"service_account"[\s\S]{0,4000}?"private_key"\s*:\s*"-----BEGIN/g,
    label: "GCP service-account key JSON",
    show: "service_account + private_key",
    secretGroup: 0,
  },
  // --- §11 row 118: prefixed SaaS / API tokens (C / CWE-798 / A02) ---
  {
    id: "secret-github-token",
    title: "GitHub token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(gh[pousr]_[0-9A-Za-z]{36})\b/g,
    label: "GitHub token",
    show: "ghp_…",
    scanHeaders: true,
  },
  {
    id: "secret-github-fine-grained-pat",
    title: "GitHub fine-grained PAT exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(github_pat_[0-9A-Za-z_]{40,})\b/g,
    label: "GitHub fine-grained personal access token",
    show: "github_pat_…",
    scanHeaders: true,
  },
  {
    id: "secret-slack-token",
    title: "Slack token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(xox[baprs]-[0-9A-Za-z-]{10,})\b/g,
    label: "Slack token",
    show: "xox?-…",
    scanHeaders: true,
  },
  {
    id: "secret-slack-webhook",
    title: "Slack incoming-webhook URL exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /(https:\/\/hooks\.slack\.com\/services\/T[0-9A-Za-z]+\/B[0-9A-Za-z]+\/[0-9A-Za-z]+)/g,
    label: "Slack incoming-webhook URL",
    show: "hooks.slack.com/services/…",
    scanHeaders: true,
  },
  {
    id: "secret-stripe-secret-key",
    title: "Stripe secret key exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b/g,
    label: "Stripe live secret key",
    show: "sk_live_…",
    scanHeaders: true,
  },
  {
    id: "secret-twilio-api-key",
    title: "Twilio API key SID exposed",
    // SK + 32 hex also matches incidental hex blobs → off by default.
    tier: "candidate",
    cwe: ["CWE-798"],
    owasp: A02,
    // FP risk: "SK" + 32 hex also matches some incidental hex blobs → medium.
    confidence: "medium",
    re: /\b(SK[0-9a-fA-F]{32})\b/g,
    label: "Twilio API key SID",
    show: "SK…",
    scanHeaders: true,
  },
  {
    id: "secret-sendgrid-key",
    title: "SendGrid API key exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43})\b/g,
    label: "SendGrid API key",
    show: "SG.…",
    scanHeaders: true,
  },
  {
    id: "secret-openai-key",
    title: "OpenAI API key exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    // FP risk: the `sk-` prefix is short; length-gated but still medium.
    confidence: "medium",
    re: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[0-9A-Za-z]{20,}\b/g,
    label: "OpenAI API key",
    show: "sk-…",
    secretGroup: 0,
    scanHeaders: true,
  },
  {
    id: "secret-anthropic-key",
    title: "Anthropic API key exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(sk-ant-[0-9A-Za-z_-]{20,})\b/g,
    label: "Anthropic API key",
    show: "sk-ant-…",
    scanHeaders: true,
  },
  {
    id: "secret-npm-token",
    title: "npm access token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(npm_[0-9A-Za-z]{36})\b/g,
    label: "npm access token",
    show: "npm_…",
    scanHeaders: true,
  },
  {
    id: "secret-pypi-token",
    title: "PyPI upload token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(pypi-[0-9A-Za-z_-]{16,})\b/g,
    label: "PyPI upload token",
    show: "pypi-…",
    scanHeaders: true,
  },
  // --- §11 row 118b: more prefixed SaaS tokens. All anchored to a vendor prefix
  //     so the match is self-evidently a credential (near-zero false positives). ---
  {
    id: "secret-gitlab-pat",
    title: "GitLab personal access token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(glpat-[0-9A-Za-z_-]{20})\b/g,
    label: "GitLab personal access token",
    show: "glpat-…",
    scanHeaders: true,
  },
  {
    id: "secret-shopify-token",
    title: "Shopify access token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})\b/g,
    label: "Shopify access token",
    show: "shp??_…",
    scanHeaders: true,
  },
  {
    id: "secret-square-token",
    title: "Square access token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b((?:sq0atp|sq0csp)-[0-9A-Za-z_-]{22,43})\b/g,
    label: "Square access token",
    show: "sq0a/csp-…",
    scanHeaders: true,
  },
  {
    id: "secret-digitalocean-token",
    title: "DigitalOcean token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(d(?:op|oo|or)_v1_[0-9a-f]{64})\b/g,
    label: "DigitalOcean token",
    show: "do?_v1_…",
    scanHeaders: true,
  },
  {
    id: "secret-mailchimp-key",
    title: "Mailchimp API key exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b([0-9a-f]{32}-us[0-9]{1,2})\b/g,
    label: "Mailchimp API key",
    show: "…-usNN",
    scanHeaders: true,
  },
  {
    id: "secret-postman-key",
    title: "Postman API key exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(PMAK-[0-9a-fA-F]{24}-[0-9a-fA-F]{34})\b/g,
    label: "Postman API key",
    show: "PMAK-…",
    scanHeaders: true,
  },
  {
    id: "secret-doppler-token",
    title: "Doppler token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(dp\.(?:pt|st|ct|sa|scim|audit)\.[0-9A-Za-z]{40,44})\b/g,
    label: "Doppler token",
    show: "dp.??.…",
    scanHeaders: true,
  },
  {
    id: "secret-vault-token",
    title: "HashiCorp Vault token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(hv[sb]\.[0-9A-Za-z_-]{24,})\b/g,
    label: "HashiCorp Vault token",
    show: "hvs./hvb.…",
    scanHeaders: true,
  },
  {
    id: "secret-databricks-token",
    title: "Databricks personal access token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(dapi[0-9a-f]{32}(?:-[0-9]+)?)\b/g,
    label: "Databricks PAT",
    show: "dapi…",
    scanHeaders: true,
  },
  {
    id: "secret-telegram-bot-token",
    title: "Telegram bot token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b([0-9]{8,10}:AA[0-9A-Za-z_-]{33})\b/g,
    label: "Telegram bot token",
    show: "NNNNNN:AA…",
    scanHeaders: true,
  },
  {
    id: "secret-newrelic-key",
    title: "New Relic API key exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b((?:NRAK|NRJS|NRII|NRRA|NRAA)-[A-Za-z0-9]{27})\b/g,
    label: "New Relic key",
    show: "NR??-…",
    scanHeaders: true,
  },
  {
    id: "secret-dynatrace-token",
    title: "Dynatrace token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(dt0c01\.[A-Z0-9]{24}\.[A-Z0-9]{64})\b/g,
    label: "Dynatrace API token",
    show: "dt0c01.…",
    scanHeaders: true,
  },
  {
    id: "secret-planetscale-token",
    title: "PlanetScale token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(pscale_(?:tkn|pw)_[0-9A-Za-z._-]{32,})\b/g,
    label: "PlanetScale token",
    show: "pscale_…",
    scanHeaders: true,
  },
  {
    id: "secret-grafana-token",
    title: "Grafana service-account token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(glsa_[0-9A-Za-z]{32}_[0-9a-fA-F]{8})\b/g,
    label: "Grafana service-account token",
    show: "glsa_…",
    scanHeaders: true,
  },
  {
    id: "secret-atlassian-token",
    title: "Atlassian API token exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b(AT(?:ATT|CTT)3[A-Za-z0-9_=.-]{100,})\b/g,
    label: "Atlassian API token",
    show: "ATATT3…",
    scanHeaders: true,
  },
  // --- §11 row 119: private key / cert material (C / CWE-321 / A02) ---
  {
    id: "secret-private-key",
    title: "Private key material exposed",
    tier: "confirmed",
    cwe: ["CWE-321"],
    owasp: A02,
    confidence: "high",
    // Group = first bytes of the key body only, so distinct keys dedupe apart (hashed, never shown).
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----([\s\S]{0,48})/g,
    label: "PEM private key block",
    show: "-----BEGIN … PRIVATE KEY-----",
  },
  // --- §11 row 120: DB / service connection string (C / CWE-798 / A02) ---
  {
    id: "secret-db-connection-string",
    title: "Database connection string with inline credentials",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    re: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^\s:@/]+:[^\s:@/]+@[^\s/"'<>]+)/g,
    label: "Database URI with embedded user:password",
    show: "scheme://…:…@host",
    scanHeaders: true,
  },
  // --- §6 row 65: basic-auth / userinfo URL (C / CWE-522 / A02) ---
  {
    id: "secret-basic-auth-url",
    title: "Credentials embedded in URL (userinfo)",
    tier: "confirmed",
    cwe: ["CWE-522"],
    owasp: A02,
    confidence: "high",
    re: /\b(https?:\/\/[^\s:@/]+:[^\s:@/]+@[^\s/"'<>]+)/g,
    label: "URL with embedded user:password",
    show: "http(s)://…:…@host",
    scanHeaders: true,
  },
  // --- §7 row 82-ish: a JWT present in a body (candidate — tokens are often legit) ---
  {
    id: "secret-jwt-in-body",
    title: "JSON Web Token present in body",
    tier: "candidate",
    cwe: ["CWE-522"],
    owasp: A07,
    confidence: "low",
    // Both header and payload segments start `eyJ` ({"…) → far fewer base64 false hits.
    re: /eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}/g,
    label: "JSON Web Token",
    show: "eyJ…",
    secretGroup: 0,
    scanQuery: false,
    // A JWT rotates per login; key on the endpoint, not the token value.
    dedupe: (o) => o.path,
  },
  // --- §11 row 121: generic api-key assignment in a body (candidate) ---
  {
    id: "secret-generic-api-key",
    title: "Generic API key / token assigned in body",
    tier: "candidate",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "low",
    re: /["']?(api[_-]?key|apikey|access[_-]?token|client[_-]?secret|secret[_-]?key)["']?\s*[:=]\s*["']?([^"'\s&,}]{8,})/gi,
    label: "Generic API key/token",
    show: "api_key",
    secretGroup: 2,
    fieldGroup: 1,
    gate: looksSecret,
    scanQuery: false,
  },
  // --- §11 row 122: hardcoded password in a body (candidate) ---
  {
    id: "secret-hardcoded-password",
    title: "Hardcoded password in body",
    tier: "candidate",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "low",
    re: /["']?(password|passwd|pwd|passphrase)["']?\s*[:=]\s*["']?([^"'\s&,}]{6,})/gi,
    label: "Hardcoded password",
    show: "password",
    secretGroup: 2,
    fieldGroup: 1,
    gate: (v) => !PLACEHOLDER.test(v),
    scanQuery: false,
  },
  // --- §24b row 158: .env APP_KEY line in a body (C / CWE-538 / A05) ---
  {
    id: "secret-env-app-key",
    title: "Application key (.env APP_KEY) exposed",
    tier: "confirmed",
    cwe: ["CWE-538"],
    owasp: A05,
    confidence: "high",
    re: /^[ \t]*APP_KEY[ \t]*=[ \t]*["']?(base64:[0-9A-Za-z+/=]{20,}|[^\s#'"]{16,})/gm,
    label: "Framework application key (.env APP_KEY)",
    show: "APP_KEY=…",
    gate: (v) => !PLACEHOLDER.test(v),
    scanQuery: false,
  },
  // --- §24b/§11 row 121: generic .env-style SECRET/KEY/TOKEN line (candidate) ---
  {
    id: "secret-env-secret-line",
    title: ".env-style secret assignment in body",
    tier: "candidate",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "low",
    re: /^[ \t]*([A-Z][A-Z0-9_]*(?:SECRET|_KEY|PASSWORD|PASSWD|TOKEN|APIKEY))[ \t]*=[ \t]*["']?([^\s#'"]{8,})/gm,
    label: ".env-style secret assignment",
    show: "KEY=…",
    secretGroup: 2,
    fieldGroup: 1,
    gate: looksSecret,
    scanQuery: false,
  },
  // --- Azure storage account key (trufflehog: label-gated 86–88 b64) ---
  {
    id: "secret-azure-storage-key",
    title: "Azure Storage account key exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    // The Access/Account/Storage-Key label (word-bounded, so `storageKeyFoo`
    // doesn't match) within 25 chars is the anchor; a bare base64 blob alone
    // (SHA-512 etc.) would be pure FP. Real keys are 64 bytes = 86 b64 + `==`,
    // with a non-base64 char after. `[\s\S]` gap (never `(?:.|\s)`) avoids
    // catastrophic backtracking. Also matches a connection string's AccountKey=.
    re: /(?:^|[^A-Za-z])(?:Access|Account|Storage)[_.-]?Key(?![A-Za-z])[\s\S]{0,25}?([A-Za-z0-9+/]{86}==)(?![A-Za-z0-9+/])/gi,
    label: "Azure Storage account key",
    show: "AccountKey=…",
    // Azurite local-emulator key is public and well-known → never a finding.
    gate: (v) =>
      v !==
      "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==",
    scanHeaders: true,
  },
  // --- Azure AD / Entra client secret (gitleaks azure-ad-client-secret) ---
  {
    id: "secret-azure-ad-client-secret",
    title: "Azure AD client secret exposed",
    tier: "confirmed",
    cwe: ["CWE-798"],
    owasp: A02,
    confidence: "high",
    // Anchor is the Microsoft format marker `<digit>Q~`; rare in random text.
    // Delimiters include `&` `}` `;` so the common leak path — a
    // client_credentials form body `…&client_secret=<secret>&…` — matches.
    re: /(?:^|['"`\s>=:(,)&])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|['"`\s<),&};])/g,
    label: "Azure AD client secret",
    show: "…Q~…",
    scanHeaders: true,
  },
  // --- Firebase project config (disclosure, NOT a secret key) ---
  {
    id: "secret-firebase-config",
    title: "Firebase project configuration exposed",
    tier: "confirmed",
    cwe: ["CWE-200"],
    owasp: A05,
    confidence: "high",
    // Fire on the two Firebase-unique anchors: the web appId shape or an RTDB
    // URL. The apiKey (AIza…) is public-by-design, so it is NOT the trigger.
    re: /(1:\d{1,20}:web:[0-9a-f]{8,40}|https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)?\.(?:firebaseio\.com|firebasedatabase\.app))/gi,
    label: "Firebase project configuration",
    show: "appId / databaseURL",
    scanHeaders: true,
  },
];

/** §11 row 123: a secret-ish value in a query param NAMED like a key (C / CWE-598 / A09). */
const SENSITIVE_QUERY_NAMES = new Set([
  "api_key",
  "apikey",
  "api-key",
  "apitoken",
  "api_token",
  "client_secret",
  "access_token",
  "secret_key",
  "secret",
  "signature",
]);

const apiKeyInQuery = defineCheck(
  {
    id: "secret-api-key-in-query",
    title: "API key / secret in query string",
    tier: "confirmed",
    cwe: ["CWE-598"],
    owasp: A09,
  },
  {
    when: (o) => o.query.length > 0,
    run: ({ o, emit }) => {
      for (const q of o.query) {
        if (!SENSITIVE_QUERY_NAMES.has(q.name.toLowerCase())) continue;
        if (q.value.length < 16 || !looksSecret(q.value)) continue;
        emit({
          dedupe: hashValue(q.value),
          confidence: "medium",
          title: `Secret-shaped value in query param '${q.name}'`,
          evidence: `Secret-shaped value in query param \`${q.name}\` (logged by proxies, cached, leaked via Referer).`,
        });
      }
    },
  },
);

export const secretsChecks: Check[] = [
  ...PATTERNS.map(patCheck),
  apiKeyInQuery,
];
