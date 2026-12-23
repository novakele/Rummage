# Rummage

**One passive scanner for Caido that does the job of a dozen plugins — and then
cracks the JWT.**

Rummage watches the traffic already flowing through your Caido project and raises
findings in Caido's **native Findings panel**. No separate dashboard, no
telemetry, no network calls of its own: it reads what you proxied and tells you
what's wrong. In Burp, passive scanning is "one thing." In Caido you'd normally
run a stack of plugins. Rummage is the one-stop shop.

![Rummage findings in Caido's native Findings panel](docs/media/findings.webp)

*Findings land in Caido's own Findings panel under the "Rummage" reporter — here against a live DVA lab, deduped per host+check.*

## Why people ask "how did Burp never do it this way?"

- **326 checks, one plugin, native findings.** Headers, cookies, CORS, caching,
  transport, JWT, OAuth/OIDC, SAML, secrets, PII, information disclosure, exposed
  files, tech fingerprinting, HTTP methods, serialized blobs, injection
  indicators, GraphQL, JSONP/XSSI, CSRF, client-side sinks, modern security
  headers and the OWASP API Top 10 — all consolidated, all deduped, and grouped
  by family in the Findings panel (`Rummage: Secrets`, `Rummage: Auth & tokens`…).
- **It cracks and forges tokens, offline.** Rummage recomputes HMAC signatures
  itself (HS256/384/512) and tests every JWT it sees against ~200 bundled
  weak/default secrets. When one matches it hands you the **recovered key** and a **ready-to-use
  forged token** — right in the finding. No `jwt_tool`, no copy-paste, no leaving
  Caido. (Pure, offline, nothing sent.)
- **End-of-life answers, not just version guesses.** When Rummage fingerprints a
  component it tells you the **release date, the EOL date, and the latest
  version** from a bundled endoflife.date snapshot — so "jQuery 1.12.4" becomes
  "end-of-life, released 2016, latest is 1.12.4."
- **Every finding carries CWE and OWASP** (where applicable) and a **confidence**
  degree — and deliberately **no severity number** to argue with.
- **Signal, not noise.** Three tiers — **Confirmed** (deterministic, on by
  default), **Candidate** (heuristic, off by default), **Info** (hygiene, off) —
  so the default scan is near-zero-false-positive. PII checks are
  **checksum-gated** (Luhn/IBAN/ABA/VIN/NPI), not naive regex.
- **Opt-in active confirmation.** Turn on the Active tier and Rummage will send
  **one** idempotent, header-only, in-scope request to turn a candidate into a
  confirmation — "the JWT signature isn't actually checked," "`alg:none` is
  accepted," "CORS reflects any origin," "this endpoint serves data with no
  credentials." Five safe probes; off by default; Rummage sends nothing until you
  say so. It also fetches `/favicon.ico` once per host to fingerprint the tech
  stack from its Shodan-style hash (714-entry offline table).
- **Payload probes (separate consent).** Behind a second, default-off toggle,
  Rummage will inject real attack payloads — reflected XSS, path traversal/LFI,
  open redirect, error-based SQLi, SSTI (sourced from PayloadsAllTheThings and
  SecLists) — to *confirm* an injection, bounded and scope-gated. Intrusive;
  only enable against systems you're authorized to attack.
- **Rescan on demand.** A "Rescan history" button replays the project's
  already-captured traffic through the passive engine (read-only, deduped), so
  you catch issues in requests you proxied before enabling Rummage. A dropdown
  beside it picks which scope the rescan matches against (defaulting to your
  current scope); leave it on "All in-scope" to replay everything.

## The flagship: weak-secret JWTs

![A Rummage finding showing CWE, OWASP and confidence — no severity](docs/media/finding-detail.webp)

*Every finding carries CWE · OWASP · a confidence degree and no severity, beside the exact request/response. The weak-secret JWT finding additionally embeds the recovered key and a forged token.*

Rummage spots every JWT in a request or response (bearer header, cookie, body),
and for each HS256/384/512 token it recomputes the signature against a bundled
list of weak/default secrets (`secret`, `changeme`, `your-256-bit-secret`, framework
defaults, …). On a hit, the finding contains:

- the **recovered signing key**, and
- a **forged token** signed with it, ready to drop into a request.

You own the traffic; Rummage hands you the exploit. Signature formats are
reimplemented from the public JWS/JWT specs (RFC 7515/7519) — never copied from a
copyleft project.

## Check families

| # | Family | Examples |
|---|--------|----------|
| §1 | Security headers | missing/weak CSP, CSP bypass hosts & typo'd directives, clickjacking, HSTS, nosniff |
| §2 | CORS | reflected origin, `null` origin, credentials + wildcard |
| §3 | Cookies & sessions | HttpOnly/Secure/SameSite, `__Host-` misuse, BIG-IP IP leak |
| §4 | Caching | sensitive responses cacheable, cache deception shape |
| §5–6 | Transport & auth | cleartext creds, Basic/Bearer over HTTP, creds in URL |
| §7–8 | **JWT & framework tokens** | alg:none, weak HMAC → **crack & forge** |
| §9–10 | OAuth/OIDC & SAML | implicit flow, token in URL, unsigned SAML |
| §11 | Secrets | AWS/GCP/Azure/GitHub/Slack/Stripe/… keys, Firebase config, private keys, conn strings |
| §12 | PII (checksum-gated) | cards (Luhn+brand), IBAN, SSN, routing, VIN |
| §13 | Information disclosure | stack traces, internal IPs, version banners, listings, subdomain-takeover tells |
| §14–15 | Exposed files & panels | `.git`, `.env`, source maps, actuator, swagger, admin UIs |
| §16 | Tech fingerprint + **EOL** | product/version → release / EOL / latest |
| §17 | Methods & protocol | TRACE, smuggling tells, gRPC/OData/XML-RPC |
| §18–20 | Injection & params | reflected input, DB/SSTI/LDAP error signatures, SSRF params |
| §21–23 | GraphQL / JSONP / CSRF | introspection, callback XSS, missing anti-CSRF |
| §24 | Client-side | DOM-XSS sinks, SRI, `postMessage *`, token in storage |

See [`CHECKS.md`](CHECKS.md) for the full catalog, and
[`ACTIVE_CHECKS.md`](ACTIVE_CHECKS.md) / [`TECHSTACK.md`](TECHSTACK.md) for the
active-probe and fingerprint roadmaps.

## Configure what runs

![Rummage config page — tiers and per-check toggles](docs/media/config.webp)

Pick exactly what fires: checks are grouped into collapsible **Passive** and
**Active** sections, then by family and subcategory, each with an on/off toggle.
Use the **Confirmed only** / **All** presets, search and flip individual checks,
or click any check to expand how it's checked and a sample of the finding it
reports. Collapse state and your selection persist. The default is the Confirmed
tier only.

![The opt-in Active probes section, off by default](docs/media/active.webp)

The Active tier is separate, off by default, and gated behind a safety banner —
Rummage sends nothing until you turn it on.

## Privacy & store compliance

- **No telemetry, no network calls of our own, no self-update, no remote assets.**
- Passive mode **sends nothing** — it only reads traffic you already captured.
- Active mode sends only when you opt in: idempotent GET/HEAD, header-only, and
  only to targets inside your Caido scope.
- Secrets are redacted in evidence (the cracked JWT key is shown on purpose — it's
  the point of that check, and it's your traffic).
- MIT licensed. The EOL dataset is refreshed at dev time from endoflife.date and
  committed; the plugin never fetches it at runtime.

## Install

Download the latest `plugin_package.zip` from Releases and add it in Caido →
Plugins → Install from file. Then open **Rummage** in the sidebar to choose which
tiers/checks run; findings appear in Caido's **Findings** panel as you browse.

## Develop

```sh
pnpm install
pnpm test        # 438 unit tests
pnpm typecheck
pnpm lint
pnpm build       # produces dist/ + plugin_package.zip

node scripts/refresh-eol.mjs   # dev-only: refresh the EOL snapshot
```

Monorepo: `packages/shared` (pure, platform-neutral engine + checks),
`packages/backend` (thin Caido adapter: observe → scan → native findings, and the
opt-in active probes), `packages/frontend` (Vue 3 + PrimeVue config UI).
