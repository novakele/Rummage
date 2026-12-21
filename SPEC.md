# Rummage — build spec

A Caido plugin that passively scans in-scope proxied traffic for vulnerabilities and
misconfigurations and reports them into Caido's **native Findings** panel. Offline (sends
nothing), one install, ~320 checks (see [CHECKS.md](./CHECKS.md)). Store-safe: no telemetry,
no network of our own, no self-update, no remote assets.

The only real design decisions are the **engine** and the **check interface**. Everything
else — the 320 checks — is data entered against that interface.

---

## 1. Architecture (pnpm monorepo, like TokenSwap)

```
packages/
  shared/     pure, platform-neutral: the engine + every check + decoders. No SDK, no
              network, no Node/DOM globals. Fully unit-tested.
  backend/    thin Caido adapter: feed observed traffic into the engine, persist findings.
  frontend/   Vue 3 config page: presets, per-family/-check enable, detail panels, "Scan now".
caido.config.ts   id "rummage", version 0.1.0
```

**Why shared stays pure:** every check is a pure function of (request, response, history) →
findings. That makes the whole catalog testable without Caido, and keeps the offline
guarantee structural — a check *cannot* send a request because `shared` has no way to.

## 2. Engine (packages/shared)

### 2.1 The observation a check sees
```ts
interface Observed {
  // request
  method: string; url: string; host: string; port: number; tls: boolean;
  path: string; query: Param[]; reqHeaders: Headers; reqBody: Bytes; reqCookies: Cookie[];
  // response
  status: number; resHeaders: Headers; resBody: Bytes; setCookies: SetCookie[];
  mime: string;           // sniffed, not just declared
  // helpers (pure)
  text(): string;         // decoded body, charset-aware
  decodeLayer(v): string; // url / base64 / json-string, one layer (engine principle)
}
```

### 2.2 The check interface (the whole extensibility story)
```ts
type Tier = "confirmed" | "candidate" | "info";
interface Check {
  id: string;                 // stable, kebab, == CHECKS.md intent
  title: string;
  tier: Tier;                 // drives default-on (confirmed) vs default-off (candidate/info)
  cwe: string[];              // e.g. ["CWE-614"]
  owasp: string;              // e.g. "A05:2021"
  needsHistory?: boolean;     // true for nonce-reuse, sprawl, fixation, predictable-id
  when?(o: Observed): boolean;       // cheap gate; skip body work when irrelevant
  run(o: Observed, h?: History): Finding[];   // the matcher; returns 0+ findings
}
```
- A typical check is **~10 lines**: a `when` (mime/header/path gate) and a `run` (the match +
  `finding()` call). Regex/structural checks (the bulk of the 320) are this small.
- Checks live in `shared/src/checks/<family>.ts`, exported as one frozen `CHECKS: Check[]`.
  A `checks.test.ts` asserts ids are unique and every id maps to a CHECKS.md row.

### 2.3 Running
```ts
function scan(o: Observed, enabled: Set<string>, h?: History): Finding[]
```
Backend calls `scan` per observed response. The engine runs only enabled checks whose `when`
passes. **Dedup is Caido's** (§3) — the engine does not keep a findings set, it just emits.

### 2.4 History (for the handful of cross-request checks)
`needsHistory` checks (CSP nonce reuse #274, predictable session id #50, session fixation #49,
API version sprawl #280) get a small `History` accessor the backend backs with Caido's request
store. `shortcut: v1 History is per-host, in-memory, capped (last N responses); a full
project-history sweep is the "Scan now" button (§4), not automatic. Upgrade to persistent
history if users want fixation detection across restarts.`

### 2.5 Decoders & crypto (shared, pure)
- `decode.ts` — reuse TokenSwap's: JWT/base64url/base64/hex/url, charset-aware UTF-8.
- `jwtcrack.ts` — HMAC-SHA{256,384,512} recompute of `header.payload` vs the wordlist. **HS\* only.**
- `cookiecrypto.ts` — per-framework verify/decrypt (Flask itsdangerous, Django signer, Rails
  MessageVerifier/Encryptor, Laravel AES-CBC/GCM, Express cookie-signature, Rack, ASP.NET
  ViewState MAC, Shiro AES-CBC, NextAuth JWE-dir). **Reimplemented from the public formats —
  never copy badsecrets (AGPL).** Each returns `{cracked: true, key} | {cracked:false}`.
- `forge.ts` — the flagship: given a cracked key + a decoded token, produce a re-signed token
  with a caller-chosen claim flipped (e.g. `role=admin`, `isAdmin=true`), ready to paste.

## 3. Findings (packages/backend)

Observed traffic in via the read-only response-interception hook (TokenSwap uses
`onInterceptResponse` — same path; it only ever reads). For each observed pair, build
`Observed`, call `scan`, and for each returned finding:

```ts
await sdk.findings.create({
  title,                         // check.title
  reporter: "Rummage",           // groups all our findings in the one native panel
  request,                       // the Caido request the finding attaches to
  dedupeKey: `${check.id}:${host}:${valueHash}`,   // one finding per issue per host
  description,                   // markdown, built by finding() — see §3.1
});
```
- **No custom panel.** Everything lands in Caido's Findings, alongside the Scanner's own —
  that *is* the one-stop consolidation (the reason we're not hooking the Scanner: no external
  check-registration API exists; native findings is the integration point).
- `valueHash` = short hash of the offending value (token, header value, matched secret) so the
  same cookie across 500 requests is one finding, but a *different* bad value is a new one.

### 3.1 Finding description (markdown, no severity)
```
<one-line what-and-where>

**CWE:** CWE-321 Use of Hard-coded Cryptographic Key · **OWASP:** A02:2021 Cryptographic Failures
**Confidence:** confirmed            (or: candidate — observed in traffic, not verified)

<evidence: the matched header/param/value, redacted per policy>
<for §7/§8 cracks only:> Signing key recovered: `change-me`.
Forged token (role=admin), ready to replace:  eyJ...
```
Rules: CWE/OWASP omitted when a check has none (info rows). Secrets redacted in the preview;
the cracked key + forged token are shown because that *is* the finding (the user already owns
the traffic). Never log a token; all surfaced errors go through a `safeError` helper.

## 4. Frontend (packages/frontend)
A single config page — no results UI (results are in Findings):
- **Presets**: Confirmed-only (the default) and All, plus per-family and
  per-subcategory on/off toggles. The Candidate/Info tiers default off.
- **Per-check enable/disable**, grouped into collapsible Passive/Active →
  family → subcategory sections, searchable; shows tier + CWE/OWASP. Each check
  expands to a detail panel (how it's checked, what it means, sample finding).
  Selection and collapse state persist.
- **"Scan project now"** button: runs the engine over existing project history once (covers the
  file-exposure/infra checks that rarely appear live). Sends nothing.

## 5. Bundled data (maintenance surface, not checks)
Ship in `shared` (all redistributable / reimplemented):
- JWT weak-secret wordlist (~200 hand-curated public defaults, MIT-clean — not vendored)
  + framework default-key *leads* that point the tester at badsecrets (**reimplemented**;
  no copyleft corpus bundled).
- gitleaks (MIT) + detect-secrets (Apache) regex corpora → the §11 provider table.
- retire.js `jsrepository.json` + a server/app version→CVE table (§16) + favicon-hash DB.
- nuclei `exposed-panels`/`exposures` signatures for the infra-API family (#293).
`shortcut: these are embedded snapshots; refresh is a manual re-bundle per release, not an
auto-update (store policy bans self-update). Add a version stamp + a "data vintage" line in the
UI so users know how fresh the corpora are.`

## 6. v1 scope & phasing
Target = **all ~320 checks** (user decision: ship all of it). Realistic order of landing them
against the interface, each wave CI-green:
1. **Engine + interface + decoders + findings wiring** + the ~120 **[C] Confirmed** checks
   (headers, cookies, CORS, caching, transport, exposed-files, info-disclosure, serialized
   magic-bytes, provider-prefix secrets, private keys). Mostly regex/structural — fast.
2. **§7/§8 crack-and-forge** (JWT + the framework cookies) — the flagship, the only heavy code.
3. **[?] Candidate + [i] Info** checks (reflection, param-name heuristics, DOM greps, API-Top-10
   tells) behind the default-off toggle.
4. Frontend config page (presets, per-family/-check toggles, detail panels) + "Scan now".

Each check ships with at least one `shared` unit test (a positive and a negative sample).

## 7. Non-negotiables (carried from the other plugins)
- Offline: `shared` cannot reach the network; backend never issues a request for a check.
- Redact secrets in previews/logs; reveal only in the finding body; never log a token or a
  secret's length; all error text via `safeError`.
- Store policy: no telemetry, no network, no self-update, no remote assets, nothing implying
  Caido authored it. MIT license. Made-up hosts/tokens in tests/screenshots.
