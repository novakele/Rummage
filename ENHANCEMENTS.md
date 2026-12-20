# Rummage — enhancements (status)

Everything here fits the plugin's charter: a one-stop passive scanner (plus the
opt-in low-request active tier) that reports into Caido's native Findings. Nothing
breaks the store rules (no telemetry, no network of our own, no self-update).

Current state: **299 checks** (122 confirmed / 136 candidate / 41 info) + **5
opt-in active probes**; 389 unit tests. Passive path and the active send-path
(via the real UI toggle) both validated e2e on dva-docker.

## Done in the 2026-12-20 enhancement pass

- **FP reductions (all three review decisions actioned):**
  1. `cookie-session-id-in-url`/`-in-referer` — bare `sid`/`sessionid` now only
     count when the value is session-token-shaped (≥16 opaque chars), at medium
     confidence; framework names stay high.
  2. `csrf-missing-token` — only fires when a weak session `Set-Cookie` is visible
     this response (dropped the blind low-confidence guess).
  3. `transport-mixed-content` — `<link href=http://>` only flagged for fetched
     rels (stylesheet/icon/preload…), not metadata (canonical/alternate/preconnect).
- **HS384/HS512 cracking** — pure BigInt SHA-512/384 + HMAC, NIST-vector tested;
  crack/forge dispatch the whole HMAC family.
- **Secret corpus** — 15 new prefix-anchored SaaS token patterns (GitLab, Shopify,
  Square, DigitalOcean, Mailchimp, Postman, Doppler, Vault, Databricks, Telegram,
  New Relic, Dynatrace, PlanetScale, Grafana, Atlassian) + weak-JWT list grown to
  ~194 curated defaults.
- **Wider EOL** — 33 products (Node, Django, Laravel, Rails, Spring, .NET core+fx,
  Go, WordPress, Drupal, Joomla, Jenkins, ColdFusion, MySQL, Postgres, Redis,
  Varnish, Next/Nuxt/Vue, modern Angular), with label→key aliases.
- **Active probe** — JWT `alg:none` accept-test (pure header mutation).
- **Rescan history** — replay captured traffic through the passive engine
  (read-only, deduped, 20k cap); config-UI button.
- **Custom weak-secret editor** — target-specific secrets in the config UI, fed
  into the crack flagship.
- **Per-family reporters** — findings group as `Rummage: <family>` in the panel.

## Deferred (with rationale — these are genuine product/safety calls)

- **Payload-style active probes** (reflected-XSS / path-traversal / open-redirect
  confirm, HTTP method-override). These send *attack-shaped* traffic, unlike the
  current header-only probes, so they need a separate **per-probe consent tier**
  in the UI and clear "this sends exploit attempts" labelling. Worth doing, but it
  should be an explicit opt-in the maintainer signs off on, not shipped silently.
- **Custom secret _regexes_** in the editor. Arbitrary user regex is a ReDoS/FP
  risk the pure engine can't sandbox (no timeout in QuickJS). Would need a safe
  subset / validation step first. The weak-secret list editor (no regex) shipped.
- **Active tech-stack detection** (favicon-hash table, 404 fingerprint, default-
  file probe). The favicon table is a curated offline dataset we'd have to build
  and maintain; the 404/default-file probes largely duplicate existing passive
  checks. Low value-for-effort vs the passive fingerprinter we already ship.
- **Full gitleaks ruleset as bundled data.** The high-precision subset is now
  hand-ported; the long tail is FP-heavy (generic `api_key=<hex>`) and would work
  against the "reduce false positives" goal. Add selectively if asked.

## Known shortcuts (debt ledger, all commented in-code)

- `scanHistory` — caps at 20k exchanges; raise if a project legitimately exceeds it.
- `secrets.ts` — API-key shape heuristic is deliberately loose.
- `pii.ts` — CSV parse is naive comma-split (no RFC-4180 quotes).
- `injection.ts` — 6-char reflection floor trims short-value noise.
- `data/weak-secrets.ts` — curated ~194, not a 5k wordlist (kept small + MIT-clean).

## Explicitly OUT of scope (recorded in CHECKS.md §25)

Anything multi-request/stateful or destructive: brute force, fuzzing, diff-based
enumeration, timing attacks, active exploitation. Rummage stays passive-first with
a deliberately small, safe active tier.
