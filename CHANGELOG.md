# Changelog

## [Unreleased]

## [0.1.0]

First release.

- **One passive scanner, 318 checks.** Watches the traffic already in your Caido
  project and raises findings in Caido's native **Findings** panel, grouped by
  family (`Rummage: Secrets`, `Rummage: Auth & tokens`, …). Offline — passive
  mode sends nothing. Covers security headers, cookies/sessions, CORS, caching,
  transport/TLS, JWT, OAuth/OIDC, SAML, secrets, PII (checksum-gated),
  information disclosure, exposed files & defaults, tech/EOL fingerprinting, HTTP
  methods & protocol, injection indicators, GraphQL, JSONP/XSSI, CSRF and
  client-side sinks.
- **Cracks and forges weak-secret JWTs, offline.** Recomputes HS256/384/512
  signatures against ~200 bundled weak/default secrets and, on a hit, hands you
  the recovered key and a ready-to-use forged token in the finding.
- **End-of-life answers** from a bundled endoflife.date snapshot, **CWE + OWASP +
  a confidence degree** on every finding (no severity to argue with), and three
  tiers — Confirmed (on), Candidate (off), Info (off).
- **Opt-in active confirmation** and (behind a second consent toggle) payload
  probes, both off by default and scope-gated.
- **Config UI** with collapsible Passive/Active sections, per-family and
  per-subcategory toggles, Confirmed-only / All presets, search, and a per-check
  detail panel (how it's checked, what it means, a sample of the finding).
  Selection and collapse state persist.
- **Rescan history** button replays already-captured traffic through the passive
  engine.
