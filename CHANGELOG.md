# Changelog

_Versioning: a new feature or capability bumps the minor (`0.X.0`); a fix for an existing feature bumps the patch (`0.0.Y`)._

## [Unreleased]

## [0.1.1] — 2026-12-22

### Fixed

- **Credit-card (PAN) false positives.** Luhn + a brand prefix alone matched ~1
  in 10 of any long numeric id (order ids, snowflakes, big ints). PAN detection
  now also requires grouped card formatting or nearby card context, and no
  longer matches digit runs embedded in alphanumeric tokens.
- **Duplicate findings on one host.** Checks for server-wide properties keyed
  their dedupe on a per-request value, so a fresh JWT/SAML message/token per
  request re-reported the same issue many times. JWT, SAML, OAuth id_token,
  JWT-in-body and the inode-ETag/HTML-comment checks now key per host or per
  endpoint. The recovered-secret JWT finding keys on the recovered key.
- **Findings that were silently collapsed.** BIG-IP backend enumeration,
  BOLA/IDOR endpoints, web-cache-deception paths and source/dir/WSDL/EXIF
  disclosures were merged to one-per-host; they now report per backend/endpoint.
- **History rescan now honours the active Caido scope** and skips out-of-scope
  exchanges, matching the live scan path.
- **Belt-and-braces duplicate guard** in the backend: a dedupe key is claimed
  before the finding is created, closing the race Caido's async dedupe can miss.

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
