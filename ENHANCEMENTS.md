# Rummage — what else could we add (in scope)

For your morning review. Everything here fits the plugin's charter: a one-stop
passive scanner (plus the opt-in low-request active tier) that reports into
Caido's native Findings. Nothing here breaks the store rules (no telemetry, no
network of our own, no self-update). Ordered by value-for-effort.

Current state: **284 checks** (107 confirmed / 136 candidate / 41 info) + **4
opt-in active probes**; passive path validated e2e on dva-docker.

## Decisions for you (surfaced by the adversarial review, not yet actioned)

These were left as product calls rather than silently changed:

1. **`cookie-session-id-in-url` / `-in-referer` breadth.** Bare `sid` / `sessionid`
   are per-CHECKS.md but are the dominant FP source (many sites use them benignly).
   Options: keep as-is; drop bare `sid`; or split `sid`→medium confidence. The
   unambiguous names (`jsessionid`, `phpsessid`, `.aspxauth`, `cfid/cftoken`) stay.
2. **`csrf-missing-token` reliability.** Browsers default to SameSite=Lax, and a
   POST usually doesn't re-issue the cookie, so this can't see the real protection
   passively. It's candidate/low/off by default already — keep, or make it only
   fire when a weak `Set-Cookie` is actually visible (higher precision, lower recall).
3. **`transport-mixed-content` on `<link rel=canonical href=http://…>`** — metadata
   links aren't sub-resources. Needs per-tag `rel` parsing to exclude; low priority.

## In-scope additions (new capability)

4. **More active probes** (the big one). We ship 4 safe ones (CORS arbitrary/null
   origin, missing-authorization, JWT-sig-not-validated). `ACTIVE_CHECKS.md` lists
   a vetted next wave that is still low-request + idempotent-or-consented:
   reflected-XSS confirm (GET with a benign marker), path-traversal confirm,
   open-redirect confirm, CORS pre-flight probe, security.txt/well-known fetch,
   JWT `alg:none` accept-test, HTTP method-override test. Each needs the same
   pure trigger/judge split + a consent sub-tier for anything payload-like.
5. **Active tech-stack detection** (`TECHSTACK.md`): one probe for a non-existent
   path (404 fingerprint), favicon-hash lookup (bundled offline table), and
   default-file presence — turns passive guesses into confirmations.
6. **HS384 / HS512 weak-secret cracking.** Today the flagship is HS256 only
   (`crack.ts` shortcut). Add SHA-384/512 to `crypto/` and widen `isCrackableJwt`.
7. **Full secret corpus.** `weak-secrets.ts` is a ~60-entry starter; bundle the
   full wallarm/jwt-secrets list as a data file (dev-time import, like EOL).
   Likewise `secrets.ts` is the top ~24 patterns — the gitleaks ruleset could be
   adapted (license-permitting) into a bundled data file.
8. **Wider EOL coverage.** `data/eol.ts` covers 12 products; the dev-time
   `refresh-eol.mjs` can pull more (Django, Rails, Express, Spring, .NET, Node,
   Go, Java, MySQL, Postgres, Redis, WordPress…). Pure data growth, no code.

## UX / quality

9. **"Scan existing history" button.** Today Rummage scans traffic as it arrives
   (onInterceptResponse). A button to replay the current project's history through
   the engine would find issues in already-captured traffic. (Backend reads
   history via the SDK; no new sends.)
10. **Wordlist / secret-list editor in the config UI** — let users add their own
    weak secrets and secret regexes (persisted to sdk.storage).
11. **Findings grouping / export polish** — reporter is already split
    ("Rummage" vs "Rummage (active)"); could add per-family reporters for filtering.

## Known shortcuts (debt ledger, all commented in-code)

- `crack.ts` — HS256 only (see #6).
- `data/weak-secrets.ts` — ~60-entry starter (see #7).
- `secrets.ts` — top ~24 patterns; API-key shape heuristic is deliberately loose.
- `pii.ts` — CSV parse is naive comma-split (no RFC-4180 quotes).
- `injection.ts` — 6-char reflection floor trims short-value noise.

## Explicitly OUT of scope (recorded in CHECKS.md §25)

Anything multi-request/stateful or destructive: brute force, fuzzing, diff-based
enumeration, timing attacks, active exploitation. Rummage stays passive-first with
a deliberately small, safe active tier.
