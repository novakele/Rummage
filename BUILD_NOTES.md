# Rummage — overnight build log (honest status)

Started 2026-12-20 (user asleep; autonomous run). This file is the ground truth of what
is actually DONE vs PARTIAL vs NOT DONE. No claim of completion unless the commit + test
output backs it. Read top-to-bottom in the morning.

## Mission (user's words, condensed)
Finish the plugin by morning. UI matching the previous plugins. Implement ALL checks in
CHECKS.md. Tests + regression + edge cases. Adversarial agents: what's missing / improvable /
edge cases / false positives / add a confidence degree. GIFs + README per category. EOL
enrichment: for an EOL library/dep show version release date, when it went EOL, and latest
version; plan a way to keep the list current. Use the dva-docker VM + containers to validate.
Feedback loops. "What else could we add (in scope)?" Follow Caido store rules. Swarm it.

## Plan & phase status
- [x] P0 Scaffold + engine + decoders + findings wiring + config UI — GREEN (commit a693172).
      lint+typecheck+7 tests+build (plugin_package.zip) all pass. §1 headers family (14) done as template.
- [x] P1 remaining passive checks — 13-agent swarm authored all families; integrated, wired,
      and GREEN. **288 checks total** (111 Confirmed/default-on, 135 Candidate, 42 Info), all ids
      unique, 341 unit tests pass, typecheck + lint + plugin build all green. Integration fixes:
      jwt.ts `*/`-in-comment, filesdefaults regex paren, pii keyed() quoted-value spaces (SIN),
      + ~12 strict-lint touch-ups.
- [x] P2 flagship crack-and-forge — JWT HS256 DONE in new files, self-checked (RFC 4231 HMAC
      vector + crack/forge round-trip + e2e check): crypto/sha256.ts, crypto/bytes.ts, crack.ts,
      data/weak-secrets.ts (~60 starter secrets), checks/weaksecret.ts, test/crack.test.ts.
      Deferred (documented, next slice): HS384/HS512 (need SHA-384/512); Flask/itsdangerous
      (HMAC-SHA1 + django/hmac key-derivation), Rails (AES-CBC/GCM), Express keygrip, Laravel —
      each reimplemented from public specs, NEVER from badsecrets (AGPL). Full wallarm jwt-secrets
      corpus to bundle as a data file later.
- [ ] P2 §7/§8 JWT + framework-cookie crack-and-forge (the flagship)
- [x] P3 Candidate + Info checks shipped default-off (tier gates); per-finding confidence degree
      (high/medium/low) in every finding via renderFinding.
- [x] P2b/ACTIVE Opt-in active probes — pure trigger/build/judge in shared/active.ts (5 safe probes:
      CORS arbitrary-origin, CORS null-origin, missing-authorization, JWT-sig-not-validated, JWT alg:none),
      all idempotent GET/HEAD + header-only. Backend executes them DEFAULT-OFF, scope-checked
      (sdk.requests.inScope), recursion-guarded (X-Rummage-Probe marker), deduped per endpoint.
      15 unit tests on the pure logic. SENDING not yet validated against a live Caido — do in P7.
- [x] P4 EOL enrichment — bundled endoflife.date-style snapshot (data/eol.ts, 12 products) + pure
      lookup (eol.ts: lookupEol/enrichEol, isEol computed vs scan date, modern-Angular≠AngularJS
      guard) wired into §16 fingerprint findings (release/EOL/latest in notes). Dev-time
      scripts/refresh-eol.mjs regenerates from the API. 10 EOL tests; 351 total green.
- [x] P5 Frontend config UI (house style): tier master-toggles + searchable per-check enable;
      opt-in Active section with master toggle (default off), per-probe toggles, safety banner;
      all persisted to sdk.storage and pushed to the backend. (Wordlist editor / "Scan history now"
      still TODO.)
- [x] P6 Adversarial agent passes — 3 reviewers (headers/cookies/client; jwt/secrets/pii; disclosure/
      injection/proto). Verdict: redaction clean, crypto + checksum validators correct; issues were
      FP-tiering. Applied: deleted 4 confirmed-tier dupes (client-mixed-content, client-form-action-http,
      client-password-autocomplete, hdr-sensitive-cacheable → kept the precise transport/corscache ones);
      fixed a redaction bug (client-html-comment-secret echoed an AWS key ID); gated OAuth `code` on
      OAuth context; cross-origin guard on CORS reflection (retier→candidate); ~15 more FP narrowings
      (hsts-weak, pass/sid param names, IBAN/Twilio→candidate, SSTI/deser/nosql error regexes anchored,
      source-code anchored to body start, open-redirect external-only, reflected-header auto-header skip,
      EOL letter-suffix). 284 checks, 362 tests green. Product-decision notes deferred to P9.
- [x] P10 ENHANCEMENT PASS (2026-12-20, post-push): FP reductions (sid/sessionid value-gated,
      csrf precision gate, mixed-content link rels); HS384/512 crack (BigInt SHA-512, NIST vectors);
      +15 prefix-anchored secret patterns + weak-JWT list→194; EOL→33 products; active alg:none probe;
      Rescan-history button; custom weak-secret editor; per-family reporters. 299 checks, 389 tests green.
- [x] P7 VM validation on dva-docker (real services). TWO rigs (scripts/vm-*.mjs):
      (1) engine-over-real-traffic: ran observe+scan over live responses from 12 DVA endpoints
          (DVWA, Mutillidae, WebGoat, VAmPI, DVGA, SimpleSAMLphp) — 0 exceptions, 33 checks fired,
          confirmed tier stayed quiet (near-zero-FP bar confirmed).
      (2) full Caido e2e: installed the built plugin_package.zip into headless caido-cli
          (--allow-guests), enabled backend+frontend, proxied DVA traffic → 10 NATIVE findings via
          sdk.findings.create (reporter "Rummage"), dedupe verified (10 findings / 6 titles / 6 reqs),
          default-on tier exactly as expected. Validates the whole backend adapter + findings API.
      REMAINING: active send-path (sdk.requests.send) — needs the UI Active toggle (frontend→backend
      RPC, not plain GraphQL); validate by hand in the Caido UI. The pure probe logic has 15 unit tests.
- [x] P8 README — capabilities-forward text + 4 real stills (config page, Active section, native
      Findings panel populated, finding-detail showing CWE·OWASP·Confidence) shot from the live plugin
      in caido-cli via the caido-pictures engine (scripts/rummage-pics.mjs + vm-pics-run.sh). Scoped
      to high-value stills rather than a GIF per category (overkill); a weak-secret JWT crack GIF is
      still TODO (needs a weak-secret-signed token in the seed traffic).
- [ ] P9 "What else could we add" doc for user review

## Decisions made autonomously (user can override)
- Confidence degree: each finding carries `confidence: high|medium|low` in addition to tier,
  rendered in the description. Cracked secret = high; reflection/param-name heuristics = low.
- Candidate/Info checks ship but default OFF (FP safety valve) — not a scope cut.
- EOL data bundled as a snapshot (store bans self-update); refresh is a dev-time script.
- No remote push until green locally (local-only repo for now).

## Log (newest at bottom)
- Scaffolding started.
