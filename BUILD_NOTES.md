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
- [ ] P0 Scaffold monorepo (mirror TokenSwap), engine core, decoders, findings wiring, green build
- [ ] P1 ~120 [C] Confirmed checks + unit tests
- [ ] P2 §7/§8 JWT + framework-cookie crack-and-forge (the flagship)
- [ ] P3 [?] Candidate + [i] Info checks (default-off) + confidence degree
- [ ] P4 EOL enrichment (endoflife.date + retire.js snapshot + refresh script)
- [ ] P5 Frontend config UI (tier/per-check toggles, wordlists, "Scan now"), house style
- [ ] P6 Adversarial agent passes (missing / edge / FP / improvements) + fix loop
- [ ] P7 VM/docker validation on dva-docker (real services, regression)
- [ ] P8 README + GIFs per category (reuse caido-pictures)
- [ ] P9 "What else could we add" doc for user review

## Decisions made autonomously (user can override)
- Confidence degree: each finding carries `confidence: high|medium|low` in addition to tier,
  rendered in the description. Cracked secret = high; reflection/param-name heuristics = low.
- Candidate/Info checks ship but default OFF (FP safety valve) — not a scope cut.
- EOL data bundled as a snapshot (store bans self-update); refresh is a dev-time script.
- No remote push until green locally (local-only repo for now).

## Log (newest at bottom)
- Scaffolding started.
