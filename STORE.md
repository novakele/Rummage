# Caido store readiness

Checklist for publishing Rummage to the Caido plugin store. Status as of the
current build.

## Packaging

- [x] `pnpm build` produces `dist/plugin_package.zip` with a valid manifest.
- [x] Manifest `id` is `rummage` (caido.config.ts) — the store listing id must
      match this exactly.
- [x] `version` is SemVer (`0.1.0`); bump on every store submission.
- [ ] **Sign the package** with the Ed25519 key registered for the store
      listing, and keep that key out of the repo. (Signing is done at submission
      time, not in CI.)
- [x] Backend + frontend plugins declared; no extra runtime permissions requested.

## Privacy / compliance (store reviewers check these)

- [x] No telemetry, no self-update, no remote assets, no network calls of the
      plugin's own in passive mode.
- [x] Active probes and payload probes are both **off by default** and gated
      behind in-UI consent; they only touch in-scope targets.
- [x] Secrets are redacted in findings (hash / field-name / fixed-prefix /
      last-4). The one deliberate exception — the recovered JWT key + forged
      token — is the payload of that check and is the user's own traffic.

## Licensing

- [x] **MIT** (`LICENSE`), © novakele — consistent with the `caido.config.ts`
      author (novakele, github.com/novakele/Rummage).
- [x] **AGPL hygiene verified** — nothing copyleft is bundled:
  - `crack.ts` HMAC (HS256/384/512) is reimplemented from RFC 7515/7519,
    not copied from any GPL/AGPL project.
  - `WEAK_JWT_SECRETS` is ~200 hand-curated, publicly-published default strings
    (tutorials, framework defaults) — **not** vendored from badsecrets or any
    wordlist repo.
  - `knownsecrets.ts` only *links* to badsecrets for offline testing; it ships
    detectors for the artifact, never badsecrets' key corpus.

## Open item

- [x] **Author / listing identity.** Ships under `novakele`
      (github.com/novakele/Rummage); `LICENSE` and `caido.config.ts` agree.
- [x] Refreshed `docs/media/config.webp` / `active.webp` / `findings.webp` for
      the Passive/Active sections, presets and per-check detail panels.
