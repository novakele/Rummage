/**
 * Shoot Rummage README stills from the seeded guest Caido (run AFTER the e2e rig
 * installs the plugin + seeds findings). Uses the shared caido-pictures engine.
 *
 *   CAIDO=http://127.0.0.1:8060 OUT=./out xvfb-run -a node rummage-pics.mjs
 */
import fs from "node:fs";
import path from "node:path";
import { openCaido, still } from "caido-pictures";

const OUT = path.resolve(process.env.OUT ?? "out");
fs.mkdirSync(OUT, { recursive: true });

const { page, go } = await openCaido();

// 1) The Rummage config page: tiers, searchable checks, opt-in Active section.
await go("/rummage");
await page.waitForTimeout(2000);
await still(page, path.join(OUT, "config.webp"));

// Scroll to the Active section and shoot it.
const active = page.getByText("Active probes", { exact: false });
if (await active.count()) {
  await active.first().scrollIntoViewIfNeeded().catch(() => {});
  await page.waitForTimeout(800);
  await still(page, path.join(OUT, "active.webp"));
}

// 2) The native Findings panel, populated by the rig.
await go("/findings");
await page.waitForTimeout(2500);
await still(page, path.join(OUT, "findings.webp"));

// 3) A finding's detail — the rendered description (CWE · OWASP · Confidence,
//    no severity). Click the row by its visible title so the Description renders.
const cell = page.getByText("Rummage: Missing Content-Security-Policy").first();
if (await cell.count()) {
  await cell.click().catch(() => {});
  await page.waitForTimeout(1800);
  await still(page, path.join(OUT, "finding-detail.webp"));
}

console.log("stills written to", OUT, fs.readdirSync(OUT).join(", "));
await page.context().close();
process.exit(0);
