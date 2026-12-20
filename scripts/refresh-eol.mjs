#!/usr/bin/env node
/**
 * DEV-TIME ONLY. Regenerates packages/shared/src/data/eol.ts from the
 * endoflife.date API. The plugin never does this at runtime (the Caido store
 * bans self-update / network-fetched data) — a maintainer runs it and commits
 * the result:
 *
 *   node scripts/refresh-eol.mjs
 *   pnpm exec eslint packages/shared/src/data/eol.ts --fix
 *
 * Products not tracked by endoflife.date (jquery, moment, lodash, jetty) keep
 * the MANUAL entries below. Review the diff before committing — this is security
 * data and the API can change shape.
 */
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const OUT = join(
  dirname(fileURLToPath(import.meta.url)),
  "../packages/shared/src/data/eol.ts",
);

// endoflife.date slug → our EOL_DATA key. Only products Rummage fingerprints
// (a slug that 404s is SKIPped and keeps any existing entry).
const SLUGS = {
  php: "php",
  python: "python",
  angular: "angular",
  bootstrap: "bootstrap",
  nginx: "nginx",
  "apache-http-server": "apache",
  tomcat: "tomcat",
  openssl: "openssl",
  // Runtimes / frameworks (user-requested wider coverage).
  nodejs: "nodejs",
  django: "django",
  laravel: "laravel",
  rails: "rails",
  "spring-framework": "spring",
  dotnet: "dotnet",
  dotnetfx: "dotnetfx",
  go: "go",
  // CMS / apps.
  wordpress: "wordpress",
  drupal: "drupal",
  joomla: "joomla",
  jenkins: "jenkins",
  coldfusion: "coldfusion",
  // Datastores.
  mysql: "mysql",
  postgresql: "postgresql",
  redis: "redis",
  // Edge / servers / SPA.
  varnish: "varnish",
  nextjs: "nextjs",
  nuxt: "nuxt",
  vue: "vue",
};

// Products endoflife.date does not track (or dropped) — kept by hand.
const MANUAL = {
  // AngularJS left endoflife.date's API; 1.x reached EOL 2022-01-01.
  angularjs: [
    { cycle: "1", released: "2010-10-20", eol: "2022-01-01", latest: "1.8.3" },
  ],
  jquery: [
    { cycle: "3", released: "2016-06-09", eol: false, latest: "3.7.1" },
    { cycle: "2", released: "2013-04-18", eol: true, latest: "2.2.4" },
    { cycle: "1", released: "2006-08-26", eol: true, latest: "1.12.4" },
  ],
  jetty: [
    { cycle: "12", released: "2023-09-28", eol: false, latest: "12.0.15" },
    { cycle: "11", released: "2020-10-09", eol: "2024-01-01", latest: "11.0.24" },
    { cycle: "9", released: "2013-06-06", eol: true, latest: "9.4.57" },
  ],
  moment: [{ cycle: "2", eol: true, latest: "2.30.1" }],
  lodash: [{ cycle: "4", released: "2016-01-12", eol: false, latest: "4.17.21" }],
};

async function fetchSlug(slug) {
  const res = await fetch(`https://endoflife.date/api/${slug}.json`);
  if (!res.ok) throw new Error(`${slug}: HTTP ${res.status}`);
  const cycles = await res.json();
  return cycles.map((c) => ({
    cycle: String(c.cycle),
    released: c.releaseDate ?? undefined,
    eol: typeof c.eol === "string" ? c.eol : Boolean(c.eol),
    latest: c.latest ?? undefined,
  }));
}

const data = { ...MANUAL };
for (const [slug, key] of Object.entries(SLUGS)) {
  try {
    data[key] = await fetchSlug(slug);
    console.error(`ok   ${key} (${data[key].length} cycles)`);
  } catch (e) {
    console.error(`SKIP ${key}: ${e.message} — keeping existing entry if any`);
  }
}

const header = `/**
 * Bundled end-of-life snapshot, modelled on endoflife.date's schema, for the
 * products Rummage fingerprints with a version. Pure data — the Caido store bans
 * runtime self-update, so this is refreshed at DEV time by
 * \`scripts/refresh-eol.mjs\` (which calls the endoflife.date API) and committed.
 *
 * SNAPSHOT_DATE records when it was generated; \`isEol\` is computed against the
 * scan date at runtime, not baked in.
 */
export const SNAPSHOT_DATE = "${new Date().toISOString().slice(0, 10)}";

export interface EolCycle {
  cycle: string;
  released?: string;
  eol: string | boolean;
  latest?: string;
}

export const EOL_DATA: Record<string, EolCycle[]> = ${JSON.stringify(data, null, 2)};
`;

writeFileSync(OUT, header);
console.error(`\nwrote ${OUT} — run eslint --fix, review the diff, commit.`);
