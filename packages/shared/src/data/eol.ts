/**
 * Bundled end-of-life snapshot, modelled on endoflife.date's schema, for the
 * products Rummage fingerprints with a version. Pure data — the Caido store bans
 * runtime self-update, so this is refreshed at DEV time by
 * `scripts/refresh-eol.mjs` (which calls the endoflife.date API) and committed.
 *
 * SNAPSHOT_DATE records when it was generated; `isEol` is computed against the
 * scan date at runtime, not baked in. Dates are ISO (YYYY-MM-DD). `eol`/`support`
 * may be a date, `true` (already EOL), or `false` (still supported). Treat a stale
 * snapshot as advisory — refresh before relying on "latest".
 */
export const SNAPSHOT_DATE = "2026-12-20";

export interface EolCycle {
  /** Version prefix this row covers, e.g. "8.2" or "1". Longest match wins. */
  cycle: string;
  /** First release of the cycle. */
  released?: string;
  /** EOL: an ISO date, true (already EOL), or false (still supported). */
  eol: string | boolean;
  /** Latest release in the cycle (or the product's latest, for dead products). */
  latest?: string;
}

/** Keys are normalised product names (see normalizeProduct in ../eol). */
export const EOL_DATA: Record<string, EolCycle[]> = {
  php: [
    {
      cycle: "8.4",
      released: "2024-11-21",
      eol: "2028-12-31",
      latest: "8.4.2",
    },
    {
      cycle: "8.3",
      released: "2023-11-23",
      eol: "2027-12-31",
      latest: "8.3.15",
    },
    {
      cycle: "8.2",
      released: "2022-12-08",
      eol: "2026-12-31",
      latest: "8.2.27",
    },
    {
      cycle: "8.1",
      released: "2021-11-25",
      eol: "2025-12-31",
      latest: "8.1.31",
    },
    {
      cycle: "8.0",
      released: "2020-11-26",
      eol: "2023-11-26",
      latest: "8.0.30",
    },
    {
      cycle: "7.4",
      released: "2019-11-28",
      eol: "2022-11-28",
      latest: "7.4.33",
    },
    { cycle: "7", released: "2015-12-03", eol: true, latest: "7.4.33" },
    { cycle: "5", released: "2004-07-13", eol: true, latest: "5.6.40" },
  ],
  python: [
    {
      cycle: "3.13",
      released: "2024-10-07",
      eol: "2029-10-31",
      latest: "3.13.1",
    },
    {
      cycle: "3.12",
      released: "2023-10-02",
      eol: "2028-10-31",
      latest: "3.12.8",
    },
    {
      cycle: "3.11",
      released: "2022-10-24",
      eol: "2027-10-31",
      latest: "3.11.11",
    },
    {
      cycle: "3.8",
      released: "2019-10-14",
      eol: "2024-10-07",
      latest: "3.8.20",
    },
    {
      cycle: "3.7",
      released: "2018-06-27",
      eol: "2023-06-27",
      latest: "3.7.17",
    },
    {
      cycle: "2.7",
      released: "2010-07-03",
      eol: "2020-01-01",
      latest: "2.7.18",
    },
    { cycle: "2", released: "2000-10-16", eol: true, latest: "2.7.18" },
  ],
  jquery: [
    { cycle: "3", released: "2016-06-09", eol: false, latest: "3.7.1" },
    { cycle: "2", released: "2013-04-18", eol: true, latest: "2.2.4" },
    { cycle: "1", released: "2006-08-26", eol: true, latest: "1.12.4" },
  ],
  angularjs: [
    { cycle: "1", released: "2010-10-20", eol: "2022-01-01", latest: "1.8.3" },
  ],
  bootstrap: [
    { cycle: "5", released: "2021-05-05", eol: false, latest: "5.3.3" },
    { cycle: "4", released: "2018-01-18", eol: "2023-01-01", latest: "4.6.2" },
    { cycle: "3", released: "2013-08-19", eol: "2019-07-24", latest: "3.4.1" },
  ],
  nginx: [
    { cycle: "1.27", released: "2024-05-29", eol: false, latest: "1.27.3" },
    { cycle: "1.26", released: "2024-04-23", eol: false, latest: "1.26.2" },
    { cycle: "1.24", released: "2023-04-25", eol: true, latest: "1.24.0" },
    { cycle: "1.18", released: "2020-04-21", eol: true, latest: "1.18.0" },
  ],
  apache: [
    { cycle: "2.4", released: "2012-02-21", eol: false, latest: "2.4.62" },
    {
      cycle: "2.2",
      released: "2005-12-01",
      eol: "2017-12-31",
      latest: "2.2.34",
    },
  ],
  tomcat: [
    { cycle: "11", released: "2024-10-02", eol: false, latest: "11.0.2" },
    { cycle: "10", released: "2020-11-03", eol: false, latest: "10.1.34" },
    { cycle: "9", released: "2016-09-20", eol: false, latest: "9.0.98" },
    {
      cycle: "8.5",
      released: "2016-03-28",
      eol: "2024-03-31",
      latest: "8.5.100",
    },
    {
      cycle: "7",
      released: "2010-06-29",
      eol: "2021-03-31",
      latest: "7.0.109",
    },
  ],
  openssl: [
    { cycle: "3.3", released: "2024-04-09", eol: false, latest: "3.3.2" },
    {
      cycle: "3.0",
      released: "2021-09-07",
      eol: "2026-09-07",
      latest: "3.0.15",
    },
    {
      cycle: "1.1.1",
      released: "2018-09-11",
      eol: "2023-09-11",
      latest: "1.1.1w",
    },
    {
      cycle: "1.0.2",
      released: "2015-01-22",
      eol: "2019-12-31",
      latest: "1.0.2u",
    },
  ],
  jetty: [
    { cycle: "12", released: "2023-09-28", eol: false, latest: "12.0.15" },
    {
      cycle: "11",
      released: "2020-10-09",
      eol: "2024-01-01",
      latest: "11.0.24",
    },
    { cycle: "9", released: "2013-06-06", eol: true, latest: "9.4.57" },
  ],
  // Project in long-term maintenance (no versioned EOL schedule); flag the whole product.
  moment: [{ cycle: "2", eol: true, latest: "2.30.1" }],
  lodash: [
    { cycle: "4", released: "2016-01-12", eol: false, latest: "4.17.21" },
  ],
};
