/**
 * End-of-life lookup over the bundled snapshot (./data/eol). Pure: given a
 * fingerprinted product + version, report release date, EOL date and latest
 * version, and whether it is EOL as of the scan date. Used to enrich §16
 * fingerprint findings.
 */
import { EOL_DATA, type EolCycle } from "./data/eol";

export interface EolInfo {
  product: string;
  cycle: string;
  released?: string;
  /** EOL date (ISO) when known, else undefined (eol was a boolean). */
  eolDate?: string;
  isEol: boolean;
  latest?: string;
}

/** Map a fingerprint product label to an EOL_DATA key, or "" if we have none. */
export function normalizeProduct(product: string): string {
  const p = product.toLowerCase().trim();
  // X-AspNet-Version is the CLR build (4.0.30319 spans all of .NET FW 4.0–4.8.1),
  // so it can't pin a product version — never derive EOL from it. Still detected.
  if (p === "asp.net (clr)") return "";
  // Exact dataset key. Object.hasOwn (not `in`) so "__proto__"/"constructor"
  // can't resolve to a prototype member and crash pickCycle.
  if (Object.hasOwn(EOL_DATA, p)) return p;
  // Aliases → canonical key. Modern "angular" (2+) is deliberately NOT angularjs.
  if (p === "angular.js" || p === "angularjs") return "angularjs";
  if (p === "apache httpd" || p === "httpd" || p.startsWith("apache http"))
    return "apache";
  if (p === "apache tomcat") return "tomcat";
  if (p === "eclipse jetty") return "jetty";
  if (p === "moment.js" || p === "momentjs") return "moment";
  if (p.startsWith("php")) return "php";
  if (p.startsWith("python")) return "python";
  if (p.startsWith("openssl")) return "openssl";
  // Framework/CMS labels carry a parenthetical runtime — strip it to the key.
  if (p.startsWith("django")) return "django";
  if (p.startsWith("laravel")) return "laravel";
  if (p === "next.js") return "nextjs";
  if (p === "nuxt.js") return "nuxt";
  if (p === "vue.js") return "vue";
  if (p === "adobe coldfusion") return "coldfusion";
  if (p === "asp.net core") return "dotnet";
  if (p.startsWith("asp.net")) return "dotnetfx";
  return "";
}

/** The cycle whose prefix best matches `version` (longest wins). */
function pickCycle(cycles: EolCycle[], version?: string): EolCycle | undefined {
  if (version === undefined || version === "") {
    // No version: only answer for a single-cycle (whole-product) entry.
    return cycles.length === 1 ? cycles[0] : undefined;
  }
  let best: EolCycle | undefined;
  for (const c of cycles) {
    // Match "1.1.1", "1.1.1.x" and letter-suffixed releases like OpenSSL "1.1.1w".
    const rest =
      version.startsWith(c.cycle) === true
        ? version.slice(c.cycle.length)
        : undefined;
    if (
      version === c.cycle ||
      (rest !== undefined && (rest.startsWith(".") || /^[a-z]/.test(rest)))
    ) {
      if (best === undefined || c.cycle.length > best.cycle.length) best = c;
    }
  }
  return best;
}

/** Look up EOL for a product (+ optional version). `undefined` if not covered. */
export function lookupEol(
  product: string,
  version?: string,
  nowMs: number = Date.now(),
): EolInfo | undefined {
  const key = normalizeProduct(product);
  const cycles = key === "" ? undefined : EOL_DATA[key];
  if (cycles === undefined) return undefined;
  const c = pickCycle(cycles, version);
  if (c === undefined) return undefined;

  let isEol: boolean;
  let eolDate: string | undefined;
  if (typeof c.eol === "boolean") {
    isEol = c.eol;
  } else {
    eolDate = c.eol;
    const t = Date.parse(c.eol);
    isEol = Number.isFinite(t) && t <= nowMs;
  }
  return {
    product: key,
    cycle: c.cycle,
    released: c.released,
    eolDate,
    isEol,
    latest: c.latest,
  };
}

/**
 * A one-line, human EOL note for a finding, or `undefined` when the product/
 * version isn't in the snapshot. `display` keeps the finding's own casing.
 */
export function enrichEol(
  display: string,
  version?: string,
  nowMs: number = Date.now(),
): string | undefined {
  const info = lookupEol(display, version, nowMs);
  if (info === undefined) return undefined;
  const name = `${display}${version !== undefined && version !== "" ? ` ${version}` : ` ${info.cycle}.x`}`;
  const tail = [
    info.released !== undefined ? `released ${info.released}` : undefined,
    info.eolDate !== undefined ? `EOL ${info.eolDate}` : undefined,
    info.latest !== undefined ? `latest ${info.latest}` : undefined,
  ]
    .filter((x): x is string => x !== undefined)
    .join(", ");
  const lead = info.isEol
    ? `End-of-life: ${name} is no longer supported`
    : `Version info: ${name}`;
  return tail === "" ? `${lead}.` : `${lead} (${tail}).`;
}
