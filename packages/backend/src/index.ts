import type { DefineAPI, SDK } from "caido:plugin";
import {
  ACTIVE_PROBES,
  type ActiveProbe,
  type ActiveResult,
  ALL_CHECKS,
  dedupeKey,
  defaultActiveEnabled,
  defaultEnabled,
  memoryContext,
  observe,
  type Observed,
  type RawExchange,
  renderFinding,
  safeError,
  scan,
  setExtraJwtSecrets,
} from "shared";

/** Cap the body we scan so a huge response can't stall the hook. */
const BODY_SCAN_LIMIT = 512 * 1024;

/** Serialisable check metadata for the config UI (no functions). */
export interface CheckInfo {
  id: string;
  title: string;
  tier: "confirmed" | "candidate" | "info";
  cwe: string[];
  owasp: string;
}

/** Enabled check ids. Default = Confirmed tier; the frontend pushes overrides. */
let enabled: Set<string> = defaultEnabled();
/** Per-session history for the few cross-request checks (capped, in-memory). */
const history = memoryContext();

/** Active probes: master switch OFF by default — Rummage sends NOTHING until the
 *  user opts in. When on, only the enabled probe ids run. */
let activeMaster = false;
let activeProbes: Set<string> = defaultActiveEnabled();
/** Endpoints already probed this session (probeId:host:path), so each is hit once. */
const probed = new Set<string>();
const PROBE_MARKER = "x-rummage-probe";
const PROBE_CAP = 10000;

interface ReqLike {
  getHost(): string;
  getPort(): number;
  getTls(): boolean;
  getMethod(): string;
  getPath(): string;
  getQuery(): string;
  getHeaders(): Record<string, string[]>;
  getBody(): { toText(): string } | undefined;
}
interface ResLike {
  getCode(): number;
  getHeaders(): Record<string, string[]>;
  getBody(): { toText(): string } | undefined;
}

function toRaw(request: ReqLike, response: ResLike): RawExchange {
  const path = request.getPath();
  const query = request.getQuery();
  const scheme = request.getTls() ? "https" : "http";
  const url = `${scheme}://${request.getHost()}${path}${query !== "" ? `?${query}` : ""}`;
  return {
    method: request.getMethod(),
    url,
    host: request.getHost(),
    port: request.getPort(),
    tls: request.getTls(),
    reqHeaders: request.getHeaders(),
    reqBody: request.getBody()?.toText() ?? "",
    status: response.getCode(),
    resHeaders: response.getHeaders(),
    resBody: (response.getBody()?.toText() ?? "").slice(0, BODY_SCAN_LIMIT),
  };
}

interface FindingPayload {
  title: string;
  dedupe: string;
  description: string;
  reporter: string;
}

/** checkId prefix → family, so findings group in Caido's native panel by area. */
const FAMILY: Record<string, string> = {
  secret: "Secrets",
  jwt: "Auth & tokens",
  oauth: "Auth & tokens",
  saml: "Auth & tokens",
  auth: "Auth & tokens",
  cookie: "Cookies & sessions",
  cors: "CORS & caching",
  cache: "CORS & caching",
  transport: "Transport & TLS",
  hsts: "Transport & TLS",
  hdr: "Security headers",
  csp: "Security headers",
  xfo: "Security headers",
  xcto: "Security headers",
  referrer: "Security headers",
  permissions: "Security headers",
  clickjacking: "Security headers",
  content: "Security headers",
  pii: "Info disclosure",
  disclosure: "Info disclosure",
  file: "Exposed files & defaults",
  default: "Exposed files & defaults",
  inject: "Injection",
  xss: "Injection",
  param: "Injection",
  csrf: "Injection",
  graphql: "API & methods",
  jsonp: "API & methods",
  api: "API & methods",
  method: "API & methods",
  serial: "API & methods",
  proto: "API & methods",
  client: "Client-side",
  tech: "Tech stack & EOL",
};

/** The grouped reporter for a finding, e.g. "Rummage: Secrets". */
function familyReporter(checkId: string): string {
  const family = FAMILY[checkId.split("-", 1)[0] ?? ""];
  return family === undefined ? "Rummage" : `Rummage: ${family}`;
}

/** Pure: run the enabled passive checks over an observed exchange. */
function computeFindings(o: Observed): FindingPayload[] {
  return scan(o, ALL_CHECKS, { enabled, ctx: history }).map((f) => ({
    title: `Rummage: ${f.title}`,
    dedupe: dedupeKey(f, o.host),
    description: renderFinding(f),
    reporter: familyReporter(f.checkId),
  }));
}

/** Render an active-probe confirmation as finding markdown (no severity). */
function renderActive(probe: ActiveProbe, v: ActiveResult): string {
  const lines = [v.evidence, ""];
  const meta: string[] = [];
  if (probe.cwe.length > 0) meta.push(`**CWE:** ${probe.cwe.join(", ")}`);
  if (probe.owasp !== undefined) meta.push(`**OWASP:** ${probe.owasp}`);
  if (meta.length > 0) lines.push(meta.join(" · "));
  lines.push(`**Confidence:** ${v.confidence}`);
  lines.push(
    "",
    "_Confirmed by an opt-in active probe: one extra, scope-checked request._",
  );
  for (const n of v.notes ?? []) lines.push("", n);
  return lines.join("\n");
}

function setEnabled(_sdk: SDK<API>, ids: string[]): void {
  enabled = new Set(ids);
}

function setActiveEnabled(
  _sdk: SDK<API>,
  master: boolean,
  ids: string[],
): void {
  activeMaster = master;
  activeProbes = new Set(ids);
}

/** Create native findings for one observed exchange (passive; sends nothing). */
async function createPassive(
  s: SDK<API>,
  o: Observed,
  request: Parameters<typeof s.findings.create>[0]["request"],
): Promise<number> {
  let created = 0;
  for (const p of computeFindings(o)) {
    try {
      await s.findings.create({
        title: p.title,
        reporter: p.reporter,
        request,
        dedupeKey: p.dedupe,
        description: p.description,
      });
      created += 1;
    } catch {
      // Dedup hit or save race — nothing sensitive to log; skip quietly.
    }
  }
  return created;
}

/** Summary of a history rescan, returned to the config UI. */
export interface HistoryScanResult {
  scanned: number;
  created: number;
}

/**
 * Replay the project's already-captured traffic through the passive engine.
 * Read-only: queries stored requests and creates findings (deduped), never
 * sends. Caps total work so a huge project can't hang the backend.
 *
 * shortcut: caps at 20k exchanges; raise if a project legitimately exceeds it.
 */
async function scanHistory(sdk: SDK<API>): Promise<HistoryScanResult> {
  const PAGE = 200;
  const MAX = 20000;
  let cursor: string | undefined;
  let scanned = 0;
  let created = 0;
  for (;;) {
    let q = sdk.requests.query().first(PAGE);
    if (cursor !== undefined) q = q.after(cursor);
    const conn = await q.execute();
    for (const item of conn.items) {
      if (item.response === undefined) continue;
      scanned += 1;
      let o: Observed;
      try {
        o = observe(toRaw(item.request, item.response));
      } catch {
        continue;
      }
      created += await createPassive(sdk, o, item.request);
    }
    if (!conn.pageInfo.hasNextPage || scanned >= MAX) break;
    cursor = conn.pageInfo.endCursor;
  }
  return { scanned, created };
}

/** User's custom weak-secret list (target-specific) from the config UI. */
function setUserSecrets(_sdk: SDK<API>, secrets: string[]): void {
  setExtraJwtSecrets(secrets);
}

function listChecks(_sdk: SDK<API>): CheckInfo[] {
  return ALL_CHECKS.map((c) => ({
    id: c.id,
    title: c.title,
    tier: c.tier,
    cwe: c.cwe,
    owasp: c.owasp ?? "",
  }));
}

/** Serialisable active-probe metadata for the config UI. */
export interface ActiveProbeInfo {
  id: string;
  title: string;
  cwe: string[];
  owasp: string;
}

function listActiveProbes(_sdk: SDK<API>): ActiveProbeInfo[] {
  return ACTIVE_PROBES.map((p) => ({
    id: p.id,
    title: p.title,
    cwe: p.cwe,
    owasp: p.owasp ?? "",
  }));
}

export type API = DefineAPI<{
  setEnabled: typeof setEnabled;
  setActiveEnabled: typeof setActiveEnabled;
  listChecks: typeof listChecks;
  listActiveProbes: typeof listActiveProbes;
  scanHistory: typeof scanHistory;
  setUserSecrets: typeof setUserSecrets;
}>;

export type BackendEvents = Record<string, never>;

export function init(sdk: SDK<API>): void {
  sdk.api.register("setEnabled", setEnabled);
  sdk.api.register("setActiveEnabled", setActiveEnabled);
  sdk.api.register("listChecks", listChecks);
  sdk.api.register("listActiveProbes", listActiveProbes);
  sdk.api.register("scanHistory", scanHistory);
  sdk.api.register("setUserSecrets", setUserSecrets);

  sdk.events.onInterceptResponse(async (s, request, response) => {
    // Never scan or act on our own active probes (recursion guard).
    const headers = request.getHeaders();
    for (const name of Object.keys(headers))
      if (name.toLowerCase() === PROBE_MARKER) return;

    let o: Observed;
    try {
      o = observe(toRaw(request, response));
    } catch (err) {
      s.console.log(`Rummage: observe error (${safeError(err)})`);
      return;
    }

    // --- Passive: read-only, sends nothing.
    await createPassive(s, o, request);

    // --- Active: OPT-IN only. Idempotent, header-only, scope-checked probes.
    if (!activeMaster) return;
    for (const probe of ACTIVE_PROBES) {
      if (!activeProbes.has(probe.id) || !probe.applies(o)) continue;
      const key = `${probe.id}:${o.host}:${o.path}`;
      if (probed.has(key) || probed.size >= PROBE_CAP) continue;
      probed.add(key); // mark before sending so we never double-probe
      try {
        const spec = request.toSpec();
        spec.setHeader("X-Rummage-Probe", "1");
        const mut = probe.build(o);
        for (const [n, v] of mut.setHeaders ?? []) spec.setHeader(n, v);
        for (const n of mut.removeHeaders ?? []) spec.removeHeader(n);
        // Hard gate: never send to a target outside the active Caido scope.
        if (!s.requests.inScope(spec)) continue;
        const res = await s.requests.send(spec);
        const probeObs = observe(toRaw(res.request, res.response));
        const verdict = probe.judge(probeObs, o);
        if (verdict === undefined) continue;
        await s.findings.create({
          title: `Rummage (active): ${probe.title}`,
          reporter: "Rummage (active)",
          request,
          dedupeKey: key,
          description: renderActive(probe, verdict),
        });
      } catch (err) {
        s.console.log(`Rummage: active probe error (${safeError(err)})`);
      }
    }
  });
}
