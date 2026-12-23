import type { DefineAPI, SDK } from "caido:plugin";
import {
  ACTIVE_PROBES,
  type ActiveProbe,
  type ActiveResult,
  ALL_CHECKS,
  dedupeKey,
  defaultActiveEnabled,
  defaultEnabled,
  DETAILS,
  familyOf,
  familyReporter,
  faviconHash,
  lookupFavicon,
  memoryContext,
  observe,
  type Observed,
  type ProbeAttempt,
  type RawExchange,
  renderFinding,
  safeError,
  scan,
  subfamilyOf,
} from "shared";

/** Cap the body we scan so a huge response can't stall the hook. */
const BODY_SCAN_LIMIT = 512 * 1024;

/** Serialisable check metadata for the config UI (no functions). */
export interface CheckInfo {
  id: string;
  title: string;
  tier: "confirmed" | "candidate" | "info";
  category: string;
  /** Second-level grouping within a category (Secrets only); "" when none. */
  subcategory: string;
  cwe: string[];
  owasp: string;
  /** Config-UI explainer; "" when the check has no detail yet. */
  describe: string;
  how: string;
  /** Representative finding, exactly as Caido would store it. */
  reporter: string;
  findingTitle: string;
  findingPreview: string;
  sampleEvidence: string;
  sampleSecret: string;
  sampleForged: string;
}

/** Enabled check ids. Default = Confirmed tier; the frontend pushes overrides. */
let enabled: Set<string> = defaultEnabled();
/** Per-session history for the few cross-request checks (capped, in-memory). */
const history = memoryContext();
/** dedupeKeys we've already created this session. Caido dedupes by key too, but
 *  its exists-then-insert is async: two exchanges hitting the same issue at once
 *  both pass the check and both insert. Claiming the key synchronously here, before
 *  the create await, closes that race (the source of repeat findings per host). */
const createdFindings = new Set<string>();
/** Bound the guard set over a long-running session; past this we fall back to
 *  Caido's own (non-racy-path) dedupe. shortcut: raise if a project is huge. */
const FINDINGS_CAP = 100000;

/** Active probes: master switch OFF by default — Rummage sends NOTHING until the
 *  user opts in. When on, only the enabled probe ids run. */
let activeMaster = false;
/** Separate consent for INTRUSIVE payload probes (XSS/SQLi/traversal/...). Off
 *  by default even when the Active master is on — these send attack traffic. */
let payloadConsent = false;
let activeProbes: Set<string> = defaultActiveEnabled();
/** Endpoints already probed this session (probeId:host:path), so each is hit once. */
const probed = new Set<string>();
/** Hosts whose favicon we've already fingerprinted this session. */
const faviconProbed = new Set<string>();
const PROBE_MARKER = "x-rummage-probe";
const PROBE_CAP = 10000;
/** Max probe requests sent per observed exchange (bounds payload fan-out).
 *  Sized so every probe gets its full attempt budget in array order rather than
 *  later probes (e.g. SQLi) starving: 5 payload probes x 24 attempts + the
 *  handful of safe probes. Deduped per endpoint, so this is a one-time cost.
 *  shortcut: fixed cap, raise if more payload probes are added. */
const SENDS_PER_EXCHANGE = 150;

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
    reqBody: (request.getBody()?.toText() ?? "").slice(0, BODY_SCAN_LIMIT),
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

/** Pure: run the enabled passive checks over an observed exchange. */
function computeFindings(o: Observed): FindingPayload[] {
  return scan(o, ALL_CHECKS, { enabled, ctx: history }).map((f) => ({
    title: f.title,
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
  meta.push(`**Confidence:** ${v.confidence}`);
  // Same one-per-line + hard-break layout as renderFinding, so passive and
  // active findings read identically in Caido.
  meta.forEach((m, i) => lines.push(i < meta.length - 1 ? `${m}  ` : m));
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
  payload: boolean,
): void {
  activeMaster = master;
  activeProbes = new Set(ids);
  payloadConsent = payload;
}

/** Create native findings for one observed exchange (passive; sends nothing). */
async function createPassive(
  s: SDK<API>,
  o: Observed,
  request: Parameters<typeof s.findings.create>[0]["request"],
): Promise<number> {
  let created = 0;
  for (const p of computeFindings(o)) {
    if (createdFindings.has(p.dedupe)) continue;
    // Claim before the await so a concurrent exchange can't also create it.
    if (createdFindings.size < FINDINGS_CAP) createdFindings.add(p.dedupe);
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

/** Fetch /favicon.ico once per host and fingerprint the tech from its hash. */
async function faviconFingerprint(
  s: SDK<API>,
  request: Parameters<typeof s.findings.create>[0]["request"],
  o: Observed,
): Promise<void> {
  if (faviconProbed.has(o.host) || faviconProbed.size >= PROBE_CAP) return;
  faviconProbed.add(o.host);
  try {
    const spec = request.toSpec();
    spec.setHeader("X-Rummage-Probe", "1");
    spec.setMethod("GET");
    spec.setPath("/favicon.ico");
    spec.setQuery("");
    if (!s.requests.inScope(spec)) return;
    const res = await s.requests.send(spec);
    const code = res.response.getCode();
    if (code < 200 || code >= 300) return;
    const body = res.response.getBody();
    if (body === undefined) return;
    const bytes = Array.from(body.toRaw());
    if (bytes.length === 0) return;
    const hash = faviconHash(bytes);
    const product = lookupFavicon(hash);
    if (product === undefined) return;
    await s.findings.create({
      title: `Rummage (active): Technology identified by favicon — ${product}`,
      reporter: "Rummage (active)",
      request,
      dedupeKey: `favicon:${o.host}`,
      description: `The site's \`/favicon.ico\` hashes to \`${hash}\` (Shodan mmh3 favicon hash), which identifies **${product}**.\n\n**CWE:** CWE-200\n**OWASP:** A05:2021 Security Misconfiguration\n\n_Confirmed by an opt-in active probe: one extra, scope-checked request._`,
    });
  } catch (err) {
    s.console.log(`Rummage: favicon probe error (${safeError(err)})`);
  }
}

/** Summary of a history rescan, returned to the config UI. */
export interface HistoryScanResult {
  scanned: number;
  created: number;
}

/**
 * Replay the project's already-captured traffic through the passive engine.
 * Read-only: queries stored requests and creates findings (deduped), never
 * sends. Filters by the chosen scope (its id, passed from the config UI's
 * dropdown), or the default scope when none is given, and caps total work so
 * a huge project can't hang the backend. (The live passive path is NOT
 * scope-gated — it scans all intercepted traffic; rescan narrows stored
 * history, where picking a scope is useful.)
 *
 * shortcut: caps at 20k exchanges; raise if a project legitimately exceeds it.
 */
async function scanHistory(
  sdk: SDK<API>,
  scopeId?: string,
): Promise<HistoryScanResult> {
  const scopes =
    scopeId !== undefined && scopeId !== "" ? [scopeId] : undefined;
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
      if (!sdk.requests.inScope(item.request.toSpec(), scopes)) continue;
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

function listChecks(_sdk: SDK<API>): CheckInfo[] {
  return ALL_CHECKS.map((c) => {
    const d = c.detail ?? DETAILS[c.id];
    const confidence =
      c.tier === "confirmed"
        ? "high"
        : c.tier === "candidate"
          ? "medium"
          : "low";
    return {
      id: c.id,
      title: c.title,
      tier: c.tier,
      category: familyOf(c.id),
      subcategory: subfamilyOf(c.id) ?? "",
      cwe: c.cwe,
      owasp: c.owasp ?? "",
      describe: d?.describe ?? "",
      how: d?.how ?? "",
      reporter: familyReporter(c.id),
      findingTitle: c.title,
      findingPreview: renderFinding({
        checkId: c.id,
        title: c.title,
        tier: c.tier,
        cwe: c.cwe,
        owasp: c.owasp,
        confidence,
        dedupe: "",
        evidence: d?.evidence,
        secret: d?.secret,
        forged: d?.forged,
      }),
      sampleEvidence: d?.evidence ?? "",
      sampleSecret: d?.secret ?? "",
      sampleForged: d?.forged ?? "",
    };
  });
}

/** Serialisable active-probe metadata for the config UI. */
export interface ActiveProbeInfo {
  id: string;
  title: string;
  cwe: string[];
  owasp: string;
  /** Payload-tier probe: shown under the separate consent section in the UI. */
  intrusive: boolean;
}

function listActiveProbes(_sdk: SDK<API>): ActiveProbeInfo[] {
  return ACTIVE_PROBES.map((p) => ({
    id: p.id,
    title: p.title,
    cwe: p.cwe,
    owasp: p.owasp ?? "",
    intrusive: p.intrusive === true,
  }));
}

export type API = DefineAPI<{
  setEnabled: typeof setEnabled;
  setActiveEnabled: typeof setActiveEnabled;
  listChecks: typeof listChecks;
  listActiveProbes: typeof listActiveProbes;
  scanHistory: typeof scanHistory;
}>;

export type BackendEvents = Record<string, never>;

export function init(sdk: SDK<API>): void {
  sdk.api.register("setEnabled", setEnabled);
  sdk.api.register("setActiveEnabled", setActiveEnabled);
  sdk.api.register("listChecks", listChecks);
  sdk.api.register("listActiveProbes", listActiveProbes);
  sdk.api.register("scanHistory", scanHistory);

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

    // --- Active: OPT-IN only. Scope-checked, deduped, bounded.
    if (!activeMaster) return;
    await faviconFingerprint(s, request, o);

    let sends = 0;
    for (const probe of ACTIVE_PROBES) {
      if (!activeProbes.has(probe.id)) continue;
      // Intrusive (payload) probes need the separate consent toggle.
      if (probe.intrusive === true && !payloadConsent) continue;
      const key = `${probe.id}:${o.host}:${o.path}`;
      if (probed.has(key) || probed.size >= PROBE_CAP) continue;
      // applies()/attempts()/build() can throw on hostile input; sandbox them
      // so one bad probe skips itself instead of aborting the whole active
      // loop (engine scan() sandboxes passive checks, this loop must too).
      let attempts: ProbeAttempt[];
      try {
        if (!probe.applies(o)) continue;
        attempts =
          probe.attempts !== undefined
            ? probe.attempts(o)
            : probe.build !== undefined
              ? [{ mutation: probe.build(o) }]
              : [];
      } catch (err) {
        s.console.log(
          `Rummage: active probe ${probe.id} setup (${safeError(err)})`,
        );
        continue;
      }
      probed.add(key); // mark before sending so we never double-probe
      for (const attempt of attempts) {
        if (sends >= SENDS_PER_EXCHANGE) break;
        try {
          // Fresh spec per attempt, built from the original request.
          const spec = request.toSpec();
          spec.setHeader("X-Rummage-Probe", "1");
          const mut = attempt.mutation;
          if (mut.method !== undefined) spec.setMethod(mut.method);
          if (mut.path !== undefined) spec.setPath(mut.path);
          if (mut.rawQuery !== undefined) spec.setQuery(mut.rawQuery);
          for (const [n, v] of mut.setHeaders ?? []) spec.setHeader(n, v);
          for (const n of mut.removeHeaders ?? []) spec.removeHeader(n);
          // Hard gate: never send outside the active Caido scope. Skip just
          // this attempt (not the whole probe) if it falls out of scope.
          if (!s.requests.inScope(spec)) continue;
          sends += 1;
          const res = await s.requests.send(spec);
          const probeObs = observe(toRaw(res.request, res.response));
          const verdict = probe.judge(probeObs, o, attempt);
          if (verdict === undefined) continue;
          await s.findings.create({
            title: `Rummage (active): ${probe.title}`,
            reporter: "Rummage (active)",
            request,
            dedupeKey: key,
            description: renderActive(probe, verdict),
          });
          break; // one confirmation per endpoint per probe
        } catch (err) {
          s.console.log(`Rummage: active probe error (${safeError(err)})`);
        }
      }
    }
  });
}
