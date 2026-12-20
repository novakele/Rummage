import type { DefineAPI, SDK } from "caido:plugin";
import {
  ALL_CHECKS,
  dedupeKey,
  defaultEnabled,
  memoryContext,
  observe,
  type RawExchange,
  renderFinding,
  safeError,
  scan,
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
}

/** Pure: observe one exchange and compute the native-finding payloads. */
function computeFindings(
  request: ReqLike,
  response: ResLike,
): FindingPayload[] {
  const o = observe(toRaw(request, response));
  return scan(o, ALL_CHECKS, { enabled, ctx: history }).map((f) => ({
    title: `Rummage: ${f.title}`,
    dedupe: dedupeKey(f, o.host),
    description: renderFinding(f),
  }));
}

function setEnabled(_sdk: SDK<API>, ids: string[]): void {
  enabled = new Set(ids);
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

export type API = DefineAPI<{
  setEnabled: typeof setEnabled;
  listChecks: typeof listChecks;
}>;

export type BackendEvents = Record<string, never>;

export function init(sdk: SDK<API>): void {
  sdk.api.register("setEnabled", setEnabled);
  sdk.api.register("listChecks", listChecks);

  // Read-only: observe every proxied response. Sends nothing.
  sdk.events.onInterceptResponse(async (s, request, response) => {
    let payloads: FindingPayload[];
    try {
      payloads = computeFindings(request, response);
    } catch (err) {
      s.console.log(`Rummage: scan error (${safeError(err)})`);
      return;
    }
    for (const p of payloads) {
      try {
        await s.findings.create({
          title: p.title,
          reporter: "Rummage",
          request,
          dedupeKey: p.dedupe,
          description: p.description,
        });
      } catch {
        // Dedup hit or save race — nothing sensitive to log; skip quietly.
      }
    }
  });
}
