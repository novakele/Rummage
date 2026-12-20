/**
 * DEV-TIME e2e rig (runs ON dva-docker, where the DVA apps are localhost).
 * Fetches real responses from the vulnerable apps, runs Rummage's REAL shared
 * engine (observe + scan) over them, and reports which checks fire + any that
 * throw. Validates the checks against messy real-world traffic and FP rate.
 * Not a Caido test: the native-findings API and the active send-path still need
 * a live caido-cli (separate rig).
 *
 *   node vm-traffic-rig.mjs           # uses ./rummage-shared.mjs
 */
import { ALL_CHECKS, defaultEnabled, observe, scan } from "./rummage-shared.mjs";

const TARGETS = [
  ["GET", "http://127.0.0.1:8080/"], // DVWA
  ["GET", "http://127.0.0.1:8080/login.php"],
  ["GET", "http://127.0.0.1:8081/"], // nowasp / Mutillidae
  ["GET", "http://127.0.0.1:8081/index.php?page=user-info.php"],
  ["GET", "http://127.0.0.1:8082/WebGoat/"], // WebGoat
  ["GET", "http://127.0.0.1:5000/"], // VAmPI
  ["GET", "http://127.0.0.1:5000/users/v1"],
  ["GET", "http://127.0.0.1:5000/users/v1/_debug"],
  ["GET", "http://127.0.0.1:5013/"], // DVGA
  ["POST", "http://127.0.0.1:5013/graphql", '{"query":"{ __typename }"}'],
  ["GET", "http://127.0.0.1:8083/simplesaml/"], // SAML IdP
  ["GET", "http://127.0.0.1:8180/"], // SAML SP
];

function toRaw(method, url, status, headers, body, reqBody) {
  const u = new URL(url);
  const resHeaders = {};
  for (const [k, v] of headers.entries()) resHeaders[k] = [v];
  const sc = headers.getSetCookie?.() ?? [];
  if (sc.length > 0) resHeaders["set-cookie"] = sc;
  return {
    method,
    url,
    host: u.hostname,
    port: Number(u.port || (u.protocol === "https:" ? 443 : 80)),
    tls: u.protocol === "https:",
    reqHeaders: { "user-agent": ["rummage-rig"] },
    reqBody: reqBody ?? "",
    status,
    resHeaders,
    resBody: body,
  };
}

const fired = new Map(); // checkId -> count
const firedDefault = new Set();
let thrown = 0;
let ok = 0;

for (const [method, url, reqBody] of TARGETS) {
  let raw;
  try {
    const res = await fetch(url, {
      method,
      redirect: "manual",
      headers: reqBody ? { "content-type": "application/json" } : {},
      body: reqBody,
      signal: AbortSignal.timeout(8000),
    });
    const body = await res.text();
    raw = toRaw(method, url, res.status, res.headers, body, reqBody);
  } catch (e) {
    console.log(`  [skip] ${method} ${url} — ${e.message}`);
    continue;
  }
  ok++;
  let findings;
  try {
    const o = observe(raw);
    findings = scan(o, ALL_CHECKS);
    const def = scan(o, ALL_CHECKS, { enabled: defaultEnabled() });
    for (const f of def) firedDefault.add(f.checkId);
  } catch (e) {
    thrown++;
    console.log(`  [THREW] ${method} ${url} — ${e.stack}`);
    continue;
  }
  const ids = findings.map((f) => f.checkId);
  for (const id of ids) fired.set(id, (fired.get(id) ?? 0) + 1);
  console.log(
    `  ${raw.status} ${method} ${url} (${raw.resBody.length}b) -> ${ids.length} findings`,
  );
}

console.log(`\n=== reached ${ok}/${TARGETS.length} targets, ${thrown} threw ===`);
console.log(
  `distinct checks fired (all tiers): ${fired.size}; default-on (confirmed): ${firedDefault.size}`,
);
const top = [...fired.entries()].sort((a, b) => b[1] - a[1]);
console.log("\nfindings by check:");
for (const [id, n] of top) {
  const tier = ALL_CHECKS.find((c) => c.id === id)?.tier ?? "?";
  const d = firedDefault.has(id) ? "ON " : "   ";
  console.log(`  ${d}[${tier[0]}] ${id} ×${n}`);
}
if (thrown > 0) {
  console.error(`\nFAIL: ${thrown} target(s) threw`);
  process.exit(1);
}
console.log("\nOK: no exceptions over real DVA traffic.");
