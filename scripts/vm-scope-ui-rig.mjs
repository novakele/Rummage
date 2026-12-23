/**
 * Validate that "Rescan history" filters by the scope CHOSEN IN THE DROPDOWN,
 * not Caido's default scope (runs ON dva-docker, in ~/ts-pics so caido-pictures
 * + chromium are available).
 *
 * Discriminator: two scopes (A allows host-a.test, B allows host-b.test) and
 * stored traffic on BOTH hosts. Select A in the dropdown + rescan → findings on
 * host-a.test ONLY; select B + rescan → host-b.test ONLY. A build that ignored
 * the dropdown (old behaviour: default scope) would return the SAME host set
 * for both selections, which this rig fails on.
 *
 * host-a.test / host-b.test must resolve to 127.0.0.1 (the run script adds them
 * to /etc/hosts) and this rig serves both from one local server on :18080.
 *
 *   ZIP=/home/debian/rummage-rig/plugin_package.zip OUT=~/rummage-rig/out \
 *     CAIDO=http://127.0.0.1:8060 xvfb-run -a node vm-scope-ui-rig.mjs
 */
import net from "node:net";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { openCaido, still } from "caido-pictures";

const CAIDO = process.env.CAIDO ?? "http://127.0.0.1:8060";
const ZIP = process.env.ZIP ?? "/home/debian/rummage-rig/plugin_package.zip";
const OUT = path.resolve(process.env.OUT ?? "out");
const SRV_PORT = 18080;
const HOST_A = "host-a.test";
const HOST_B = "host-b.test";
fs.mkdirSync(OUT, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let token;

const raw = async (query, variables, auth) => {
  const headers = { "content-type": "application/json" };
  if (auth) headers.authorization = `Bearer ${auth}`;
  return (
    await fetch(`${CAIDO}/graphql`, {
      method: "POST",
      headers,
      body: JSON.stringify({ query, variables }),
    })
  ).json();
};
const guest = async () => {
  const j = await raw("mutation{loginAsGuest{token{accessToken}}}", {});
  return j.data?.loginAsGuest?.token?.accessToken;
};
const gql = async (query, variables = {}) => {
  token ??= await guest();
  const r = await raw(query, variables, token);
  if (r.errors?.length)
    throw new Error(r.errors.map((e) => e.message).join("; "));
  return r.data;
};

/** A response that trips several default-detectable passive checks. */
function startServer() {
  const srv = http.createServer((req, res) => {
    res.writeHead(200, {
      "Content-Type": "text/html",
      Server: "Apache/2.4.7",
      "X-Powered-By": "PHP/5.4.0",
    });
    res.end("<html><body>rummage scope rig</body></html>");
  });
  return new Promise((resolve) =>
    srv.listen(SRV_PORT, "127.0.0.1", () => resolve(srv)),
  );
}

/** One request through Caido's proxy to host:18080; resolves {code}. */
function proxy(host, pth) {
  const lines = [
    `GET http://${host}:${SRV_PORT}${pth} HTTP/1.1`,
    `Host: ${host}:${SRV_PORT}`,
    "Connection: close",
  ];
  return new Promise((resolve, reject) => {
    const s = net.connect(8060, "127.0.0.1", () =>
      s.write(`${lines.join("\r\n")}\r\n\r\n`),
    );
    s.setTimeout(60000, () => {
      s.destroy();
      reject(new Error("timeout"));
    });
    let buf = Buffer.alloc(0);
    s.on("data", (c) => (buf = Buffer.concat([buf, c])));
    s.on("end", () => resolve({ code: Number(buf.toString().split(" ")[1]) }));
    s.on("error", reject);
  });
}

const readFindings = async () => {
  const { findings } = await gql(
    "{ findings(first:500){ edges{ node{ id title reporter host path } } } }",
  );
  return findings.edges.map((e) => e.node);
};
const clearFindings = async () => {
  const ids = (await readFindings()).map((n) => n.id);
  if (ids.length)
    await gql(
      "mutation($i:DeleteFindingsInput){deleteFindings(input:$i){deletedIds}}",
      { i: { ids } },
    );
};
const rummageHosts = (nodes) =>
  [...new Set(nodes.filter((n) => n.reporter.startsWith("Rummage")).map((n) => n.host))].sort();

async function main() {
  const srv = await startServer();
  console.log(`local server on 127.0.0.1:${SRV_PORT}`);

  for (let i = 0; i < 40 && !token; i++) {
    token = await guest();
    if (!token) await sleep(1000);
  }
  if (!token) throw new Error("no guest token (guest login disabled)");

  const d = await gql(
    "mutation($n:String!){createProject(input:{name:$n,temporary:true,compressed:false}){project{id}}}",
    { n: "rummage-scope" },
  );
  const pid = d.createProject.project.id;
  await gql(
    "mutation($i:ID!){selectProject(id:$i){currentProject{project{id}}}}",
    { i: pid },
  );
  console.log("project", pid);

  const mkScope = async (name, allow) => {
    const r = await gql(
      "mutation($i:CreateScopeInput!){createScope(input:$i){scope{id name} error{__typename}}}",
      { i: { name, allowlist: allow, denylist: [] } },
    );
    const s = r.createScope.scope;
    if (!s) throw new Error(`createScope ${name}: ${JSON.stringify(r.createScope.error)}`);
    return s;
  };
  const scopeA = await mkScope("scope-a", [HOST_A]);
  const scopeB = await mkScope("scope-b", [HOST_B]);
  console.log("scope A", scopeA.id, scopeA.name, "/ scope B", scopeB.id, scopeB.name);

  const form = new FormData();
  form.append(
    "operations",
    JSON.stringify({
      query:
        "mutation($i:InstallPluginPackageInput!){installPluginPackage(input:$i){package{id version} error{__typename}}}",
      variables: { i: { source: { file: null }, force: true } },
    }),
  );
  form.append("map", JSON.stringify({ 0: ["variables.i.source.file"] }));
  form.append("0", new Blob([fs.readFileSync(ZIP)]), "plugin.zip");
  const ir = await (
    await fetch(`${CAIDO}/graphql`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
      body: form,
    })
  ).json();
  if (!ir.data?.installPluginPackage?.package)
    throw new Error("install failed: " + JSON.stringify(ir).slice(0, 400));
  console.log("installed Rummage", ir.data.installPluginPackage.package.version);

  const { pluginPackages } = await gql(
    "{ pluginPackages { manifestId plugins { __typename id enabled } } }",
  );
  const pkg = pluginPackages.find((p) => p.manifestId === "rummage");
  for (const pl of pkg.plugins)
    if (!pl.enabled)
      await gql(
        "mutation($id:ID!){togglePlugin(id:$id,enabled:true){plugin{id enabled}}}",
        { id: pl.id },
      );
  console.log("plugins enabled");
  await sleep(2500);

  // Seed history on BOTH hosts (live passive loop will also fire; cleared later).
  for (const h of [HOST_A, HOST_B]) {
    const { code } = await proxy(h, "/");
    console.log(`  proxied ${code} GET http://${h}:${SRV_PORT}/`);
  }
  await sleep(3000);

  // Drive the real UI.
  const { page, go } = await openCaido();
  await go("/rummage");
  await page.waitForTimeout(2500);

  // Enable every check so the seeded response reliably yields findings.
  await page.locator('[data-testid="preset-all"]').click();
  await page.waitForTimeout(1500);

  const select = page.locator('[data-testid="rescan-scope"]');
  await select.waitFor({ state: "visible", timeout: 15000 });
  const optionCount = await select.locator("option").count();
  console.log("dropdown options:", optionCount);

  const resultText = () =>
    page.locator('[data-testid="scan-result"]').innerText().catch(() => "");
  const rescanWith = async (scope, label) => {
    await clearFindings(); // isolate THIS rescan's output from live-loop findings
    await select.selectOption(scope.id);
    await page.waitForTimeout(300);
    await page.locator('[data-testid="rescan"]').click();
    // Wait for the result line to report completion.
    await page
      .locator('[data-testid="scan-result"]')
      .filter({ hasText: /Scanned \d+/ })
      .waitFor({ timeout: 60000 });
    await page.waitForTimeout(2500); // findings.create settle
    const hosts = rummageHosts(await readFindings());
    console.log(`rescan[${label}] scope=${scope.name} → hosts=${JSON.stringify(hosts)} | "${await resultText()}"`);
    await still(page, path.join(OUT, `scope-${label}.webp`));
    return hosts;
  };

  const hostsA = await rescanWith(scopeA, "a");
  const hostsB = await rescanWith(scopeB, "b");

  // --- Robustness: select B, delete it in Caido, then rescan. The click-time
  // refresh must drop the now-dead id to the default and scan without error.
  await select.selectOption(scopeB.id);
  await gql("mutation($i:ID!){deleteScope(id:$i){deletedId}}", { i: scopeB.id });
  await clearFindings();
  await page.locator('[data-testid="rescan"]').click();
  let deletedOk = true;
  try {
    await page
      .locator('[data-testid="scan-result"]')
      .filter({ hasText: /Scanned \d+/ })
      .waitFor({ timeout: 60000 });
  } catch {
    deletedOk = false;
  }
  const deletedMsg = await resultText();
  const deletedValue = await select.inputValue();
  console.log(`deleted-scope rescan → value=${JSON.stringify(deletedValue)} | "${deletedMsg}" | ${deletedOk ? "completed" : "FAILED/HUNG"}`);
  await still(page, path.join(OUT, "scope-deleted.webp"));

  await page.context().close();
  srv.close();

  // --- Verdict ---------------------------------------------------------------
  const onlyA = hostsA.length === 1 && hostsA[0] === HOST_A;
  const onlyB = hostsB.length === 1 && hostsB[0] === HOST_B;
  console.log(`\nscope A → ${JSON.stringify(hostsA)} (want ["${HOST_A}"]) ${onlyA ? "OK" : "FAIL"}`);
  console.log(`scope B → ${JSON.stringify(hostsB)} (want ["${HOST_B}"]) ${onlyB ? "OK" : "FAIL"}`);
  // Graceful = the rescan completed (no crash/hang, not the "failed" message)
  // even though the selected scope was deleted out from under it.
  const deletedGraceful = deletedOk && /Scanned \d+/.test(deletedMsg);
  console.log(`deleted-scope → graceful ${deletedGraceful ? "OK" : "FAIL"} (value reset to "${deletedValue}")`);
  if (!onlyA || !onlyB || !deletedGraceful) {
    if (!onlyA || !onlyB)
      console.error(
        "\nFAIL: rescan did not honour the dropdown scope (a build that used the " +
          "default scope would return the same hosts for both selections).",
      );
    if (!deletedGraceful)
      console.error("\nFAIL: rescan did not recover from a deleted selected scope.");
    process.exit(1);
  }
  console.log("\nOK: dropdown scope → scanHistory(scopeId) → inScope filtered history per the chosen scope; deleted-scope recovery clean.");
}
main().catch((e) => {
  console.error("SCOPE-UI RIG ERROR:", e.message);
  process.exit(1);
});
