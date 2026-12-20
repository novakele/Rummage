/**
 * Validate the OPT-IN active send path THROUGH THE REAL UI TOGGLE (runs ON
 * dva-docker, in ~/ts-pics so caido-pictures + chromium are available).
 *
 * Flow: install+enable Rummage on a throwaway caido-cli (:8060) → open the UI
 * and CLICK the "Active probes" master toggle (not a scripted RPC) → proxy one
 * DVA request carrying Cookie+Origin so the missing-authorization and CORS
 * probes apply → read back the native "Rummage (active)" findings. The toggle
 * sets module-global activeMaster in the backend, so it governs all traffic.
 *
 *   ZIP=/home/debian/rummage-rig/plugin_package.zip OUT=~/rummage-rig/out \
 *     CAIDO=http://127.0.0.1:8060 xvfb-run -a node vm-active-ui-rig.mjs
 */
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import { openCaido, still } from "caido-pictures";

const CAIDO = process.env.CAIDO ?? "http://127.0.0.1:8060";
const ZIP = process.env.ZIP ?? "/home/debian/rummage-rig/plugin_package.zip";
const OUT = path.resolve(process.env.OUT ?? "out");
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
  if (r.errors?.length) throw new Error(r.errors.map((e) => e.message).join("; "));
  return r.data;
};

/** One request through Caido's proxy with extra headers; resolves {code}. */
function proxy(host, port, pth, extra = {}) {
  const lines = [
    `GET http://${host}:${port}${pth} HTTP/1.1`,
    `Host: ${host}:${port}`,
    ...Object.entries(extra).map(([k, v]) => `${k}: ${v}`),
    "Connection: close",
  ];
  return new Promise((resolve, reject) => {
    const s = net.connect(8060, "127.0.0.1", () => s.write(`${lines.join("\r\n")}\r\n\r\n`));
    s.setTimeout(60000, () => { s.destroy(); reject(new Error("timeout")); });
    let buf = Buffer.alloc(0);
    s.on("data", (c) => (buf = Buffer.concat([buf, c])));
    s.on("end", () => resolve({ code: Number(buf.toString().split(" ")[1]) }));
    s.on("error", reject);
  });
}

async function main() {
  for (let i = 0; i < 40 && !token; i++) { token = await guest(); if (!token) await sleep(1000); }
  if (!token) throw new Error("no guest token (guest login disabled on this data dir)");

  const d = await gql(
    "mutation($n:String!){createProject(input:{name:$n,temporary:true,compressed:false}){project{id}}}",
    { n: "rummage-active" },
  );
  const pid = d.createProject.project.id;
  await gql("mutation($i:ID!){selectProject(id:$i){currentProject{project{id}}}}", { i: pid });
  console.log("project", pid);

  // Open scope so the active probe's send is never dropped by the scope gate.
  // (If scope rules exist, inScope() enforces them; with an allow-* rule the
  // DVA hosts are always in scope.) Best-effort: a schema mismatch is non-fatal.
  try {
    await gql(
      "mutation($i:CreateScopeInput!){createScope(input:$i){scope{id} error{__typename}}}",
      { i: { name: "all", allowlist: ["*"], denylist: [] } },
    );
    console.log("scope: allow-* created");
  } catch (e) { console.log("scope: skipped (", e.message, ")"); }

  const form = new FormData();
  form.append("operations", JSON.stringify({
    query: "mutation($i:InstallPluginPackageInput!){installPluginPackage(input:$i){package{id version} error{__typename}}}",
    variables: { i: { source: { file: null }, force: true } },
  }));
  form.append("map", JSON.stringify({ 0: ["variables.i.source.file"] }));
  form.append("0", new Blob([fs.readFileSync(ZIP)]), "plugin.zip");
  const ir = await (await fetch(`${CAIDO}/graphql`, {
    method: "POST", headers: { authorization: `Bearer ${token}` }, body: form,
  })).json();
  if (!ir.data?.installPluginPackage?.package)
    throw new Error("install failed: " + JSON.stringify(ir).slice(0, 400));
  console.log("installed Rummage", ir.data.installPluginPackage.package.version);

  const { pluginPackages } = await gql("{ pluginPackages { manifestId plugins { __typename id enabled } } }");
  const pkg = pluginPackages.find((p) => p.manifestId === "rummage");
  for (const pl of pkg.plugins)
    if (!pl.enabled)
      await gql("mutation($id:ID!){togglePlugin(id:$id,enabled:true){plugin{id enabled}}}", { id: pl.id });
  console.log("plugins enabled:", pkg.plugins.map((p) => p.__typename).join(", "));
  await sleep(2500);

  // --- Drive the UI: open Rummage and CLICK the Active master toggle myself.
  const { page, go } = await openCaido();
  await go("/rummage");
  await page.waitForTimeout(2500);
  const master = page.locator("#active-master");
  await master.waitFor({ state: "visible", timeout: 15000 });
  await master.scrollIntoViewIfNeeded().catch(() => {});
  await still(page, path.join(OUT, "active-before.webp"));
  console.log("master toggle checked before click:", await master.isChecked());
  await master.click();
  await page.waitForTimeout(1500); // let the setActiveEnabled RPC round-trip
  console.log("master toggle checked after click: ", await master.isChecked());
  await still(page, path.join(OUT, "active-after.webp"));

  // --- Now exercise the send path. One GET with Cookie (missing-auth) + Origin
  // (CORS) against DVA's unauth debug endpoint; the backend should re-send.
  const target = ["localhost", 5000, "/users/v1/_debug"];
  const { code } = await proxy(target[0], target[1], target[2], {
    Cookie: "session=rummage-active-test",
    Origin: "http://rummage-trigger.test",
  });
  console.log(`proxied ${code} GET ${target[0]}:${target[1]}${target[2]} (cookie+origin)`);
  await sleep(5000); // onInterceptResponse → probe send → findings.create

  const { findings } = await gql("{ findings(first:500){ edges{ node{ title reporter host path } } } }");
  const nodes = findings.edges.map((e) => e.node);
  const active = nodes.filter((n) => n.reporter === "Rummage (active)");
  const byReporter = {};
  for (const n of nodes) byReporter[n.reporter] = (byReporter[n.reporter] ?? 0) + 1;
  console.log(`\n=== ${nodes.length} findings; by reporter: ${JSON.stringify(byReporter)} ===`);
  console.log(`Active findings: ${active.length}`);
  for (const n of active) console.log("  •", n.title, "→", n.host + n.path);

  // Screenshot the Findings panel (shows the active finding landed natively).
  await go("/findings");
  await page.waitForTimeout(2500);
  await still(page, path.join(OUT, "active-findings.webp"));
  await page.context().close();

  if (active.length === 0) {
    console.error("\nRESULT: toggle fired, but NO active finding (send dropped or not confirmed).");
    process.exit(2);
  }
  console.log("\nOK: UI toggle → backend sent probe(s) → native active finding created.");
}
main().catch((e) => { console.error("ACTIVE-UI RIG ERROR:", e.message); process.exit(1); });
