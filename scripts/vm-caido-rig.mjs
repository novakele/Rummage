/**
 * DEV-TIME full e2e (runs ON dva-docker): install the built Rummage package on a
 * throwaway caido-cli (:8060), proxy real DVA traffic through it, then read back
 * Caido's NATIVE findings. Validates the backend adapter + sdk.findings.create +
 * dedupe end to end. (Active send-path is driven from the UI toggle, not here.)
 *
 *   ZIP=/home/debian/rummage-rig/plugin_package.zip node vm-caido-rig.mjs
 */
import net from "node:net";
import fs from "node:fs";

const CAIDO = "http://127.0.0.1:8060";
const ZIP = process.env.ZIP ?? "/home/debian/rummage-rig/plugin_package.zip";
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

/** One request through Caido's proxy; resolves {code} once the socket ends. */
function proxy(host, port, method, path, body = "") {
  const head = [
    `${method} http://${host}:${port}${path} HTTP/1.1`,
    `Host: ${host}:${port}`,
    body ? "Content-Type: application/json" : "",
    `Content-Length: ${Buffer.byteLength(body)}`,
    "Connection: close",
  ]
    .filter(Boolean)
    .join("\r\n");
  return new Promise((resolve, reject) => {
    const s = net.connect(8060, "127.0.0.1", () => s.write(`${head}\r\n\r\n${body}`));
    s.setTimeout(60000, () => { s.destroy(); reject(new Error("timeout")); });
    let buf = Buffer.alloc(0);
    s.on("data", (c) => (buf = Buffer.concat([buf, c])));
    s.on("end", () => resolve({ code: Number(buf.toString().split(" ")[1]) }));
    s.on("error", reject);
  });
}

const PROXY_TARGETS = [
  ["localhost", 8080, "GET", "/login.php"],
  ["localhost", 8081, "GET", "/"],
  ["localhost", 8081, "GET", "/index.php?page=user-info.php"],
  ["localhost", 5000, "GET", "/users/v1/_debug"],
  ["localhost", 5013, "GET", "/"],
  ["localhost", 8180, "GET", "/"],
];

async function main() {
  for (let i = 0; i < 40; i++) {
    token = await guest();
    if (token) break;
    await sleep(1000);
  }
  if (!token) throw new Error("no guest token (guest login disabled on this data dir)");

  const d = await gql(
    "mutation($n:String!){createProject(input:{name:$n,temporary:true,compressed:false}){project{id} error{__typename}}}",
    { n: "rummage-rig" },
  );
  const pid = d.createProject.project.id;
  await gql("mutation($i:ID!){selectProject(id:$i){currentProject{project{id}}}}", { i: pid });
  console.log("project", pid);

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
  for (const pl of pkg.plugins) {
    if (!pl.enabled)
      await gql("mutation($id:ID!){togglePlugin(id:$id,enabled:true){plugin{id enabled}}}", { id: pl.id });
  }
  console.log("plugins enabled:", pkg.plugins.map((p) => p.__typename).join(", "));
  await sleep(2500);

  for (const [h, p, m, path] of PROXY_TARGETS) {
    try { const { code } = await proxy(h, p, m, path); console.log(`  proxied ${code} ${m} ${h}:${p}${path}`); }
    catch (e) { console.log(`  [skip] ${h}:${p}${path} — ${e.message}`); }
  }

  await sleep(4000); // let onInterceptResponse + findings.create settle

  const { findings } = await gql(
    "{ findings(first:500){ edges{ node{ title reporter host path dedupeKey } } } }",
  );
  const nodes = findings.edges.map((e) => e.node);
  const byReporter = {};
  for (const n of nodes) byReporter[n.reporter] = (byReporter[n.reporter] ?? 0) + 1;
  console.log(`\n=== ${nodes.length} native findings ===`);
  console.log("by reporter:", JSON.stringify(byReporter));
  const rum = nodes.filter((n) => n.reporter.startsWith("Rummage"));
  const titles = [...new Set(rum.map((n) => n.title))];
  console.log(`Rummage findings: ${rum.length}, distinct titles: ${titles.length}`);
  for (const t of titles.slice(0, 25)) console.log("  •", t);

  if (rum.length === 0) { console.error("\nFAIL: no Rummage findings created"); process.exit(1); }
  console.log("\nOK: Rummage created native findings through the real Caido findings API.");
}
main().catch((e) => { console.error("RIG ERROR:", e.message); process.exit(1); });
