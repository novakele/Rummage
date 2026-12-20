/**
 * Live e2e for the INTRUSIVE payload probes + favicon path, on dva-docker.
 *
 * Flow: install+enable Rummage on a throwaway caido-cli (:8060) → open the UI,
 * CLICK the "Active probes" master AND the "Payload probes" consent toggle →
 * proxy a Mutillidae request whose params are LFI/XSS/SQLi-vulnerable → the
 * backend injects payloads and the judges confirm → read back native
 * "Rummage (active)" findings. Also fetches DVWA's real /favicon.ico and runs
 * the shipped faviconHash on its raw bytes to prove the binary→hash step.
 *
 *   ZIP=/home/debian/rummage-rig/plugin_package.zip OUT=~/rummage-rig/out \
 *     CAIDO=http://127.0.0.1:8060 xvfb-run -a node vm-payload-rig.mjs
 */
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import { openCaido, still } from "caido-pictures";
import { faviconHash, FAVICON_HASHES } from "/home/debian/rummage-rig/shared-dist.mjs";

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
  if (r.errors?.length)
    throw new Error(r.errors.map((e) => e.message).join("; "));
  return r.data;
};

/** One request through Caido's proxy (:8060) with extra headers; resolves {code}. */
function proxy(host, port, pth, extra = {}) {
  const lines = [
    `GET http://${host}:${port}${pth} HTTP/1.1`,
    `Host: ${host}:${port}`,
    ...Object.entries(extra).map(([k, v]) => `${k}: ${v}`),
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

async function main() {
  for (let i = 0; i < 40 && !token; i++) {
    token = await guest();
    if (!token) await sleep(1000);
  }
  if (!token) throw new Error("no guest token");

  const d = await gql(
    "mutation($n:String!){createProject(input:{name:$n,temporary:true,compressed:false}){project{id}}}",
    { n: "rummage-payload" },
  );
  const pid = d.createProject.project.id;
  await gql(
    "mutation($i:ID!){selectProject(id:$i){currentProject{project{id}}}}",
    { i: pid },
  );
  console.log("project", pid);

  try {
    await gql(
      "mutation($i:CreateScopeInput!){createScope(input:$i){scope{id} error{__typename}}}",
      { i: { name: "all", allowlist: ["*"], denylist: [] } },
    );
    console.log("scope: allow-* created");
  } catch (e) {
    console.log("scope: skipped (", e.message, ")");
  }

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

  // --- Drive the UI: click the Active master AND the Payload consent toggle.
  const { page, go } = await openCaido();
  await go("/rummage");
  await page.waitForTimeout(2500);
  const master = page.locator("#active-master");
  await master.waitFor({ state: "visible", timeout: 15000 });
  await master.scrollIntoViewIfNeeded().catch(() => {});
  if (!(await master.isChecked())) await master.click();
  await page.waitForTimeout(800);
  const consent = page.locator("#payload-consent");
  await consent.scrollIntoViewIfNeeded().catch(() => {});
  if (!(await consent.isChecked())) await consent.click();
  await page.waitForTimeout(1500); // setActiveEnabled RPC round-trip
  console.log(
    "toggles — active:",
    await master.isChecked(),
    "payload:",
    await consent.isChecked(),
  );
  await still(page, path.join(OUT, "payload-toggles.webp"));

  // --- Mutillidae user-info.php: page= is LFI, username reflects verbatim and
  // is SQLi-vulnerable. One request → traversal + XSS + SQLi probes all apply.
  const muti =
    "/index.php?page=user-info.php&username=test&password=test&user-info-php-submit-button=View+Account+Details";
  const r1 = await proxy("localhost", 8081, muti);
  console.log(`proxied ${r1.code} GET Mutillidae ${muti.slice(0, 40)}…`);

  // --- DVWA serves a real favicon → exercises the favicon fetch path.
  const r2 = await proxy("localhost", 8080, "/");
  console.log(`proxied ${r2.code} GET DVWA /`);

  await sleep(35000); // interceptor → probe sends → findings.create

  const { findings } = await gql(
    "{ findings(first:500){ edges{ node{ title reporter host path } } } }",
  );
  const nodes = findings.edges.map((e) => e.node);
  const active = nodes.filter((n) => n.reporter === "Rummage (active)");
  console.log(`\n=== ${nodes.length} findings total; active: ${active.length} ===`);
  for (const n of active) console.log("  •", n.title, "→", n.host + n.path);

  await go("/findings");
  await page.waitForTimeout(2500);
  await still(page, path.join(OUT, "payload-findings.webp"));
  await page.context().close();

  // --- Prove the favicon binary→hash step on DVWA's real favicon bytes.
  const fav = await fetch("http://localhost:8080/favicon.ico");
  const bytes = Array.from(new Uint8Array(await fav.arrayBuffer()));
  const h = faviconHash(bytes);
  console.log(
    `\nfavicon: DVWA /favicon.ico ${fav.status}, ${bytes.length} bytes → hash ${h}, inDB: ${FAVICON_HASHES[String(h)] ?? "no (true-negative)"}`,
  );

  const want = ["traversal", "XSS", "SQL"];
  const got = want.filter((w) => active.some((n) => n.title.includes(w)));
  console.log(`\npayload confirmations: ${got.join(", ") || "NONE"}`);
  if (got.length < 3) {
    console.error("RESULT: expected traversal+XSS+SQLi confirmations, missing some.");
    process.exit(2);
  }
  console.log("\nOK: payload probes fired end-to-end; favicon fetch+hash ran.");
}
main().catch((e) => {
  console.error("PAYLOAD RIG ERROR:", e.message);
  process.exit(1);
});
