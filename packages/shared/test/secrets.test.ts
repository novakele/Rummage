import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { secretsChecks } from "../src/checks/secrets";

function ex(p: Partial<RawExchange>): RawExchange {
  return {
    method: "GET",
    url: "https://shop.test/",
    host: "shop.test",
    port: 443,
    tls: true,
    reqHeaders: {},
    reqBody: "",
    status: 200,
    resHeaders: { "Content-Type": ["application/json"] },
    resBody: "",
    ...p,
  };
}
const ids = (r: RawExchange): string[] =>
  scan(observe(r), secretsChecks).map((f) => f.checkId);

// All values below are FAKE — right shape, obviously bogus. `leak` is the
// sensitive substring that must NEVER appear in a finding's evidence.
const x = (n: number): string => "x".repeat(n);
const h = (n: number): string =>
  "0123456789abcdef".repeat(Math.ceil(n / 16)).slice(0, n);
const U = (n: number): string =>
  "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".repeat(Math.ceil(n / 36)).slice(0, n);
const jwt = `eyJ${x(20)}.eyJ${x(20)}.${"y".repeat(20)}`;
const positives: Array<{ id: string; raw: RawExchange; leak: string }> = [
  {
    id: "secret-aws-access-key-id",
    raw: ex({ resBody: `{"k":"AKIAQ7R4TZ9FJ2M3N6PL"}` }),
    leak: "AKIAQ7R4TZ9FJ2M3N6PL",
  },
  {
    id: "secret-google-api-key",
    raw: ex({ resBody: `{"k":"AIza${x(35)}"}` }),
    leak: `AIza${x(35)}`,
  },
  {
    id: "secret-gcp-oauth-client-secret",
    raw: ex({ resBody: `{"k":"GOCSPX-${x(28)}"}` }),
    leak: `GOCSPX-${x(28)}`,
  },
  {
    id: "secret-gcp-service-account-json",
    raw: ex({
      resBody: `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\\nMIIFAKEKEY\\n"}`,
    }),
    leak: "MIIFAKEKEY",
  },
  {
    id: "secret-github-token",
    raw: ex({ resBody: `{"k":"ghp_${x(36)}"}` }),
    leak: `ghp_${x(36)}`,
  },
  {
    id: "secret-github-fine-grained-pat",
    raw: ex({ resBody: `{"k":"github_pat_${x(82)}"}` }),
    leak: `github_pat_${x(82)}`,
  },
  {
    id: "secret-slack-token",
    raw: ex({ resBody: `{"k":"xoxb-111111111111-xxxxxxxxxxxx"}` }),
    leak: "xoxb-111111111111-xxxxxxxxxxxx",
  },
  {
    id: "secret-slack-webhook",
    raw: ex({
      resBody: `{"u":"https://hooks.slack.com/services/T00000000/B00000000/${"X".repeat(24)}"}`,
    }),
    leak: `https://hooks.slack.com/services/T00000000/B00000000/${"X".repeat(24)}`,
  },
  {
    id: "secret-stripe-secret-key",
    raw: ex({ resBody: `{"k":"sk_live_${x(24)}"}` }),
    leak: `sk_live_${x(24)}`,
  },
  {
    id: "secret-twilio-api-key",
    raw: ex({ resBody: `{"sid":"SK${"0".repeat(32)}"}` }),
    leak: `SK${"0".repeat(32)}`,
  },
  {
    id: "secret-sendgrid-key",
    raw: ex({ resBody: `{"k":"SG.${x(22)}.${"y".repeat(43)}"}` }),
    leak: `SG.${x(22)}.${"y".repeat(43)}`,
  },
  {
    id: "secret-openai-key",
    raw: ex({ resBody: `{"k":"sk-${x(48)}"}` }),
    leak: `sk-${x(48)}`,
  },
  {
    id: "secret-anthropic-key",
    raw: ex({ resBody: `{"k":"sk-ant-${x(40)}"}` }),
    leak: `sk-ant-${x(40)}`,
  },
  {
    id: "secret-npm-token",
    raw: ex({ resBody: `{"k":"npm_${x(36)}"}` }),
    leak: `npm_${x(36)}`,
  },
  {
    id: "secret-pypi-token",
    raw: ex({ resBody: `{"k":"pypi-${x(40)}"}` }),
    leak: `pypi-${x(40)}`,
  },
  {
    id: "secret-private-key",
    raw: ex({
      resBody: `-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBgkqFAKEKEYMATERIAL1234567890abc\n-----END RSA PRIVATE KEY-----`,
    }),
    leak: "MIIEvQIBADANBgkqFAKEKEYMATERIAL1234567890abc",
  },
  {
    id: "secret-db-connection-string",
    raw: ex({
      resBody: `{"db":"postgres://admin:hunter2pass@db.internal:5432/app"}`,
    }),
    leak: "hunter2pass",
  },
  {
    id: "secret-basic-auth-url",
    raw: ex({
      resBody: `{"u":"https://admin:hunter2pass@internal.test/path"}`,
    }),
    leak: "hunter2pass",
  },
  {
    id: "secret-jwt-in-body",
    raw: ex({ resBody: `{"token":"${jwt}"}` }),
    leak: jwt,
  },
  {
    id: "secret-generic-api-key",
    raw: ex({ resBody: `{"api_key":"A1b2C3d4E5f6G7h8"}` }),
    leak: "A1b2C3d4E5f6G7h8",
  },
  {
    id: "secret-hardcoded-password",
    raw: ex({ resBody: `{"password":"S3cr3tP@ss9876"}` }),
    leak: "S3cr3tP@ss9876",
  },
  {
    id: "secret-env-app-key",
    raw: ex({
      resBody: `APP_NAME=shop\nAPP_KEY=base64:${x(40)}\nDB_HOST=localhost`,
    }),
    leak: `base64:${x(40)}`,
  },
  {
    id: "secret-env-secret-line",
    raw: ex({ resBody: `DB_HOST=localhost\nDB_PASSWORD=S3cr3tP@ssw0rd123` }),
    leak: "S3cr3tP@ssw0rd123",
  },
  {
    id: "secret-api-key-in-query",
    raw: ex({ url: "https://shop.test/x?api_key=A1b2C3d4E5f6G7h8X9z0" }),
    leak: "A1b2C3d4E5f6G7h8X9z0",
  },
  {
    id: "secret-gitlab-pat",
    raw: ex({ resBody: `{"k":"glpat-${x(20)}"}` }),
    leak: `glpat-${x(20)}`,
  },
  {
    id: "secret-shopify-token",
    raw: ex({ resBody: `{"k":"shpat_${h(32)}"}` }),
    leak: `shpat_${h(32)}`,
  },
  {
    id: "secret-square-token",
    raw: ex({ resBody: `{"k":"sq0atp-${x(22)}"}` }),
    leak: `sq0atp-${x(22)}`,
  },
  {
    id: "secret-digitalocean-token",
    raw: ex({ resBody: `{"k":"dop_v1_${h(64)}"}` }),
    leak: `dop_v1_${h(64)}`,
  },
  {
    id: "secret-mailchimp-key",
    raw: ex({ resBody: `{"k":"${h(32)}-us5"}` }),
    leak: `${h(32)}-us5`,
  },
  {
    id: "secret-postman-key",
    raw: ex({ resBody: `{"k":"PMAK-${h(24)}-${h(34)}"}` }),
    leak: `PMAK-${h(24)}-${h(34)}`,
  },
  {
    id: "secret-doppler-token",
    raw: ex({ resBody: `{"k":"dp.pt.${x(42)}"}` }),
    leak: `dp.pt.${x(42)}`,
  },
  {
    id: "secret-vault-token",
    raw: ex({ resBody: `{"k":"hvs.${x(30)}"}` }),
    leak: `hvs.${x(30)}`,
  },
  {
    id: "secret-databricks-token",
    raw: ex({ resBody: `{"k":"dapi${h(32)}"}` }),
    leak: `dapi${h(32)}`,
  },
  {
    id: "secret-telegram-bot-token",
    raw: ex({ resBody: `{"k":"123456789:AA${x(33)}"}` }),
    leak: `123456789:AA${x(33)}`,
  },
  {
    id: "secret-newrelic-key",
    raw: ex({ resBody: `{"k":"NRAK-${U(27)}"}` }),
    leak: `NRAK-${U(27)}`,
  },
  {
    id: "secret-dynatrace-token",
    raw: ex({ resBody: `{"k":"dt0c01.${U(24)}.${U(64)}"}` }),
    leak: `dt0c01.${U(24)}.${U(64)}`,
  },
  {
    id: "secret-planetscale-token",
    raw: ex({ resBody: `{"k":"pscale_tkn_${x(32)}"}` }),
    leak: `pscale_tkn_${x(32)}`,
  },
  {
    id: "secret-grafana-token",
    raw: ex({ resBody: `{"k":"glsa_${x(32)}_${h(8)}"}` }),
    leak: `glsa_${x(32)}_${h(8)}`,
  },
  {
    id: "secret-atlassian-token",
    raw: ex({ resBody: `{"k":"ATATT3${x(110)}"}` }),
    leak: `ATATT3${x(110)}`,
  },
  {
    id: "secret-azure-storage-key",
    raw: ex({
      resBody: `{"cs":"DefaultEndpointsProtocol=https;AccountName=examplestore;AccountKey=${x(86)}==;EndpointSuffix=core.windows.net"}`,
    }),
    leak: `${x(86)}==`,
  },
  {
    id: "secret-azure-ad-client-secret",
    raw: ex({ resBody: `{"s":"abc8Q~${x(33)}"}` }),
    leak: `abc8Q~${x(33)}`,
  },
  {
    id: "secret-firebase-config",
    raw: ex({ resBody: `{"appId":"1:123456789012:web:${h(22)}"}` }),
    leak: `1:123456789012:web:${h(22)}`,
  },
];

describe("secrets checks — registry", () => {
  it("every id is unique and `secret-`-prefixed", () => {
    const list = secretsChecks.map((c) => c.id);
    expect(new Set(list).size).toBe(list.length);
    for (const id of list) expect(id.startsWith("secret-")).toBe(true);
  });
  it("covers each positive fixture", () => {
    const covered = new Set(positives.map((p) => p.id));
    for (const c of secretsChecks) expect(covered.has(c.id)).toBe(true);
  });
});

describe("secrets checks — positives", () => {
  for (const p of positives) {
    it(`${p.id} fires on its fake value`, () => {
      expect(ids(p.raw)).toContain(p.id);
    });
  }
});

describe("secrets checks — negatives", () => {
  const benign = ex({
    resBody: `{"name":"Blue Widget","price":9.99,"qty":42,"sku":"WIDGET-001","note":"in stock, ships today"}`,
  });
  it("a benign JSON body fires nothing", () => {
    expect(ids(benign)).toEqual([]);
  });

  it("the documented AWS example access key is allowlisted", () => {
    expect(ids(ex({ resBody: `{"k":"AKIAIOSFODNN7EXAMPLE"}` }))).not.toContain(
      "secret-aws-access-key-id",
    );
  });

  const placeholders = ex({
    resBody: `{"api_key":"YOUR_API_KEY_HERE","password":"changeme","token":"xxxxxxxxxxxx"}`,
  });
  it("placeholder / masked values are gated out", () => {
    const got = ids(placeholders);
    expect(got).not.toContain("secret-generic-api-key");
    expect(got).not.toContain("secret-hardcoded-password");
  });

  it("a short, low-entropy query value does not fire api-key-in-query", () => {
    expect(ids(ex({ url: "https://shop.test/x?api_key=123" }))).not.toContain(
      "secret-api-key-in-query",
    );
  });

  it("a bare base64 blob with no AccountKey label is not an Azure key", () => {
    expect(ids(ex({ resBody: `{"hash":"${x(86)}=="}` }))).not.toContain(
      "secret-azure-storage-key",
    );
  });

  it("a pathological AccountKey tail does not hang (ReDoS guard)", () => {
    const evil = `AccountKey${" ".repeat(25)}${"!".repeat(80)}!`.repeat(10);
    const t0 = Date.now();
    const got = ids(ex({ resBody: evil }));
    expect(Date.now() - t0).toBeLessThan(1000);
    expect(got).not.toContain("secret-azure-storage-key");
  });

  it("a field merely named storageKey… is not an Azure key", () => {
    expect(
      ids(ex({ resBody: `{"storageKeyMaterial":"${x(86)}=="}` })),
    ).not.toContain("secret-azure-storage-key");
  });

  it("an Entra secret in a client_credentials form body is caught", () => {
    expect(
      ids(
        ex({
          reqBody: `grant_type=client_credentials&client_secret=abc8Q~${x(33)}&scope=x`,
        }),
      ),
    ).toContain("secret-azure-ad-client-secret");
  });

  it("the public Azurite emulator key is allowlisted", () => {
    const azurite =
      "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
    expect(
      ids(ex({ resBody: `{"cs":"AccountKey=${azurite}"}` })),
    ).not.toContain("secret-azure-storage-key");
  });

  it("a lone Google API key is not a Firebase config", () => {
    const got = ids(ex({ resBody: `{"apiKey":"AIza${x(35)}"}` }));
    expect(got).toContain("secret-google-api-key");
    expect(got).not.toContain("secret-firebase-config");
  });
});

describe("secrets checks — redaction", () => {
  it("never echoes the matched secret value and never sets `secret`", () => {
    for (const p of positives) {
      const hits = scan(observe(p.raw), secretsChecks).filter(
        (f) => f.checkId === p.id,
      );
      expect(hits.length).toBeGreaterThan(0);
      for (const f of hits) {
        expect(f.evidence ?? "").not.toContain(p.leak);
        expect(f.secret).toBeUndefined();
      }
    }
  });

  it("shows a fixed provider prefix, not the key", () => {
    const f = scan(
      observe(ex({ resBody: `{"k":"AKIAQ7R4TZ9FJ2M3N6PL"}` })),
      secretsChecks,
    )[0]!;
    expect(f.evidence).toContain("AKIA…");
    expect(f.evidence).not.toContain("AKIAQ7R4TZ9FJ2M3N6PL");
  });
});
