import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { filesDefaultsChecks } from "../src/checks/filesdefaults";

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
    resHeaders: {},
    resBody: "",
    ...p,
  };
}

const ids = (r: RawExchange): string[] =>
  scan(observe(r), filesDefaultsChecks).map((f) => f.checkId);

/** One exposed response per check: a real URL + the confirming body signature. */
const cases: Array<{
  id: string;
  url: string;
  body: string;
  headers?: Record<string, string[]>;
}> = [
  {
    id: "file-git-exposed",
    url: "https://shop.test/.git/config",
    body: "[core]\n\trepositoryformatversion = 0\n",
  },
  {
    id: "file-vcs-exposed",
    url: "https://shop.test/.hg/requires",
    body: "revlogv1\ndotencode\nfncache\nstore\n",
  },
  {
    id: "file-env-exposed",
    url: "https://shop.test/.env",
    body: "APP_KEY=base64:abcdef\nDB_PASSWORD=s3cret\n",
  },
  {
    id: "file-ds-store",
    url: "https://shop.test/.DS_Store",
    body: "\u0000\u0000\u0000\u0001Bud1\u0000",
  },
  {
    id: "file-backup-source",
    url: "https://shop.test/config.php.bak",
    body: "<?php $password = 'root'; ?>",
  },
  {
    id: "file-source-map",
    url: "https://shop.test/static/app.js.map",
    body: '{"version":3,"sources":["app.js"],"mappings":"AAAA"}',
  },
  {
    id: "file-config-exposed",
    url: "https://shop.test/web.config",
    body: "<configuration><appSettings/></configuration>",
  },
  {
    id: "file-cicd-metadata",
    url: "https://shop.test/.gitlab-ci.yml",
    body: "stages:\n  - build\n  - test\n",
  },
  {
    id: "file-dependency-manifest",
    url: "https://shop.test/package.json",
    body: '{"name":"shop","dependencies":{"left-pad":"1.0.0"}}',
  },
  {
    id: "file-log-exposed",
    url: "https://shop.test/storage/logs/laravel.log",
    body: "[2024-01-02 10:00:00] production.ERROR: boom\nStack trace:\n#0 /app\n",
  },
  {
    id: "file-db-dump",
    url: "https://shop.test/backup.sql",
    body: "-- MySQL dump 10.13\nCREATE TABLE users (id int);\n",
  },
  {
    id: "file-cloud-credentials",
    url: "https://shop.test/.aws/credentials",
    body: "[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = x\n",
  },
  {
    id: "file-core-dump",
    url: "https://shop.test/heapdump",
    body: "JAVA PROFILE 1.0.2\n\u0000\u0000",
  },
  {
    id: "file-phpinfo",
    url: "https://shop.test/phpinfo.php",
    body: "<html><head><title>phpinfo()</title></head><body>PHP Version 8.1</body></html>",
  },
  {
    id: "file-server-status",
    url: "https://shop.test/server-status",
    body: "<h1>Apache Server Status for shop.test</h1>",
  },
  {
    id: "file-actuator",
    url: "https://shop.test/actuator/health",
    body: '{"status":"UP","components":{"db":{"status":"UP"}}}',
  },
  {
    id: "file-swagger",
    url: "https://shop.test/v2/api-docs",
    body: '{"swagger":"2.0","paths":{}}',
  },
  {
    id: "file-well-known-leak",
    url: "https://shop.test/.well-known/openid-configuration",
    body: '{"issuer":"https://10.0.0.5/auth","jwks_uri":"https://10.0.0.5/jwks"}',
  },
  {
    id: "file-robots-sensitive",
    url: "https://shop.test/robots.txt",
    body: "User-agent: *\nDisallow: /admin\nDisallow: /backup\n",
  },
  {
    id: "file-editor-artifacts",
    url: "https://shop.test/.idea/workspace.xml",
    body: '<project version="4"><component name="ChangeListManager"/></project>',
  },
  {
    id: "file-web-inf",
    url: "https://shop.test/WEB-INF/web.xml",
    body: "<web-app><servlet><servlet-name>x</servlet-name></servlet></web-app>",
  },
  {
    id: "default-server-welcome",
    url: "https://shop.test/",
    body: "<html><title>Welcome to nginx!</title></html>",
  },
  {
    id: "default-sample-apps",
    url: "https://shop.test/examples/",
    body: "<h1>Apache Tomcat Examples</h1>",
  },
  {
    id: "default-install-wizard",
    url: "https://shop.test/wp-admin/install.php",
    body: "<h1>WordPress &rsaquo; Installation</h1>",
  },
  {
    id: "default-admin-panel",
    url: "https://shop.test/grafana/login",
    body: "<html><title>Grafana</title></html>",
  },
  {
    id: "default-test-debug",
    url: "https://shop.test/_profiler/abc123",
    body: "<title>Symfony Profiler</title>",
  },
  {
    id: "file-bucket-listing",
    url: "https://shop.test/",
    body: '<?xml version="1.0"?><ListBucketResult><Name>b</Name></ListBucketResult>',
  },
  {
    id: "file-prometheus-metrics",
    url: "https://shop.test/metrics",
    body: "# HELP http_requests_total Total\n# TYPE http_requests_total counter\nhttp_requests_total 5\n",
  },
  {
    id: "file-infra-service",
    url: "https://shop.test/",
    body: '{"name":"node-1","tagline":"You Know, for Search"}',
  },
];

describe("filesDefaultsChecks", () => {
  for (const c of cases) {
    it(`fires ${c.id} on an exposed response but not on a 404`, () => {
      const positive = ids(
        ex({ url: c.url, resBody: c.body, resHeaders: c.headers ?? {} }),
      );
      expect(positive).toContain(c.id);

      const notFound = ids(
        ex({
          url: c.url,
          status: 404,
          resBody: c.body,
          resHeaders: c.headers ?? {},
        }),
      );
      expect(notFound).not.toContain(c.id);
    });
  }

  it("dedupes on the path and keeps evidence short", () => {
    const findings = scan(
      observe(
        ex({ url: "https://shop.test/.git/config", resBody: "[core]\n" }),
      ),
      filesDefaultsChecks,
    );
    const git = findings.find((f) => f.checkId === "file-git-exposed")!;
    expect(git.dedupe).toBe("/.git/config");
    expect(git.evidence).toBe("Exposed /.git/config (contains [core])");
    expect(git.cwe[0]!).toBe("CWE-527");
  });

  it("does not fire file-git-exposed on an HTML not-found body at the path", () => {
    const got = ids(
      ex({
        url: "https://shop.test/.git/config",
        status: 404,
        resHeaders: { "Content-Type": ["text/html"] },
        resBody: "<html><body>404 Not Found</body></html>",
      }),
    );
    expect(got).not.toContain("file-git-exposed");
  });
});
