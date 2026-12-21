/**
 * §14 Exposed files & paths, §15 Default content & management interfaces, and the
 * §24b exposed-infra/data-service family. Passive semantics: these fire only when
 * the proxy ALREADY OBSERVED a response for a sensitive path (Rummage sends no
 * probes — that is the separate active tier). So every check needs *both* a path
 * (or body-marker) gate AND a "this response is real" signal: a served 2xx/206, or
 * a 403 that still returned a body, PLUS a confirming body signature — never a 404.
 * That keeps false-positives low: a `/.git/config` 404 page is not an exposure.
 *
 * Style copied from headers.ts, with a `fileCheck` factory because ~30 rows share
 * the same shape (gate → served → body signature → emit, dedupe = the path).
 */
import { type CheckMeta, defineCheck } from "../define";
import { RFC1918_RE } from "../helpers";
import type { Check, Confidence, Observed } from "../types";

const DEFAULT_OWASP = "A05:2021 Security Misconfiguration";

/** A real, non-error response: a served 2xx, a 206 range, or a 403 that still
 * returned a body. A 404 (or any empty body) is never "served" → never fires. */
const served = (o: Observed): boolean =>
  o.resBody !== "" &&
  (o.status === 206 || o.status === 403 || (o.status >= 200 && o.status < 300));

/**
 * One exposed-file / default-content check. `confirm` returns the short evidence
 * line when the body signature matches (and so doubles as the "this is really the
 * thing, not a 404 page" signal), or undefined. `when` is a cheap path gate.
 */
function fileCheck(
  meta: CheckMeta,
  confirm: (o: Observed) => string | undefined,
  opts: { when?: (o: Observed) => boolean; confidence?: Confidence } = {},
): Check {
  return defineCheck(
    { ...meta, owasp: meta.owasp ?? DEFAULT_OWASP },
    {
      when: opts.when,
      run: ({ o, emit }) => {
        if (!served(o)) return;
        const evidence = confirm(o);
        if (evidence !== undefined)
          emit({
            dedupe: o.path,
            confidence: opts.confidence ?? "high",
            // Name the exposed path — the per-instance value for every file check.
            title: `${meta.title} at ${o.path}`,
            evidence,
          });
      },
    },
  );
}

export const filesDefaultsChecks: Check[] = [
  // ---------------------------------------------------------------- §14 files
  fileCheck(
    {
      id: "file-git-exposed",
      title: "Exposed .git repository",
      tier: "confirmed",
      cwe: ["CWE-527"],
    },
    (o) => {
      const b = o.resBody;
      if (/\/\.git\/config$/.test(o.path) && /\[core\]/.test(b))
        return `Exposed ${o.path} (contains [core])`;
      if (/\/\.git\/HEAD$/.test(o.path) && /(^|\n)ref:\s+refs\//.test(b))
        return `Exposed ${o.path} (ref: pointer)`;
      if (/\/\.git\/index$/.test(o.path) && /^DIRC/.test(b))
        return `Exposed ${o.path} (DIRC index)`;
      return undefined;
    },
    { when: (o) => /\/\.git\//.test(o.path) },
  ),
  fileCheck(
    {
      id: "file-vcs-exposed",
      title: "Exposed version-control metadata (.svn/.hg/.bzr)",
      tier: "confirmed",
      cwe: ["CWE-527"],
    },
    (o) => {
      const b = o.resBody;
      if (/\/\.svn\//.test(o.path) && /SQLite format 3/.test(b))
        return `Exposed ${o.path} (SVN wc.db store)`;
      if (/\/\.svn\/entries$/.test(o.path) && /(^|\n)(dir|file)\r?\n/.test(b))
        return `Exposed ${o.path} (SVN entries)`;
      if (
        /\/\.hg\//.test(o.path) &&
        /\b(revlogv1|dotencode|fncache|generaldelta|store)\b/.test(b)
      )
        return `Exposed ${o.path} (Mercurial metadata)`;
      if (/\/\.bzr\//.test(o.path) && /Bazaar/.test(b))
        return `Exposed ${o.path} (Bazaar metadata)`;
      return undefined;
    },
    { when: (o) => /\/\.(svn|hg|bzr)\//.test(o.path) },
  ),
  fileCheck(
    {
      id: "file-env-exposed",
      title: "Exposed .env file",
      tier: "confirmed",
      cwe: ["CWE-538"],
    },
    (o) =>
      /(^|\n)\s*(APP_KEY|APP_ENV|DB_(HOST|PASSWORD|USERNAME|DATABASE)|SECRET|AWS_[A-Z_]+|[A-Z][A-Z0-9_]{2,})\s*=/.test(
        o.resBody,
      )
        ? `Exposed ${o.path} (KEY=VALUE pairs)`
        : undefined,
    { when: (o) => /(^|\/)\.env(\.[\w.-]+)?$/.test(o.path) },
  ),
  fileCheck(
    {
      id: "file-ds-store",
      title: "Exposed .DS_Store directory index",
      tier: "confirmed",
      cwe: ["CWE-538"],
    },
    (o) =>
      /Bud1/.test(o.resBody) ? `Exposed ${o.path} (Bud1 magic)` : undefined,
    { when: (o) => /\.DS_Store$/.test(o.path) },
  ),
  fileCheck(
    {
      id: "file-backup-source",
      title: "Backup / source file served",
      tier: "candidate",
      cwe: ["CWE-530"],
    },
    (o) => {
      const b = o.resBody;
      if (/\.(swp|swo)$/i.test(o.path))
        return /b0VIM/.test(b) ? `Vim swap file served: ${o.path}` : undefined;
      return /<\?php|<%|-----BEGIN|password|secret|CREATE TABLE|function\s|DB_|<configuration/i.test(
        b,
      )
        ? `Backup/source file served: ${o.path}`
        : undefined;
    },
    {
      when: (o) =>
        /(~|\.(bak|old|orig|save|swp|swo|tmp|copy|inc))$/i.test(o.path) ||
        /\.(bak|old|orig|save)\.\w+$/i.test(o.path),
      confidence: "medium",
    },
  ),
  fileCheck(
    {
      id: "file-source-map",
      title: "Source map exposed",
      tier: "confirmed",
      cwe: ["CWE-540"],
    },
    (o) =>
      /\{\s*"version"\s*:\s*3\b/.test(o.resBody) &&
      /"sources"\s*:/.test(o.resBody)
        ? `Source map exposed: ${o.path}`
        : undefined,
    { when: (o) => /\.map$/.test(o.path) },
  ),
  fileCheck(
    {
      id: "file-config-exposed",
      title: "Configuration file served",
      tier: "candidate",
      cwe: ["CWE-538"],
    },
    (o) =>
      /(<configuration[\s>]|:\$(apr1|2[aby]|1|6)\$|:\{SHA\}|"(ConnectionStrings|Logging|AllowedHosts)"\s*:|SECRET_KEY\s*=|DATABASES\s*=|_authToken\s*=|(^|\n)services\s*:|(^|\n)\[[^\]]+\]|RewriteRule|AuthType)/im.test(
        o.resBody,
      )
        ? `Config file served: ${o.path}`
        : undefined,
    {
      when: (o) =>
        /(^|\/)(web\.config|\.htpasswd|\.htaccess|appsettings(\.[\w-]+)?\.json|settings\.py|config\.php|configuration\.php|local\.xml|docker-compose\.ya?ml|\.npmrc|\.pypirc|\.ini)$/i.test(
          o.path,
        ),
      confidence: "medium",
    },
  ),
  fileCheck(
    {
      id: "file-cicd-metadata",
      title: "CI/CD build metadata served",
      tier: "candidate",
      cwe: ["CWE-200"],
    },
    (o) =>
      /(^|\n)(stages|jobs|pipeline|steps|script|image|on)\s*:/.test(
        o.resBody,
      ) || /pipeline\s*\{/.test(o.resBody)
        ? `CI/CD config served: ${o.path}`
        : undefined,
    {
      when: (o) =>
        /(^|\/)(\.gitlab-ci\.yml|Jenkinsfile|\.travis\.yml|azure-pipelines\.yml|\.drone\.yml|bitbucket-pipelines\.yml)$|\.circleci\/config\.ya?ml$|\.github\/workflows\//i.test(
          o.path,
        ),
      confidence: "low",
    },
  ),
  fileCheck(
    {
      id: "file-dependency-manifest",
      title: "Dependency manifest served",
      tier: "candidate",
      cwe: ["CWE-200"],
    },
    (o) =>
      /("dependencies"|"devDependencies"|"require"\s*:|(^|\n)(gem|source)\s|(^|\n)module\s|<artifactId>|# yarn lockfile|(^|\n)[A-Za-z0-9_.-]+==)/m.test(
        o.resBody,
      )
        ? `Dependency manifest served: ${o.path}`
        : undefined,
    {
      when: (o) =>
        /(^|\/)(package(-lock)?\.json|composer\.(json|lock)|requirements\.txt|Pipfile(\.lock)?|Gemfile(\.lock)?|go\.(mod|sum)|yarn\.lock|pom\.xml)$/i.test(
          o.path,
        ),
      confidence: "low",
    },
  ),
  fileCheck(
    {
      id: "file-log-exposed",
      title: "Log / debug file served",
      tier: "candidate",
      cwe: ["CWE-532"],
      owasp: "A09:2021 Security Logging and Monitoring Failures",
    },
    (o) =>
      /(^|\n)\[\d{4}-\d\d-\d\d|(^|\n)\d{4}-\d\d-\d\d[ T]\d\d:\d\d|\[(error|warn|info|debug)\]|Stack trace|Exception|PHP (Warning|Notice|Fatal)/i.test(
        o.resBody,
      )
        ? `Log file served: ${o.path}`
        : undefined,
    {
      when: (o) =>
        /(error_log|access_log|laravel\.log|npm-debug\.log|debug\.log|production\.log|\.log)$/i.test(
          o.path,
        ),
      confidence: "medium",
    },
  ),
  fileCheck(
    {
      id: "file-db-dump",
      title: "Database dump / data file served",
      tier: "confirmed",
      cwe: ["CWE-538"],
    },
    (o) => {
      if (/SQLite format 3/.test(o.resBody))
        return `Database file served: ${o.path} (SQLite)`;
      if (
        /(CREATE TABLE|INSERT INTO|DROP TABLE IF EXISTS|-- MySQL dump|PostgreSQL database dump|-- Dumping data)/i.test(
          o.resBody,
        )
      )
        return `Database dump served: ${o.path} (SQL)`;
      return undefined;
    },
    { when: (o) => /\.(sql|sqlite3?|db|dump|mdb)$|dump\.sql$/i.test(o.path) },
  ),
  fileCheck(
    {
      id: "file-cloud-credentials",
      title: "Cloud credential file served",
      tier: "confirmed",
      cwe: ["CWE-538"],
    },
    (o) =>
      /(aws_access_key_id|aws_secret_access_key|\[default\]|access_key\s*=|secret_key\s*=|\[Credentials\])/i.test(
        o.resBody,
      )
        ? `Cloud credentials file served: ${o.path}`
        : undefined,
    {
      when: (o) =>
        /(\.aws\/credentials$|\.s3cfg$|\.boto$|\.azure\/|gcloud\/credentials)/i.test(
          o.path,
        ),
    },
  ),
  fileCheck(
    {
      id: "file-core-dump",
      title: "Memory / heap / core dump served",
      tier: "confirmed",
      cwe: ["CWE-528"],
    },
    (o) =>
      /JAVA PROFILE \d|HPROF|\x7fELF/.test(o.resBody)
        ? `Memory/heap dump served: ${o.path}`
        : undefined,
    {
      when: (o) =>
        /(heapdump|\.hprof|\.phd|core(\.\d+)?$|\.dmp$)/i.test(o.path),
    },
  ),
  fileCheck(
    {
      id: "file-phpinfo",
      title: "phpinfo() output exposed",
      tier: "confirmed",
      cwe: ["CWE-200"],
    },
    (o) =>
      /<title>phpinfo\(\)<\/title>/i.test(o.resBody) ||
      (/<h1[^>]*>PHP Version/i.test(o.resBody) &&
        /(System|Configuration|php\.ini)/.test(o.resBody))
        ? `phpinfo() output exposed at ${o.path}`
        : undefined,
  ),
  fileCheck(
    {
      id: "file-server-status",
      title: "Server status / info page exposed",
      tier: "confirmed",
      cwe: ["CWE-200"],
    },
    (o) =>
      /Apache Server Status|Apache Server Information|<title>nginx status|Active connections:\s*\d/i.test(
        o.resBody,
      )
        ? `Server status/info page exposed at ${o.path}`
        : undefined,
  ),
  fileCheck(
    {
      id: "file-actuator",
      title: "Spring Boot Actuator endpoint exposed",
      tier: "confirmed",
      cwe: ["CWE-200"],
    },
    (o) =>
      /"_links"\s*:\s*\{[^}]*"(self|health|env|metrics)"/.test(o.resBody) ||
      /"status"\s*:\s*"(UP|DOWN|OUT_OF_SERVICE)"/.test(o.resBody) ||
      /"(activeProfiles|propertySources|contexts)"\s*:/.test(o.resBody)
        ? `Spring Boot Actuator exposed at ${o.path}`
        : undefined,
    {
      when: (o) =>
        /\/actuator(\/|$)|\/(env|health|beans|mappings|configprops)$/i.test(
          o.path,
        ),
    },
  ),
  fileCheck(
    {
      id: "file-swagger",
      title: "Swagger / OpenAPI documentation exposed",
      tier: "candidate",
      cwe: ["CWE-200"],
    },
    (o) =>
      /"swagger"\s*:\s*"2|"openapi"\s*:\s*"3|swagger-ui|SwaggerUIBundle|<redoc|Redoc\(/i.test(
        o.resBody,
      )
        ? `API documentation exposed at ${o.path}`
        : undefined,
    {
      when: (o) => /(swagger|api-docs|openapi|redoc)/i.test(o.path),
      confidence: "medium",
    },
  ),
  fileCheck(
    {
      id: "file-well-known-leak",
      title: ".well-known resource leaks internal host",
      tier: "info",
      cwe: ["CWE-200"],
    },
    (o) =>
      /"issuer"\s*:|"webcredentials"|"applinks"|"appID"/.test(o.resBody) &&
      (RFC1918_RE.test(o.resBody) ||
        /\.(internal|local|corp|intranet)\b/i.test(o.resBody))
        ? `.well-known resource leaks internal host at ${o.path}`
        : undefined,
    { when: (o) => /\/\.well-known\//.test(o.path), confidence: "low" },
  ),
  fileCheck(
    {
      id: "file-robots-sensitive",
      title: "robots.txt discloses sensitive paths",
      tier: "info",
      cwe: ["CWE-200"],
    },
    (o) =>
      /Disallow:\s*\/(admin|backup|private|secret|config|wp-admin|\.git|api\/internal|phpmyadmin)/i.test(
        o.resBody,
      )
        ? `robots.txt discloses sensitive path(s) at ${o.path}`
        : undefined,
    { when: (o) => /\/robots\.txt$/.test(o.path), confidence: "low" },
  ),
  fileCheck(
    {
      id: "file-editor-artifacts",
      title: "Editor / IDE project files served",
      tier: "confirmed",
      cwe: ["CWE-538"],
    },
    (o) =>
      /<projectDescription>|<classpath>|"folders"\s*:|<component\s+name=|<project\s+version=/i.test(
        o.resBody,
      )
        ? `IDE/editor project file served: ${o.path}`
        : undefined,
    {
      when: (o) =>
        /\/(\.vscode|\.idea)\/|(^|\/)\.project$|(^|\/)\.classpath$/i.test(
          o.path,
        ),
    },
  ),
  fileCheck(
    {
      id: "file-web-inf",
      title: "WEB-INF internals served",
      tier: "confirmed",
      cwe: ["CWE-538"],
    },
    (o) =>
      /<web-app[\s>]|<servlet(-mapping)?>|<\?xml[\s\S]*<web-app|<beans[\s>]/i.test(
        o.resBody,
      )
        ? `WEB-INF resource served: ${o.path}`
        : undefined,
    { when: (o) => /\/WEB-INF\//.test(o.path) },
  ),

  // ------------------------------------------- §15 default content & interfaces
  fileCheck(
    {
      id: "default-server-welcome",
      title: "Default web-server welcome page",
      tier: "confirmed",
      cwe: ["CWE-1188"],
    },
    (o) =>
      /Apache2 (Ubuntu|Debian) Default Page|Welcome to nginx!|<h1>\s*It works!\s*<\/h1>|<title>IIS[^<]*<\/title>|Welcome to Windows Server|If you can see this, you have successfully installed Tomcat/i.test(
        o.resBody,
      )
        ? `Default server welcome page at ${o.path}`
        : undefined,
  ),
  fileCheck(
    {
      id: "default-sample-apps",
      title: "Default / sample application reachable",
      tier: "confirmed",
      cwe: ["CWE-1188"],
    },
    (o) =>
      /Apache Tomcat Examples|Servlets examples|JSP (Samples|Examples)|JBoss[\s\S]{0,40}(Management|Console)|JMX (Agent|MBean|Console)/i.test(
        o.resBody,
      )
        ? `Default/sample application at ${o.path}`
        : undefined,
    {
      when: (o) =>
        /\/(examples|manager\/html|host-manager|jmx-console|web-console|invoker)\//i.test(
          o.path,
        ),
    },
  ),
  fileCheck(
    {
      id: "default-install-wizard",
      title: "Installer / setup wizard reachable",
      tier: "candidate",
      cwe: ["CWE-1188"],
    },
    (o) =>
      /WordPress[\s\S]{0,40}[Ii]nstallation|Welcome to the famous five-minute|Setup Wizard|Installation Wizard|Database Connection Details|Magento[\s\S]{0,40}[Ss]etup/i.test(
        o.resBody,
      )
        ? `Installer/setup wizard reachable at ${o.path}`
        : undefined,
    {
      when: (o) =>
        /(install\.php|setup\.php|\/install\/|\/setup\/|wp-admin\/install\.php)/i.test(
          o.path,
        ),
      confidence: "medium",
    },
  ),
  fileCheck(
    {
      id: "default-admin-panel",
      title: "Admin / login panel observed",
      tier: "candidate",
      cwe: ["CWE-284"],
    },
    (o) => {
      const b = o.resBody;
      const product = /<title>Grafana<\/title>|grafanaBootData/.test(b)
        ? "Grafana"
        : /Dashboard \[Jenkins\]|<title>[^<]*Jenkins/.test(b) ||
            o.resHeaders.has("x-jenkins")
          ? "Jenkins"
          : /<title>Kibana|kbn-injected-metadata/.test(b)
            ? "Kibana"
            : /phpMyAdmin/.test(b)
              ? "phpMyAdmin"
              : /Adminer|adminer\.org/.test(b)
                ? "Adminer"
                : /<form[^>]*>[\s\S]{0,400}type=["']password["']/i.test(b)
                  ? "Login"
                  : undefined;
      return product === undefined
        ? undefined
        : `${product} panel exposed at ${o.path}`;
    },
    {
      when: (o) =>
        /(admin|login|signin|wp-login\.php|wp-admin|dashboard|phpmyadmin|adminer|grafana|jenkins|kibana|console)/i.test(
          o.path,
        ),
      confidence: "medium",
    },
  ),
  fileCheck(
    {
      id: "default-test-debug",
      title: "Test / debug page reachable",
      tier: "candidate",
      cwe: ["CWE-489"],
    },
    (o) =>
      /Symfony Profiler|Web Debug Toolbar|sf-toolbar|Rails version|Ruby version|Application routes|Werkzeug|Flask Debugger/i.test(
        o.resBody,
      )
        ? `Test/debug page reachable at ${o.path}`
        : undefined,
    {
      when: (o) =>
        /(test\.php|_profiler|rails\/info|\/debug(\/|$))/i.test(o.path),
      confidence: "medium",
    },
  ),

  // ------------------------------------ §24b exposed infra / data services
  fileCheck(
    {
      id: "file-bucket-listing",
      title: "Open cloud-storage bucket listing",
      tier: "confirmed",
      cwe: ["CWE-266"],
    },
    (o) => {
      if (/<ListBucketResult\b|<ListAllMyBucketsResult\b/.test(o.resBody))
        return `Open cloud-storage bucket listing at ${o.path} (S3/GCS)`;
      if (/<EnumerationResults\b/.test(o.resBody))
        return `Open cloud-storage bucket listing at ${o.path} (Azure)`;
      return undefined;
    },
  ),
  fileCheck(
    {
      id: "file-prometheus-metrics",
      title: "Prometheus metrics endpoint exposed",
      tier: "confirmed",
      cwe: ["CWE-200"],
    },
    (o) =>
      /(^|\n)# HELP\s/.test(o.resBody) && /(^|\n)# TYPE\s/.test(o.resBody)
        ? `Prometheus metrics exposed at ${o.path}`
        : undefined,
  ),
  fileCheck(
    {
      id: "file-infra-service",
      title: "Unauthenticated infra / data-service API exposed",
      tier: "confirmed",
      cwe: ["CWE-200"],
    },
    (o) => {
      const b = o.resBody;
      const svc = /"You Know, for Search"/.test(b)
        ? "Elasticsearch"
        : /\{"etcdserver"\s*:/.test(b)
          ? "etcd"
          : /\{"kind"\s*:\s*"APIVersions"|\{"paths"\s*:\s*\[\s*"\/api"/.test(b)
            ? "Kubernetes API"
            : /"ApiVersion"\s*:[\s\S]{0,80}"GitCommit"|"Components"\s*:\s*\[[\s\S]*"Engine"/.test(
                  b,
                )
              ? "Docker Engine API"
              : /"rabbitmq_version"|"management_version"/.test(b)
                ? "RabbitMQ management API"
                : /Types of profiles available|\/debug\/pprof\//.test(b)
                  ? "Go pprof"
                  : /"webSocketDebuggerUrl"\s*:/.test(b)
                    ? "Node.js inspector"
                    : undefined;
      return svc === undefined
        ? undefined
        : `Unauthenticated ${svc} endpoint exposed at ${o.path}`;
    },
  ),
];
