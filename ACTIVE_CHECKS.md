# Rummage — ACTIVE check catalog (opt-in confirmation tier)

> Agent-generated design catalog (swarm, overnight). NOT yet verified against a
> running Caido SDK or the DVA lab. "What it sends" is a spec, not tested code.
> Active checks live in the **backend** (can send), are **default-OFF** behind
> the Active toggle, respect Caido scope, are low-volume, and never do anything
> destructive. Each turns a passive *candidate* into a *confirmation* with 1–few
> requests. Contract: `sdk.requests.send({plugins:false, save:false})`.

Side-effect legend: **none** (idempotent read), **low** (benign marker/log line, no
state), **med** (could trip WAF/anomaly logging, reflects payload-like input, or
hits an auth path that *might* count toward lockout), **high** (writes/deletes/
changes state or likely locks an account). We never ship **high** as active.

## A. JWT / token confirmations

| Name | Upgrades | What it sends | Pass signal | CWE | OWASP | Risk | Idempotent | Confidence |
|--|--|--|--|--|--|--|--|--|
| JWT signature-not-validated | §7 | 1 replay of an authed request with the signature segment flipped/truncated, header+payload unchanged | same 2xx + same authed body → sig ignored | 347 | A02 | low | yes | high |
| JWT alg:none accepted | §7 | 1 replay, header re-encoded `{"alg":"none"}`, sig emptied, claims unchanged | 2xx authed as same user | 347 | A02 | low | yes | high |
| JWT alg:none privilege probe | §7 | 1 replay, alg:none, test *acceptance* only (never escalate your own role) | accepted at all | 347 | A02 | low | yes | high (accept) |
| RS256→HS256 confusion | §7 | 1 replay: `alg:HS256`, sig = HMAC-SHA256(token, server-pubkey); needs pubkey from /jwks or cert (1 extra GET) | 2xx authed → pubkey used as HMAC key | 347 | A02 | low | yes | high; N/A if no pubkey |
| JWT expired still accepted | §7 | 1 replay of an already-expired token (don't forge forward) | 2xx authed with exp<now | 613 | A07 | low | yes | high |
| Weak-HMAC forge verify | §8 | 0 network normally (crack is offline); optional 1 replay re-signed with cracked secret, claims unchanged | 2xx authed | 321/1391 | A02 | low | yes | very high |

## B. Injection / reflection confirmations

| Name | Upgrades | What it sends | Pass signal | CWE | OWASP | Risk | Idemp | Conf |
|--|--|--|--|--|--|--|--|--|
| Reflected-XSS confirm | §18 | 1 req, reflecting param = unique benign marker `rum9f3q<'">` (context-breakers, no live script) | marker reflected **unencoded** in dangerous context | 79 | A03 | med | yes | high (reflects); exec inferred |
| Header-injection / CRLF confirm | §18 | 1 req, param `rum%0d%0aX-Rummage:1` (+ raw CR/LF variant) | injected `X-Rummage: 1` appears, or body split | 113 | A03 | med | yes | high |
| SSTI confirm | §18 | 1 req, param polyglot `rum${7*7}`/`{{7*7}}`/`#{7*7}`/`<%=7*7%>` | `49`/`rum49` where expression was | 1336 | A03 | med | yes | high |
| Open-redirect confirm | §9/§20 | 1 req, redirect param = `https://rummage-probe.invalid/` (never a real attacker host) | 3xx Location == our value, or DOM redirect | 601 | A01 | low | yes | high |
| Path-traversal confirm | §20 | 1 GET, param `../../../../etc/passwd` + `..%2f` variant (read-only canary) | `root:x:0:0:`/win.ini marker in body | 22 | A01 | med | yes | high |
| SQL/NoSQL/LDAP/XPath error-elicit | §18 | 1 req appending a single `'` (and `")`) to a reflecting param | known DB/LDAP/XPath error signature | 89/943/90/643 | A03 | med | yes | high on known error |
| HTTP Parameter Pollution confirm | §20 | 1 req sending the param twice with different values | response reflects/acts on a different value | 235 | A03 | low | yes | medium |

## C. CORS / header / host confirmations

| Name | Upgrades | What it sends | Pass signal | CWE | OWASP | Risk | Idemp | Conf |
|--|--|--|--|--|--|--|--|--|
| CORS arbitrary-origin confirm | §2 | 1 replay with `Origin: https://rummage-probe.invalid` | `ACAO` reflects it; critical if `ACAC: true` | 346/942 | A01 | low | yes | high |
| CORS null-origin confirm | §2 | 1 req `Origin: null` | `ACAO: null` returned | 346 | A01 | low | yes | high |
| CORS pre-subdomain confirm | §2 | 1 req `Origin: https://rummage-probe.<target>` | reflected → proves `*.domain` trust | 942 | A05 | low | yes | high |
| Host-header injection confirm | §17 | 1 req `Host: rummage-probe.invalid` (+ `X-Forwarded-Host`) | value in Location/body/reset-link | 644 | A05 | med | yes | high |
| Web-cache-poisoning probe | §4 | 1 req unkeyed header = marker, then 1 clean GET (2 reqs) | marker served to the clean GET | 525 | A05 | **med→high** consent-gated, cache-buster required | no | medium; flag risk loudly |

## D. Access-control / authn confirmations (handle with care)

| Name | Upgrades | What it sends | Pass signal | CWE | OWASP | Risk | Idemp | Conf |
|--|--|--|--|--|--|--|--|--|
| Missing-authorization confirm | new/§25 | 1 replay of an authed **GET** with cookie/Authorization stripped | still 2xx + same sensitive body | 862 | A01 | low | yes | high (GET only; mutations not auto-tested) |
| IDOR/BOLA probe | §20 | 1 GET swapping id to adjacent value the tester supplies | 2xx returns a different valid object | 639 | A01 | low–med | yes | medium (human confirms not own record) |
| GraphQL introspection confirm | §21 | 1 POST `{__schema{queryType{name}}}` | populated `__schema` | 200 | A05 | low | yes | high |
| Unauth GraphQL query confirm | §21 | 1 POST benign `query{}`, no auth | 2xx data (never auto-run `mutation`) | 862 | A01 | low | yes | high (read) |

## E. Exposed-file / method single-GET confirmations (safest tier)

`.git/config` `[core]`; `.git/HEAD` `ref: refs/`; `.env` `APP_KEY=`/`DB_`; `.DS_Store`
magic `\0\0\0\1Bud1`; source-map `{"version":3,"sources":`; swagger/openapi
`"openapi":`/`"swagger":`; Spring Actuator index (NOT `/env` by default);
`/.well-known/security.txt` `Contact:`; backup of an **observed** path +`.bak`/`~`/`.old`;
Prometheus `/metrics` `# HELP`; open-bucket list `<ListBucketResult`; `TRACE`/XST echo;
`OPTIONS` → `Allow:`; subdomain-takeover fingerprint (read error page only, never claim).
All **none/low** risk, idempotent, high confidence. **PUT writability = NOT shipped (writes).**

## F. EOL/tech-stack active confirmation (1 request)

JS library version confirm (GET the referenced lib file → banner `/*! jQuery v1.12.4 */`
→ EOL/CVE table); runtime/server version confirm (GET a version-leaking path). none risk.

## Safe-by-default vs consent-required

**Safe-by-default** (idempotent, read-only, no auth-state change, no payload-like input):
all of §E, §F version GETs, CORS origin-reflection probes (header-only), missing-auth
**GET** confirm, GraphQL introspection + unauth query, JWT sig/alg/exp **replay** confirms
(replay *your own* captured session).

**Requires explicit consent** (payload-like input, WAF/anomaly noise, reads another
principal, or touches shared cache): reflected-XSS/CRLF/SSTI/path-traversal/SQL-error
probes, IDOR/BOLA id-swap, host-header injection, **web-cache-poisoning** (second
per-check confirm), RS256→HS256 forge, prototype-pollution.

## Explicitly NOT included (destructive / high-volume / stateful)

PUT/DELETE/PATCH/WebDAV writes; GraphQL `mutation` auto-exec; any login/credential
submission (lockout); password-reset/magic-link triggering; brute-force/dir-bust/fuzz;
blind/time-based/OOB SQLi/SSRF/XXE/cmd-inj (need delays/collector); request-smuggling
desync; SSRF to cloud-metadata as an *active fetch* (live IAM creds); DoS-shaped GraphQL;
live XSS payloads (we use benign markers only); file-upload polyglots; any probe pointing
at a **real attacker-controlled host** (we use `.invalid`/non-routable canaries).

## Adversarial additions ("did I miss a 1–2 request confirmation?")

JWT `kid` path/SQL-inj confirm; JWT `jku`/`x5u` SSRF confirm (consent-gate, borderline);
CORS `ACA-Methods`/pre-flight confirm; Private-Network-Access CORS; Clear-Site-Data-on-
logout; session-fixation confirm (2 reqs); WordPress REST user-enum `/wp-json/wp/v2/users`;
XML-RPC `system.listMethods`; `.well-known/change-password` + `openid-configuration`;
JSONP callback-XSS confirm; Reflected-File-Download; `/crossdomain.xml` `domain="*"`;
gRPC-Web reflection; OData `$metadata`; prototype-pollution confirm (consent-gate).
**Mass-assignment = OUT as active (sets isAdmin/role → state change); keep candidate.**

**Push-back even in consent tier:** web-cache-poisoning and `jku` SSRF — both can affect
other users or reach internal infra → gate behind a second per-check confirm, separate
from the global Active toggle.

**Enforcement:** check Caido scope *before send* in the backend, not just the UI toggle.
