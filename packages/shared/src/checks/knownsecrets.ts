/**
 * §16 Known-secret leads. Each check passively detects the *artifact* that a
 * web framework signs or encrypts with a machine/secret key, and points at the
 * matching badsecrets module so the tester can check offline whether that key
 * is publicly known — which is usually RCE (ViewState/Shiro deserialization) or
 * auth bypass (forged cookies). Rummage does NOT bundle key lists or crack
 * these: that is badsecrets' job (https://github.com/blacklanternsecurity/badsecrets),
 * run outside Caido. We only surface the lead.
 *
 * All `info` tier (default-off): the signatures are name/shape based and can
 * over-match, so they stay opt-in and never add default noise. badsecrets'
 * own `identify_regex` are looser still (it then cracks to confirm); we key on
 * the most specific signal instead. JWT is intentionally absent — Rummage's
 * weak-secret checks already crack JWTs natively. Pure code only; evidence
 * names the artifact, never a secret value.
 */
import { defineCheck } from "../define";
import type { Check, Observed } from "../types";

const REPO = "https://github.com/blacklanternsecurity/badsecrets";

type Cookie = readonly [string, string];
const cookiesOf = (o: Observed): Cookie[] => [
  ...o.reqCookies.map((c) => [c.name, c.value] as const),
  ...o.setCookies.map((c) => [c.name, c.value] as const),
];
const cookieNamed = (o: Observed, re: RegExp): boolean =>
  cookiesOf(o).some(([n]) => re.test(n));
const cookieValue = (o: Observed, re: RegExp): boolean =>
  cookiesOf(o).some(([, v]) => re.test(v));
/** URL plus response body — where a path/param artifact can appear. */
const where = (o: Observed): string => `${o.url} ${o.resBody}`;

interface Detector {
  id: string;
  title: string;
  /** badsecrets module(s) to run. */
  module: string;
  cwe?: string[];
  /** A short, redaction-safe evidence label, or undefined when absent. */
  detect(o: Observed): string | undefined;
}

const DETECTORS: Detector[] = [
  {
    id: "known-secret-aspnet-viewstate",
    title: "ASP.NET ViewState — test for a known machine key",
    module: "aspnet_viewstate / aspnet_compressedviewstate",
    cwe: ["CWE-321"],
    detect: (o) => {
      if (!/__VIEWSTATE"|__COMPRESSEDVIEWSTATE"|__VSTATE"/.test(o.resBody))
        return undefined;
      const gen = /__VIEWSTATEGENERATOR"/.test(o.resBody);
      return `ASP.NET ViewState present${gen ? " (with __VIEWSTATEGENERATOR)" : ""}`;
    },
  },
  {
    id: "known-secret-aspnet-resource",
    title: "ASP.NET WebResource/ScriptResource — test for a known machine key",
    module: "aspnet_resource",
    cwe: ["CWE-321"],
    detect: (o) =>
      /(?:WebResource|ScriptResource)\.axd\?d=/i.test(where(o))
        ? "ASP.NET (Script|Web)Resource.axd token present"
        : undefined,
  },
  {
    id: "known-secret-telerik-dialog",
    title: "Telerik UI — test for a known Telerik encryption/hash key",
    module: "telerik_encryptionkey / telerik_hashkey",
    cwe: ["CWE-321"],
    detect: (o) =>
      /Telerik\.Web\.UI|DialogHandler\.aspx|"SerializedParameters"/i.test(
        where(o),
      )
        ? "Telerik UI dialog handler present"
        : undefined,
  },
  {
    id: "known-secret-jsf-viewstate",
    title: "Java JSF ViewState — test for a known/weak crypto password",
    module: "jsf_viewstate",
    cwe: ["CWE-321"],
    detect: (o) =>
      /name="(?:javax|jakarta)\.faces\.ViewState"/.test(o.resBody)
        ? "JSF ViewState (javax/jakarta.faces.ViewState) present"
        : undefined,
  },
  {
    id: "known-secret-shiro-rememberme",
    title: "Apache Shiro rememberMe — test for a known AES key",
    module: "shiro_rememberme",
    cwe: ["CWE-321"],
    detect: (o) =>
      cookieNamed(o, /^rememberMe$/i)
        ? "Apache Shiro `rememberMe` cookie present"
        : undefined,
  },
  {
    id: "known-secret-ltpa",
    title: "IBM WebSphere LTPA — test for a known LTPA key",
    module: "ltpa_token",
    cwe: ["CWE-321"],
    detect: (o) =>
      cookieNamed(o, /^LtpaToken2?$/i)
        ? "IBM WebSphere LTPA cookie present"
        : undefined,
  },
  {
    id: "known-secret-peoplesoft-pstoken",
    title: "PeopleSoft PS_TOKEN — test for a known key",
    module: "peoplesoft_pstoken",
    cwe: ["CWE-321"],
    detect: (o) =>
      cookieNamed(o, /^PS_TOKEN$/i)
        ? "PeopleSoft `PS_TOKEN` cookie present"
        : undefined,
  },
  {
    id: "known-secret-nextauth",
    title: "NextAuth/Auth.js — test for a known session secret",
    module: "nextauth",
    cwe: ["CWE-321"],
    detect: (o) =>
      cookieNamed(o, /(?:next-auth|authjs)\.session-token/i) ||
      cookieValue(o, /^eyJ[\w-]+\.\.[\w-]+\.[\w-]+\.[\w-]+$/)
        ? "NextAuth/Auth.js session cookie present"
        : undefined,
  },
  {
    id: "known-secret-flask-cookie",
    title: "Flask signed cookie — test for a known secret",
    module: "flask_signedcookies",
    cwe: ["CWE-321"],
    detect: (o) =>
      cookiesOf(o).some(
        ([n, v]) =>
          /^session$/i.test(n) && /^\.?e[yJ][\w-]*\.[\w-]*\.[\w-]*$/.test(v),
      )
        ? "Flask `session` signed cookie present"
        : undefined,
  },
  {
    id: "known-secret-django-cookie",
    title: "Django signed cookie — test for a known secret_key",
    module: "django_signedcookies",
    cwe: ["CWE-321"],
    detect: (o) =>
      cookiesOf(o).some(
        ([n, v]) =>
          /^sessionid$/i.test(n) &&
          /^\.?[\w-]+(?::[\w-]{4,8})?:[\w-]{27,}$/.test(v),
      )
        ? "Django signed `sessionid` cookie present"
        : undefined,
  },
  {
    id: "known-secret-laravel-cookie",
    title: "Laravel encrypted cookie — test for a known APP_KEY",
    module: "laravel_signedcookies",
    cwe: ["CWE-321"],
    detect: (o) =>
      cookieValue(o, /^eyJpdi[\w%+/=-]/)
        ? "Laravel encrypted cookie present"
        : undefined,
  },
  {
    id: "known-secret-express-cookie",
    title: "Express signed cookie — test for a known session secret",
    module: "express_signedcookies_cs / express_signedcookies_es",
    cwe: ["CWE-321"],
    detect: (o) =>
      cookieNamed(o, /\.sig$/)
        ? "Express cookie-session `.sig` signature cookie present"
        : cookieValue(o, /^s%3[Aa]/)
          ? "Express signed cookie (`s:` prefix) present"
          : undefined,
  },
  {
    id: "known-secret-rails-cookie",
    title: "Rails/Rack signed cookie — test for a known secret_key_base",
    module: "rails_secretkeybase / rack2_signedcookies",
    cwe: ["CWE-321"],
    detect: (o) =>
      cookieValue(o, /^BAh[\w%.=-]{32,}--[\w%.=-]{16,}$/)
        ? "Rack/Rails Marshal cookie present"
        : cookiesOf(o).some(
              ([n, v]) =>
                /_session$/i.test(n) &&
                /^[\w%.=-]{32,}--[\w%.=-]{16,}$/.test(v),
            )
          ? "Rails signed `_session` cookie present"
          : undefined,
  },
  {
    id: "known-secret-yii2-cookie",
    title: "Yii2 signed cookie — test for a known cookieValidationKey",
    module: "yii2_signedcookies",
    cwe: ["CWE-321"],
    detect: (o) =>
      cookieValue(o, /^[a-f0-9]{64}a%3A/i)
        ? "Yii2 signed cookie present"
        : undefined,
  },
  {
    id: "known-secret-symfony-fragment",
    title: "Symfony _fragment signed URL — test for a known APP_SECRET",
    module: "symfony_signedurl",
    cwe: ["CWE-321"],
    detect: (o) =>
      /\/_fragment[^"'\s]*_hash=/.test(where(o))
        ? "Symfony `/_fragment` signed URL present"
        : undefined,
  },
  {
    id: "known-secret-globalprotect",
    title: "Palo Alto GlobalProtect — test for a known master key",
    module: "globalprotect (active)",
    cwe: ["CWE-321"],
    detect: (o) =>
      /\/global-protect\//i.test(o.path) ||
      /global-protect\/login\.esp|GlobalProtect Portal/i.test(o.resBody)
        ? "Palo Alto GlobalProtect portal present"
        : undefined,
  },
];

const knownSecret = (d: Detector): Check =>
  defineCheck(
    {
      id: d.id,
      title: d.title,
      tier: "info",
      cwe: d.cwe ?? ["CWE-321"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      run: ({ o, emit }) => {
        const evidence = d.detect(o);
        if (evidence === undefined) return;
        emit({
          dedupe: d.id,
          confidence: "low",
          evidence,
          notes: [
            "Passive signature only — confirm the key is actually known by testing offline with badsecrets.",
            `badsecrets module(s): \`${d.module}\` — ${REPO}`,
          ],
        });
      },
    },
  );

export const knownSecretChecks: Check[] = DETECTORS.map(knownSecret);
