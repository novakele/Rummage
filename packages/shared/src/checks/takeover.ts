/**
 * Passive subdomain-takeover surface. Rummage cannot resolve DNS, so it cannot
 * confirm the CNAME the way subjack/can-i-take-over-xyz do; it can only observe
 * the HTTP response already in the proxy. To stay low-FP we therefore match ONLY
 * service-specific "unclaimed resource" strings that are distinctive enough to
 * rarely occur on a legitimate page, ship the check as a candidate (off by
 * default), and tell the analyst to verify the CNAME is claimable.
 *
 * Fingerprints quoted from haccer/subjack, EdOverflow/can-i-take-over-xyz and
 * projectdiscovery/nuclei-templates. Generic 404 bodies and NXDOMAIN-only
 * services (no HTTP response to observe) are deliberately excluded, as are
 * needles that double as marketing/footer text (Bitbucket "Repository not
 * found", Campaign Monitor, Worksites, GetResponse — too common on legit
 * pages). Note several of these pages also render in an owned-but-unconfigured
 * state, so a match is a lead to verify, never a confirmed takeover.
 */
import { defineCheck } from "../define";
import type { Check } from "../types";

interface Fingerprint {
  service: string;
  /** Distinctive body substring of the unclaimed-resource page. */
  needle: string;
  /** If present in the body, suppress (the resource is actually still owned). */
  not?: string;
}

const FINGERPRINTS: readonly Fingerprint[] = [
  { service: "AWS S3", needle: "The specified bucket does not exist" },
  {
    service: "Readme.io",
    needle:
      "The creators of this project are still working on making everything perfect!",
  },
  { service: "Ghost", needle: "Failed to resolve DNS path for this host" },
  { service: "Help Scout", needle: "No settings were found for this company:" },
  { service: "Pantheon", needle: "404 error unknown site!" },
  {
    service: "Uberflip",
    needle: "The URL you've accessed does not provide a hub.",
  },
  { service: "Pingdom", needle: "Sorry, couldn't find the status page" },
  { service: "HatenaBlog", needle: "404 Blog is not found" },
  {
    service: "Cargo",
    needle:
      "If you're moving your domain away from Cargo you must make this configuration through your registrar's DNS control panel.",
  },
  { service: "GitHub Pages", needle: "There isn't a GitHub Pages site here." },
  {
    service: "Tilda",
    needle:
      "Please go to the site settings and put the domain name in the Domain tab.",
    not: "Please renew your subscription",
  },
  {
    service: "Canny",
    needle: "There is no such company. Did you enter the right URL?",
  },
  {
    service: "JetBrains YouTrack",
    needle: "is not a registered InCloud YouTrack",
  },
];

export const takeoverChecks: Check[] = [
  defineCheck(
    {
      id: "takeover-dangling-service",
      title: "Possible dangling service (subdomain takeover)",
      tier: "candidate",
      cwe: ["CWE-284"],
      owasp: "A05:2021 Security Misconfiguration",
    },
    {
      when: (o) => o.resBody !== "",
      run: ({ o, emit }) => {
        for (const f of FINGERPRINTS) {
          if (
            o.resBody.includes(f.needle) &&
            (f.not === undefined || !o.resBody.includes(f.not))
          )
            emit({
              dedupe: f.service,
              confidence: "low",
              title: `Possible dangling ${f.service} service (subdomain takeover)`,
              evidence: `Response contains a string ${f.service} shows for an unclaimed/unconfigured resource. If this host's DNS still points (CNAME) at ${f.service} but the resource is unregistered, the subdomain may be takeoverable — verify the CNAME target is claimable.`,
            });
        }
      },
    },
  ),
];
