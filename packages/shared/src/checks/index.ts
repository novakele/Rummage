import type { Check } from "../types";

import { clientsideChecks } from "./clientside";
import { cookiesChecks } from "./cookies";
import { corsCacheChecks } from "./corscache";
import { filesDefaultsChecks } from "./filesdefaults";
import { fingerprintChecks } from "./fingerprint";
import { graphqlJsonpChecks } from "./graphqljsonp";
import { headerChecks } from "./headers";
import { infodiscChecks } from "./infodisc";
import { injectionChecks } from "./injection";
import { jwtChecks } from "./jwt";
import { knownSecretChecks } from "./knownsecrets";
import { methodsSerialChecks } from "./methodsserial";
import { oauthSamlChecks } from "./oauthsaml";
import { piiChecks } from "./pii";
import { secretsChecks } from "./secrets";
import { takeoverChecks } from "./takeover";
import { transportAuthChecks } from "./transportauth";
import { weakSecretChecks } from "./weaksecret";

/**
 * The whole catalog. A test asserts ids are unique. Order roughly follows the
 * CHECKS.md sections; it only affects the order findings are emitted.
 */
export const ALL_CHECKS: readonly Check[] = [
  ...headerChecks,
  ...cookiesChecks,
  ...corsCacheChecks,
  ...transportAuthChecks,
  ...jwtChecks,
  ...oauthSamlChecks,
  ...weakSecretChecks,
  ...secretsChecks,
  ...piiChecks,
  ...infodiscChecks,
  ...filesDefaultsChecks,
  ...fingerprintChecks,
  ...methodsSerialChecks,
  ...injectionChecks,
  ...graphqlJsonpChecks,
  ...clientsideChecks,
  ...knownSecretChecks,
  ...takeoverChecks,
];

/** Checks enabled by default: the Confirmed tier only (FP safety valve). */
export const defaultEnabled = (
  checks: readonly Check[] = ALL_CHECKS,
): Set<string> =>
  new Set(checks.filter((c) => c.tier === "confirmed").map((c) => c.id));
