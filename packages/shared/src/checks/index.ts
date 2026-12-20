import type { Check } from "../types";

import { headerChecks } from "./headers";

/**
 * The whole catalog. Each family is appended here. A test asserts ids are unique.
 * Families land in waves (see SPEC.md §6); this list grows as they do.
 */
export const ALL_CHECKS: readonly Check[] = [...headerChecks];

/** Checks enabled by default: the Confirmed tier only (FP safety valve). */
export const defaultEnabled = (
  checks: readonly Check[] = ALL_CHECKS,
): Set<string> =>
  new Set(checks.filter((c) => c.tier === "confirmed").map((c) => c.id));
