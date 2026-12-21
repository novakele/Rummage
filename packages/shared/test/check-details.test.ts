import { describe, expect, it } from "vitest";

import { ALL_CHECKS, DETAILS } from "../src";

describe("check details", () => {
  it("has a describe + how for every check", () => {
    const missing = ALL_CHECKS.filter((c) => {
      const d = c.detail ?? DETAILS[c.id];
      return d === undefined || d.describe === "" || d.how === "";
    }).map((c) => c.id);
    expect(missing).toEqual([]);
  });

  it("has a sample evidence line for every check's preview", () => {
    const missing = ALL_CHECKS.filter((c) => {
      const d = c.detail ?? DETAILS[c.id];
      return !d?.evidence;
    }).map((c) => c.id);
    expect(missing).toEqual([]);
  });
});
