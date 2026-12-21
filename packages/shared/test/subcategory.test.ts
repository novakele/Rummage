import { describe, expect, it } from "vitest";

import { ALL_CHECKS, subfamilyOf } from "../src";

describe("subcategories", () => {
  it("maps every check to a subcategory (no gaps, no leaks)", () => {
    const unmapped = ALL_CHECKS.filter((c) => {
      const sub = subfamilyOf(c.id);
      return sub === undefined || sub === "Other secrets";
    }).map((c) => c.id);
    expect(unmapped).toEqual([]);
  });
});
