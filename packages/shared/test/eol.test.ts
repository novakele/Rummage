import { describe, expect, it } from "vitest";

import { enrichEol, lookupEol } from "../src";

// Fixed "now" so EOL verdicts are deterministic regardless of the real date.
const NOW = Date.parse("2026-12-20");

describe("lookupEol", () => {
  it("flags EOL jQuery 1.x with release and latest", () => {
    const i = lookupEol("jQuery", "1.12.4", NOW)!;
    expect(i.cycle).toBe("1");
    expect(i.isEol).toBe(true);
    expect(i.latest).toBe("1.12.4");
  });

  it("flags EOL PHP 7.4 but not supported PHP 8.4", () => {
    expect(lookupEol("PHP", "7.4.33", NOW)?.isEol).toBe(true);
    expect(lookupEol("PHP", "8.4.2", NOW)?.isEol).toBe(false);
  });

  it("picks the longest matching cycle", () => {
    // 1.27.3 → the "1.27" cycle (not a shorter prefix); past its EOL date.
    expect(lookupEol("nginx", "1.27.3", NOW)?.cycle).toBe("1.27");
    expect(lookupEol("nginx", "1.27.3", NOW)?.isEol).toBe(true);
  });

  it("answers product-level for a single-cycle dead product with no version", () => {
    const i = lookupEol("AngularJS", undefined, NOW)!;
    expect(i.isEol).toBe(true);
  });

  it("maps modern Angular to its own key, distinct from AngularJS", () => {
    const i = lookupEol("Angular", "17.0.2", NOW)!;
    expect(i.product).toBe("angular");
    expect(i.cycle).toBe("17");
    // AngularJS 1.x resolves to the legacy entry, never the modern key.
    expect(lookupEol("AngularJS", "1.8.3", NOW)?.product).toBe("angularjs");
  });

  it("returns undefined for products not in the snapshot", () => {
    expect(lookupEol("Express", "4.18.2", NOW)).toBeUndefined();
  });

  it("maps suffixed framework labels to their EOL key", () => {
    // Fingerprint labels carry a runtime suffix / vendor prefix.
    expect(lookupEol("Django (Python)", "3.2.0", NOW)?.product).toBe("django");
    expect(lookupEol("ASP.NET", "4.0.30319", NOW)?.product).toBe("dotnetfx");
    expect(lookupEol("ASP.NET Core", "8.0.0", NOW)?.product).toBe("dotnet");
  });

  it("needs a version for a multi-cycle product", () => {
    expect(lookupEol("php", undefined, NOW)).toBeUndefined();
  });
});

describe("normalizeProduct hardening", () => {
  it("prototype keys don't crash and yield no EOL", () => {
    expect(enrichEol("__proto__", "1.0")).toBeUndefined();
    expect(enrichEol("constructor", "1.0")).toBeUndefined();
  });
  it("X-AspNet-Version CLR build drives no EOL verdict", () => {
    // 4.0.30319 is the CLR build shared by all .NET FW 4.0–4.8.1 (supported).
    expect(enrichEol("ASP.NET (CLR)", "4.0.30319")).toBeUndefined();
  });
});

describe("enrichEol text", () => {
  it("leads with End-of-life for a dead version and names the latest", () => {
    const s = enrichEol("jQuery", "1.12.4", NOW)!;
    expect(s).toContain("End-of-life");
    expect(s).toContain("latest 1.12.4");
  });

  it("is a plain version note for a supported version", () => {
    const s = enrichEol("PHP", "8.4.2", NOW)!;
    expect(s).toContain("Version info");
    expect(s).not.toContain("End-of-life");
  });

  it("is undefined for an unknown product", () => {
    expect(enrichEol("Express", "4.18.2", NOW)).toBeUndefined();
  });
});
