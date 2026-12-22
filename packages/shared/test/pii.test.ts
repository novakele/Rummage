import { describe, expect, it } from "vitest";

import { observe, type RawExchange, scan } from "../src";
import { piiChecks } from "../src/checks/pii";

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
    resHeaders: { "Content-Type": ["application/json"] },
    resBody: "",
    ...p,
  };
}
const ids = (r: RawExchange): string[] =>
  scan(observe(r), piiChecks).map((f) => f.checkId);

// All made-up values; every numeric one carries a checksum computed by hand.

describe("§12.126 credit card", () => {
  it("fires on a Luhn-valid Visa PAN", () => {
    expect(ids(ex({ resBody: '{"card":"4111111111111111"}' }))).toContain(
      "pii-credit-card",
    );
  });
  it("does NOT fire on a 16-digit number that fails Luhn", () => {
    expect(ids(ex({ resBody: '{"card":"4111111111111112"}' }))).not.toContain(
      "pii-credit-card",
    );
  });
  it("does NOT fire on a Luhn-valid number with no card brand", () => {
    // 123456780 is only 9 digits; a non-brand 16-digit is rejected by cardBrand.
    expect(ids(ex({ resBody: '{"n":"1234567812345670"}' }))).not.toContain(
      "pii-credit-card",
    );
  });
  // FP guard: Luhn + a brand prefix alone matches ~1 in 10 of any long numeric
  // id, so a bare run with no grouping and no card context must NOT fire.
  it("does NOT fire on a bare Luhn-valid numeric id (no card context)", () => {
    expect(ids(ex({ resBody: '{"orderId":"4000000000000002"}' }))).not.toContain(
      "pii-credit-card",
    );
  });
  it("does NOT fire on a PAN-looking run inside an alnum token", () => {
    expect(ids(ex({ resBody: '{"trace":"ref4111111111111111x"}' }))).not.toContain(
      "pii-credit-card",
    );
  });
  it("fires on a grouped PAN even without a keyword", () => {
    expect(ids(ex({ resBody: "pay 4111 1111 1111 1111 now" }))).toContain(
      "pii-credit-card",
    );
  });
});

describe("§12.127 PAN + CVV", () => {
  it("fires when PAN and CVV are present together", () => {
    expect(
      ids(ex({ resBody: '{"pan":"4111111111111111","cvv":"123"}' })),
    ).toContain("pii-pan-cvv");
  });
  it("does NOT fire on a PAN alone", () => {
    expect(ids(ex({ resBody: '{"pan":"4111111111111111"}' }))).not.toContain(
      "pii-pan-cvv",
    );
  });
});

describe("§12.128 magstripe", () => {
  it("fires on track data with a Luhn-valid PAN", () => {
    expect(
      ids(ex({ resBody: "%B4111111111111111^DOE/JOHN^25121010000000000?" })),
    ).toContain("pii-magstripe");
  });
  it("does NOT fire when the track PAN fails Luhn", () => {
    expect(
      ids(ex({ resBody: "%B4111111111111112^DOE/JOHN^2512?" })),
    ).not.toContain("pii-magstripe");
  });
});

describe("§12.129 US SSN", () => {
  it("fires on a valid keyword-gated SSN", () => {
    expect(ids(ex({ resBody: '{"ssn":"123-45-6789"}' }))).toContain(
      "pii-us-ssn",
    );
  });
  it("does NOT fire on an invalid area (000)", () => {
    expect(ids(ex({ resBody: '{"ssn":"000-12-3456"}' }))).not.toContain(
      "pii-us-ssn",
    );
  });
  it("does NOT fire on a random 9-digit number with no ssn keyword", () => {
    expect(ids(ex({ resBody: '{"account":"987654321"}' }))).not.toContain(
      "pii-us-ssn",
    );
  });
});

describe("§12.130 Canadian SIN", () => {
  it("fires on a Luhn-valid SIN", () => {
    expect(ids(ex({ resBody: '{"sin":"046 454 286"}' }))).toContain(
      "pii-canadian-sin",
    );
  });
  it("does NOT fire when Luhn fails", () => {
    expect(ids(ex({ resBody: '{"sin":"046454287"}' }))).not.toContain(
      "pii-canadian-sin",
    );
  });
});

describe("§12.131 IBAN", () => {
  it("fires on a mod-97-valid IBAN", () => {
    expect(
      ids(ex({ resBody: "IBAN GB82WEST12345698765432 on file" })),
    ).toContain("pii-iban");
  });
  it("does NOT fire when the IBAN checksum is wrong", () => {
    expect(
      ids(ex({ resBody: "IBAN GB82WEST12345698765433 on file" })),
    ).not.toContain("pii-iban");
  });
});

describe("§12.132 US routing/ABA", () => {
  it("fires on an ABA-valid routing number", () => {
    expect(ids(ex({ resBody: '{"routing_number":"123456780"}' }))).toContain(
      "pii-us-routing",
    );
  });
  it("does NOT fire when the ABA checksum is wrong", () => {
    expect(
      ids(ex({ resBody: '{"routing_number":"123456781"}' })),
    ).not.toContain("pii-us-routing");
  });
});

describe("§12.133 bulk email", () => {
  it("fires on a bulk export of emails", () => {
    const many = Array.from({ length: 8 }, (_, i) => `user${i}@corp.test`).join(
      " ",
    );
    expect(ids(ex({ resBody: many }))).toContain("pii-email-bulk");
  });
  it("does NOT fire on a couple of emails", () => {
    expect(ids(ex({ resBody: "a@x.test b@x.test" }))).not.toContain(
      "pii-email-bulk",
    );
  });
});

describe("§12.134 phone", () => {
  it("fires on a keyword-gated phone", () => {
    expect(ids(ex({ resBody: '{"phone":"+14155550123"}' }))).toContain(
      "pii-phone",
    );
  });
  it("does NOT fire on the same digits with no phone keyword", () => {
    expect(ids(ex({ resBody: '{"account":"4155550123"}' }))).not.toContain(
      "pii-phone",
    );
  });
});

describe("§12.135 passport", () => {
  it("fires on a keyword-gated passport value", () => {
    expect(ids(ex({ resBody: '{"passport":"X1234567"}' }))).toContain(
      "pii-passport",
    );
  });
  it("does NOT fire with no passport keyword", () => {
    expect(ids(ex({ resBody: '{"name":"John"}' }))).not.toContain(
      "pii-passport",
    );
  });
});

describe("§12.136 date of birth", () => {
  it("fires on a dob field with a date", () => {
    expect(ids(ex({ resBody: '{"dob":"1990-05-21"}' }))).toContain("pii-dob");
  });
  it("does NOT fire on a non-dob date field", () => {
    expect(ids(ex({ resBody: '{"created":"2020-01-01"}' }))).not.toContain(
      "pii-dob",
    );
  });
});

describe("§12.137 health", () => {
  it("fires on an MRN field", () => {
    expect(ids(ex({ resBody: '{"mrn":"A12345"}' }))).toContain("pii-health");
  });
  it("fires on a checksum-valid NPI", () => {
    expect(ids(ex({ resBody: '{"npi":"1234567893"}' }))).toContain(
      "pii-health",
    );
  });
  it("does NOT fire on an invalid NPI", () => {
    expect(ids(ex({ resBody: '{"npi":"1234567890"}' }))).not.toContain(
      "pii-health",
    );
  });
});

describe("§12.138 geolocation", () => {
  it("fires on precise lat+lng", () => {
    expect(
      ids(ex({ resBody: '{"lat":"45.50171","lng":"-73.56731"}' })),
    ).toContain("pii-geolocation");
  });
  it("does NOT fire on coarse coordinates", () => {
    expect(ids(ex({ resBody: '{"lat":"45","lng":"-73"}' }))).not.toContain(
      "pii-geolocation",
    );
  });
});

describe("§12.139 MAC / IMEI", () => {
  it("fires on a MAC address", () => {
    expect(ids(ex({ resBody: "device de:ad:be:ef:00:01 online" }))).toContain(
      "pii-mac-imei",
    );
  });
  it("does NOT fire on the all-zero MAC", () => {
    expect(ids(ex({ resBody: "00:00:00:00:00:00" }))).not.toContain(
      "pii-mac-imei",
    );
  });
  it("fires on a Luhn-valid IMEI", () => {
    expect(ids(ex({ resBody: '{"imei":"490154203237518"}' }))).toContain(
      "pii-mac-imei",
    );
  });
  it("does NOT fire on an invalid IMEI", () => {
    expect(ids(ex({ resBody: '{"imei":"490154203237519"}' }))).not.toContain(
      "pii-mac-imei",
    );
  });
});

describe("§24b.315 CSV injection", () => {
  const csv = (body: string): RawExchange =>
    ex({ resHeaders: { "Content-Type": ["text/csv"] }, resBody: body });
  it("fires on a formula cell", () => {
    expect(ids(csv("name,note\nAlice,=IMPORTX('http://x')"))).toContain(
      "pii-csv-injection",
    );
  });
  it("does NOT fire on a plain negative number", () => {
    expect(ids(csv("x,y\n1,-5"))).not.toContain("pii-csv-injection");
  });
});

describe("§24b.316 reflected file download", () => {
  it("fires on an executable attachment reflecting input", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/dl?file=setup",
          resHeaders: {
            "Content-Type": ["application/octet-stream"],
            "Content-Disposition": ['attachment; filename="setup.bat"'],
          },
        }),
      ),
    ).toContain("pii-reflected-file-download");
  });
  it("does NOT fire on a benign pdf attachment", () => {
    expect(
      ids(
        ex({
          url: "https://shop.test/dl?file=report",
          resHeaders: {
            "Content-Disposition": ['attachment; filename="report.pdf"'],
          },
        }),
      ),
    ).not.toContain("pii-reflected-file-download");
  });
});

describe("§24b.317 one-time token in URL", () => {
  it("fires on a reset token in the query", () => {
    expect(
      ids(ex({ url: "https://shop.test/reset?reset_token=abcdef12345678" })),
    ).toContain("pii-one-time-token-url");
  });
  it("does NOT fire on an ordinary query param", () => {
    expect(ids(ex({ url: "https://shop.test/p?page=2" }))).not.toContain(
      "pii-one-time-token-url",
    );
  });
});

describe("§24b.318 custom auth header over cleartext", () => {
  it("fires on X-Api-Key over http", () => {
    expect(
      ids(
        ex({ tls: false, reqHeaders: { "X-Api-Key": ["supersecretvalue"] } }),
      ),
    ).toContain("pii-auth-header-cleartext");
  });
  it("does NOT fire over https", () => {
    expect(
      ids(ex({ tls: true, reqHeaders: { "X-Api-Key": ["supersecretvalue"] } })),
    ).not.toContain("pii-auth-header-cleartext");
  });
});

describe("§24b.319 additional regulated", () => {
  it("fires on a VIN with a valid check digit", () => {
    expect(ids(ex({ resBody: "vin 1M8GDM9AXKP042788" }))).toContain(
      "pii-additional-regulated",
    );
  });
  it("does NOT fire on a VIN with a wrong check digit", () => {
    expect(ids(ex({ resBody: "vin 1M8GDM9AXKP042789" }))).not.toContain(
      "pii-additional-regulated",
    );
  });
  it("fires on a keyword-gated tax id", () => {
    expect(ids(ex({ resBody: '{"tax_id":"12-3456789"}' }))).toContain(
      "pii-additional-regulated",
    );
  });
});
