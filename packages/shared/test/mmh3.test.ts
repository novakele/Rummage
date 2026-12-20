import { describe, expect, it } from "vitest";

import { faviconHash, lookupFavicon, murmur3_32, utf8Bytes } from "../src";

// Ground truth from Python `mmh3` 5.3.2 (the library Shodan/FavFreak use).
describe("murmur3_32 (known vectors)", () => {
  it("empty string is 0", () => {
    expect(murmur3_32([])).toBe(0);
  });
  it("'foo' is -156908512 (signed)", () => {
    expect(murmur3_32(utf8Bytes("foo"))).toBe(-156908512);
  });
  it("'hello' is 613153351", () => {
    expect(murmur3_32(utf8Bytes("hello"))).toBe(613153351);
  });
});

describe("faviconHash (Shodan-style)", () => {
  it("matches mmh3.hash(base64.encodebytes(b'foobar'))", () => {
    // Python: mmh3.hash(base64.encodebytes(b"foobar")) == -884553628
    expect(faviconHash(utf8Bytes("foobar"))).toBe(-884553628);
  });
});

describe("lookupFavicon", () => {
  it("resolves a known hash to its product", () => {
    expect(lookupFavicon(116323821)).toBe("spring-boot");
    expect(lookupFavicon(-297069493)).toBe("apache-tomcat");
  });
  it("is undefined for an unknown hash", () => {
    expect(lookupFavicon(12345)).toBeUndefined();
  });
});
