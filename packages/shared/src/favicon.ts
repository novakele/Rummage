/**
 * Favicon → technology lookup. Pure: the backend fetches /favicon.ico and
 * computes the Shodan-style hash (see crypto/mmh3), then asks us what it is.
 */
import { FAVICON_HASHES } from "./data/favicons";

/** Product/tech a Shodan-style favicon hash identifies, or undefined. */
export function lookupFavicon(hash: number): string | undefined {
  return FAVICON_HASHES[String(hash)];
}
