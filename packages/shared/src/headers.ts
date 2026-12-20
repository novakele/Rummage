import type { HeaderMap } from "./types";

/** Build a case-insensitive HeaderMap from a raw multimap. */
export function headerMap(record: Record<string, string[]>): HeaderMap {
  const map = new Map<string, string[]>();
  for (const [k, v] of Object.entries(record)) {
    const lk = k.toLowerCase();
    const arr = map.get(lk) ?? [];
    for (const val of v) arr.push(val);
    map.set(lk, arr);
  }
  return {
    get(name) {
      return map.get(name.toLowerCase())?.[0];
    },
    all(name) {
      return map.get(name.toLowerCase()) ?? [];
    },
    has(name) {
      return map.has(name.toLowerCase());
    },
    entries() {
      const out: Array<[string, string]> = [];
      for (const [k, vals] of map) for (const v of vals) out.push([k, v]);
      return out;
    },
  };
}
