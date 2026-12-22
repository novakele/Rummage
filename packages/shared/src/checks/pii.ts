/**
 * §12 PII / regulated data (checksum-gated) + §24b "Output handling / PII".
 * Same shape as headers.ts: one `defineCheck` per CHECKS.md row.
 *
 * The whole point of this family is that a bare N-digit number is NOT a finding.
 * Every numeric PII row is gated by a real checksum computed here (Luhn, IBAN
 * mod-97, ABA, VIN check digit, NPI) or by a field-name keyword, so matches are
 * high-confidence instead of regex-only. Redaction: evidence states the TYPE and
 * at most a masked last-4 fragment — never the full PII value.
 */
import { defineCheck } from "../define";
import { hashValue, hasTextBody } from "../helpers";
import type { Check, Observed, QueryParam } from "../types";

// ---------------------------------------------------------------------------
// Checksum validators (pure; no globals)
// ---------------------------------------------------------------------------

/** Luhn mod-10 over a digits-only string (cards, SIN, IMEI, NPI). */
function luhn(s: string): boolean {
  if (s.length === 0) return false;
  let sum = 0;
  let alt = false;
  for (let i = s.length - 1; i >= 0; i--) {
    let d = s.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (alt) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    alt = !alt;
  }
  return sum % 10 === 0;
}

/** ISO 13616 IBAN mod-97 (rearrange, letters→digits, remainder must be 1). */
function ibanValid(iban: string): boolean {
  const s = iban.toUpperCase().replace(/[^0-9A-Z]/g, "");
  if (s.length < 15 || s.length > 34) return false;
  if (!/^[A-Z]{2}[0-9]{2}[0-9A-Z]+$/.test(s)) return false;
  const rearr = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearr.length; i++) {
    const c = rearr.charCodeAt(i);
    const v = c >= 65 ? c - 55 : c - 48; // 'A'->10 … 'Z'->35, '0'->0
    rem = v > 9 ? (rem * 100 + v) % 97 : (rem * 10 + v) % 97;
  }
  return rem === 1;
}

/** US ABA routing: 9 digits, weighted (3,7,1) checksum ≡ 0 (mod 10). */
function abaValid(d: string): boolean {
  if (!/^\d{9}$/.test(d)) return false;
  const n = (i: number): number => d.charCodeAt(i) - 48;
  const sum =
    3 * (n(0) + n(3) + n(6)) + 7 * (n(1) + n(4) + n(7)) + (n(2) + n(5) + n(8));
  return sum % 10 === 0;
}

/** US SSN structural validity (area/group/serial), after the digits are matched. */
function ssnValid(area: number, group: number, serial: number): boolean {
  if (area === 0 || area === 666 || area >= 900) return false;
  return group !== 0 && serial !== 0;
}

/** ISO 3779 VIN check digit (position 9). Excludes I/O/Q by construction. */
function vinValid(vin: string): boolean {
  const s = vin.toUpperCase();
  if (!/^[A-HJ-NPR-Z0-9]{17}$/.test(s)) return false;
  const translit: Record<string, number> = {
    A: 1,
    B: 2,
    C: 3,
    D: 4,
    E: 5,
    F: 6,
    G: 7,
    H: 8,
    J: 1,
    K: 2,
    L: 3,
    M: 4,
    N: 5,
    P: 7,
    R: 9,
    S: 2,
    T: 3,
    U: 4,
    V: 5,
    W: 6,
    X: 7,
    Y: 8,
    Z: 9,
  };
  const weights = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2];
  let sum = 0;
  for (let i = 0; i < 17; i++) {
    const ch = s[i]!;
    const v = ch >= "0" && ch <= "9" ? ch.charCodeAt(0) - 48 : translit[ch];
    if (v === undefined) return false;
    sum += v * weights[i]!;
  }
  const rem = sum % 11;
  const check = rem === 10 ? "X" : String(rem);
  return s[8] === check;
}

/** NPI: Luhn over the CMS "80840" prefix + the 10-digit NPI. */
function npiValid(d: string): boolean {
  return /^\d{10}$/.test(d) && luhn("80840" + d);
}

// ---------------------------------------------------------------------------
// Scanning helpers
// ---------------------------------------------------------------------------

/** All scannable text: response body first (exposure), then request body + query. */
function text(o: Observed): string {
  return [o.resBody, o.reqBody, ...o.query.map((q) => q.value)]
    .filter((s) => s !== "")
    .join("\n");
}

/** key=value / "key":"value" pairs from query + bodies, for keyword-gated rows. */
// A quoted value may contain spaces (e.g. "046 454 286"); an unquoted one stops
// at the first delimiter/space.
const KEY_RE =
  /["']?([\w.-]{1,40})["']?\s*[:=]\s*(?:"([^"]{1,80})"|'([^']{1,80})'|([^"'&,}\]\s]{1,80}))/g;
function keyed(o: Observed): QueryParam[] {
  const out: QueryParam[] = o.query.map((q) => ({
    name: q.name,
    value: q.value,
  }));
  for (const body of [o.resBody, o.reqBody]) {
    if (body === "") continue;
    for (const m of body.matchAll(KEY_RE))
      out.push({ name: m[1]!, value: (m[2] ?? m[3] ?? m[4])! });
  }
  return out;
}
function byKey(o: Observed, keyRe: RegExp): QueryParam[] {
  return keyed(o).filter((p) => keyRe.test(p.name));
}

/** Any PII check is worth running only if there is request/response text to scan. */
const hasContent = (o: Observed): boolean =>
  o.query.length > 0 || o.reqBody !== "" || hasTextBody(o);

/** Last 4 digits of a value, for redaction-safe evidence ("…1111"). */
function last4(v: string): string {
  const d = v.replace(/\D/g, "");
  return d.length >= 4 ? d.slice(-4) : d;
}

/** Card context near a digit run that marks it a likely PAN, not just a long id. */
const CARD_CONTEXT =
  /(?:\bcc\b|\bpan\b|card|credit|debit|payment|account[\s_-]?(?:no|num|number))/i;

/**
 * Candidate PANs: 13–19 digit runs (single space/hyphen separators) that pass
 * Luhn AND are either written in grouped card format or sit right after card
 * context. Luhn + a brand prefix alone matches ~1 in 10 of ANY long numeric id
 * (order ids, snowflakes, big ints), so a bare run with no card context is
 * dropped — precision over recall for this confirmed-tier check. The boundaries
 * also exclude letters so a digit run inside an alnum token (e.g. a trace id)
 * can't match. shortcut: drops bare unformatted PANs with no nearby keyword;
 * add a separate low-confidence check if recall on those matters.
 */
function pans(t: string): string[] {
  const out: string[] = [];
  for (const m of t.matchAll(
    /(?<![A-Za-z0-9])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])/g,
  )) {
    const d = m[0].replace(/[ -]/g, "");
    if (d.length < 13 || d.length > 19 || !luhn(d)) continue;
    const grouped = /[ -]/.test(m[0]);
    const before = t.slice(Math.max(0, (m.index ?? 0) - 24), m.index);
    if (grouped || CARD_CONTEXT.test(before)) out.push(d);
  }
  return out;
}

/** Brand of a Luhn-valid PAN, or undefined (brand prefix is a second gate). */
function cardBrand(d: string): string | undefined {
  if (/^4\d{12}(?:\d{3})?(?:\d{3})?$/.test(d)) return "Visa";
  if (/^(?:5[1-5]\d{14}|2(?:2[2-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(d))
    return "Mastercard";
  if (/^3[47]\d{13}$/.test(d)) return "American Express";
  if (/^6(?:011|5\d{2}|4[4-9]\d|22(?:1[2-9]|[2-8]\d|9[01]))\d{12}$/.test(d))
    return "Discover";
  if (/^3(?:0[0-5]|[68]\d)\d{11}$/.test(d)) return "Diners Club";
  if (/^(?:2131|1800|35\d{3})\d{11}$/.test(d)) return "JCB";
  return undefined;
}

// Bounded quantifiers (RFC max local-part 64, domain 255, TLD) so a long
// alnum run with no '@' can't backtrack O(n²) and hang the scan on big bodies.
const EMAIL_RE = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}/g;

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

export const piiChecks: Check[] = [
  // §12.126 — Credit-card PAN (brand + Luhn).
  defineCheck(
    {
      id: "pii-credit-card",
      title: "Credit-card number (PAN) exposed",
      tier: "confirmed",
      cwe: ["CWE-311"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        for (const d of pans(text(o))) {
          const brand = cardBrand(d);
          if (brand === undefined) continue;
          emit({
            dedupe: hashValue(d),
            confidence: "high",
            title: `${brand} card number (PAN) exposed`,
            evidence: `${brand} card number (…${d.slice(-4)}) in a response/parameter (Luhn-valid).`,
          });
        }
      },
    },
  ),

  // §12.127 — PAN together with a CVV field (PCI).
  defineCheck(
    {
      id: "pii-pan-cvv",
      title: "Card PAN and CVV present together",
      tier: "confirmed",
      cwe: ["CWE-311"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        if (!pans(text(o)).some((d) => cardBrand(d) !== undefined)) return;
        const cvv = byKey(
          o,
          /^(?:cvv2?|cvc2?|cvn|csc|security_?code|card_?verif\w*)$/i,
        ).find((p) => /^\d{3,4}$/.test(p.value));
        if (cvv)
          emit({
            dedupe: "pan+cvv",
            confidence: "high",
            evidence:
              "A Luhn-valid card PAN and a CVV/CVC field appear together (PCI-DSS violation).",
          });
      },
    },
  ),

  // §12.128 — Magstripe track 1/2 data.
  defineCheck(
    {
      id: "pii-magstripe",
      title: "Magnetic-stripe track data exposed",
      tier: "confirmed",
      cwe: ["CWE-311"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        // Exclude the '^' field separator from the name/data classes so a long
        // '^' run can't backtrack O(n²) across the two [^?%;]* groups.
        const re = /%B(\d{12,19})\^[^?%;^]*\^[^?%;^]*\?|;(\d{12,19})=\d{8,}\?/g;
        for (const m of text(o).matchAll(re)) {
          const pan = m[1] ?? m[2] ?? "";
          if (!luhn(pan)) continue;
          emit({
            dedupe: hashValue(pan),
            confidence: "high",
            evidence: `Payment-card magstripe track data (PAN …${pan.slice(-4)}).`,
          });
        }
      },
    },
  ),

  // §12.129 — US SSN (format + structural validity), keyword-gated.
  defineCheck(
    {
      id: "pii-us-ssn",
      title: "US Social Security Number exposed",
      tier: "candidate",
      cwe: ["CWE-359"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        for (const p of byKey(o, /ssn|social.?security/i)) {
          const m = /^(\d{3})-?(\d{2})-?(\d{4})$/.exec(p.value.trim());
          if (!m) continue;
          if (!ssnValid(+m[1]!, +m[2]!, +m[3]!)) continue;
          emit({
            dedupe: hashValue(p.value),
            confidence: "medium",
            title: `US SSN exposed in '${p.name}' field`,
            evidence: `US SSN (…${m[3]!}) in an \`${p.name}\` field.`,
          });
        }
      },
    },
  ),

  // §12.130 — Canadian SIN (9 digits + Luhn), keyword-gated.
  defineCheck(
    {
      id: "pii-canadian-sin",
      title: "Canadian SIN exposed",
      tier: "candidate",
      cwe: ["CWE-359"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        for (const p of byKey(o, /\bsin\b|social.?insurance/i)) {
          const d = p.value.replace(/[ -]/g, "");
          if (!/^\d{9}$/.test(d) || !luhn(d)) continue;
          emit({
            dedupe: hashValue(d),
            confidence: "medium",
            title: `Canadian SIN exposed in '${p.name}' field`,
            evidence: `Canadian SIN (…${d.slice(-4)}) in a \`${p.name}\` field (Luhn-valid).`,
          });
        }
      },
    },
  ),

  // §12.131 — IBAN (country + mod-97). mod-97 alone false-passes ~1% of
  // 2-letter-prefixed IDs (SKUs/base36), so this is candidate (default-off).
  defineCheck(
    {
      id: "pii-iban",
      title: "IBAN bank account number exposed",
      tier: "candidate",
      cwe: ["CWE-359"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        for (const m of text(o).matchAll(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g)) {
          const iban = m[0];
          if (!ibanValid(iban)) continue;
          emit({
            dedupe: hashValue(iban),
            confidence: "high",
            title: `IBAN bank account exposed (${iban.slice(0, 2)})`,
            evidence: `IBAN (${iban.slice(0, 2)}…${iban.slice(-4)}) in a response/parameter (mod-97 valid).`,
          });
        }
      },
    },
  ),

  // §12.132 — US routing/ABA (9 digits + ABA checksum), keyword-gated.
  defineCheck(
    {
      id: "pii-us-routing",
      title: "US bank routing (ABA) number exposed",
      tier: "candidate",
      cwe: ["CWE-359"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        for (const p of byKey(o, /routing|\baba\b|\brtn\b|transit/i)) {
          const d = p.value.replace(/[ -]/g, "");
          if (!abaValid(d)) continue;
          emit({
            dedupe: hashValue(d),
            confidence: "medium",
            title: `US routing (ABA) number in '${p.name}' field`,
            evidence: `US routing number (…${d.slice(-4)}) in a \`${p.name}\` field (ABA checksum valid).`,
          });
        }
      },
    },
  ),

  // §12.133 — Bulk email exposure (export/enumeration), not single addresses.
  defineCheck(
    {
      id: "pii-email-bulk",
      title: "Bulk email addresses in one response",
      tier: "info",
      cwe: ["CWE-359"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: (o) => hasTextBody(o),
      run: ({ o, emit }) => {
        const set = new Set<string>();
        for (const m of o.resBody.matchAll(EMAIL_RE))
          set.add(m[0].toLowerCase());
        if (set.size >= 8)
          emit({
            dedupe: hashValue(o.path),
            confidence: "low",
            title: `${set.size} email addresses in one response`,
            evidence: `${set.size} distinct email addresses in one response (possible bulk/export exposure).`,
          });
      },
    },
  ),

  // §12.134 — Phone number, keyword-gated (row notes high FP).
  defineCheck(
    {
      id: "pii-phone",
      title: "Phone number exposed",
      tier: "info",
      cwe: ["CWE-359"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        for (const p of byKey(o, /phone|mobile|\btel\b|\bfax\b|msisdn/i)) {
          const v = p.value.trim();
          if (!/^\+?[\d\s().-]{7,}$/.test(v)) continue;
          const digits = v.replace(/\D/g, "");
          if (digits.length < 10 || digits.length > 15) continue;
          emit({
            dedupe: hashValue(digits),
            confidence: "low",
            title: `Phone number in '${p.name}' field`,
            evidence: `Phone number (…${digits.slice(-4)}) in a \`${p.name}\` field.`,
          });
        }
      },
    },
  ),

  // §12.135 — Passport / government ID, keyword-gated.
  defineCheck(
    {
      id: "pii-passport",
      title: "Passport / government ID exposed",
      tier: "candidate",
      cwe: ["CWE-359"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        for (const p of byKey(
          o,
          /passport|national_?id|gov(?:ernment)?_?id/i,
        )) {
          const v = p.value.trim();
          if (!/^[A-Za-z0-9]{5,15}$/.test(v)) continue;
          emit({
            dedupe: hashValue(v),
            confidence: "medium",
            title: `Passport / government ID in '${p.name}' field`,
            evidence: `Passport/government ID (…${v.slice(-4)}) in a \`${p.name}\` field.`,
          });
        }
      },
    },
  ),

  // §12.136 — Date of birth, keyword-gated.
  defineCheck(
    {
      id: "pii-dob",
      title: "Date of birth exposed",
      tier: "candidate",
      cwe: ["CWE-359"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        for (const p of byKey(
          o,
          /\bdob\b|birth.?date|date.?of.?birth|birthday/i,
        )) {
          const v = p.value.trim();
          if (
            !/^\d{4}-\d{1,2}-\d{1,2}$/.test(v) &&
            !/^\d{1,2}[/-]\d{1,2}[/-]\d{2,4}$/.test(v)
          )
            continue;
          emit({
            dedupe: hashValue(v),
            confidence: "medium",
            title: `Date of birth in '${p.name}' field`,
            evidence: `Date of birth in a \`${p.name}\` field.`,
          });
        }
      },
    },
  ),

  // §12.137 — Health data markers (MRN/patient_id/NPI/ICD-10), keyword-gated.
  defineCheck(
    {
      id: "pii-health",
      title: "Health data identifier exposed",
      tier: "candidate",
      cwe: ["CWE-359"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        for (const p of byKey(
          o,
          /\bmrn\b|patient_?id|\bnpi\b|\bicd10?\b|diagnosis/i,
        )) {
          const v = p.value.trim();
          if (v === "") continue;
          const isNpi = /npi/i.test(p.name);
          if (isNpi && !npiValid(v.replace(/\D/g, ""))) continue;
          emit({
            dedupe: hashValue(`${p.name}:${v}`),
            confidence: isNpi ? "high" : "medium",
            title: `${isNpi ? "Provider NPI" : "Health identifier"} in '${p.name}' field`,
            evidence: isNpi
              ? `Provider NPI (…${last4(v)}) in an \`${p.name}\` field (checksum valid).`
              : `Health identifier in a \`${p.name}\` field.`,
          });
        }
      },
    },
  ),

  // §12.138 — Precise geolocation (lat + lng, ≥4 decimals), keyword-gated.
  defineCheck(
    {
      id: "pii-geolocation",
      title: "Precise geolocation exposed",
      tier: "info",
      cwe: ["CWE-359"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        const precise = (re: RegExp, max: number): boolean =>
          byKey(o, re).some((p) => {
            const m = /^-?(\d{1,3})\.\d{4,}$/.exec(p.value.trim());
            return m !== null && +m[1]! <= max;
          });
        if (
          precise(/^lat(?:itude)?$/i, 90) &&
          precise(/^(?:lng|lon|long|longitude)$/i, 180)
        )
          emit({
            dedupe: hashValue(o.path),
            confidence: "low",
            evidence: "Precise latitude/longitude (≥4 decimals) in user data.",
          });
      },
    },
  ),

  // §12.139 — MAC address / IMEI.
  defineCheck(
    {
      id: "pii-mac-imei",
      title: "Device identifier (MAC / IMEI) exposed",
      tier: "info",
      cwe: ["CWE-359"],
      owasp: "A01:2021 Broken Access Control",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        for (const m of text(o).matchAll(
          /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g,
        )) {
          const mac = m[0].toLowerCase();
          const hex = mac.replace(/[:-]/g, "");
          if (hex === "000000000000" || hex === "ffffffffffff") continue;
          emit({
            dedupe: hashValue(hex),
            confidence: "low",
            evidence: `MAC address (…${mac.slice(-5)}) in a response/parameter.`,
          });
        }
        for (const p of byKey(o, /imei/i)) {
          const d = p.value.replace(/[ -]/g, "");
          if (!/^\d{15}$/.test(d) || !luhn(d)) continue;
          emit({
            dedupe: hashValue(d),
            confidence: "low",
            title: `IMEI in '${p.name}' field`,
            evidence: `IMEI (…${d.slice(-4)}) in an \`${p.name}\` field (Luhn-valid).`,
          });
        }
      },
    },
  ),

  // §24b.315 — CSV/formula injection in an export.
  defineCheck(
    {
      id: "pii-csv-injection",
      title: "Formula injection in CSV export",
      tier: "candidate",
      cwe: ["CWE-1236"],
      owasp: "A03:2021 Injection",
    },
    {
      when: (o) =>
        o.resBody !== "" &&
        (o.mime === "text/csv" ||
          o.mime === "application/csv" ||
          o.mime === "text/comma-separated-values"),
      run: ({ o, emit }) => {
        // shortcut: naive comma-split (no RFC-4180 quote handling); upgrade if
        // quoted cells with embedded commas cause misses.
        for (const line of o.resBody.split(/\r?\n/)) {
          for (const raw of line.split(",")) {
            const cell = raw.trim().replace(/^["']|["']$/g, "");
            const c0 = cell[0];
            if (c0 === undefined) continue;
            const risky =
              c0 === "=" ||
              c0 === "@" ||
              c0 === "\t" ||
              c0 === "\r" ||
              ((c0 === "+" || c0 === "-") &&
                cell.length > 1 &&
                !/[\d.]/.test(cell[1]!));
            if (!risky) continue;
            emit({
              // Per endpoint: the risky cell content differs between export runs,
              // so hashing it re-reported the same un-neutralized export.
              dedupe: hashValue(o.path),
              confidence: "medium",
              title: `CSV export cell starts with formula character '${c0}'`,
              evidence: `CSV export cell begins with a formula character (\`${c0}\`) — spreadsheet formula injection.`,
            });
            return; // one finding per export is enough
          }
        }
      },
    },
  ),

  // §24b.316 — Reflected File Download (executable filename + reflected input).
  defineCheck(
    {
      id: "pii-reflected-file-download",
      title: "Reflected File Download (RFD) shape",
      tier: "candidate",
      cwe: ["CWE-494"],
      owasp: "A03:2021 Injection",
    },
    {
      when: (o) => o.resHeaders.has("content-disposition"),
      run: ({ o, emit }) => {
        const cd = o.resHeaders.get("content-disposition") ?? "";
        if (!/attachment/i.test(cd)) return;
        const fm = /filename\*?=(?:"([^"]+)"|([^;]+))/i.exec(cd);
        const fn = (fm?.[1] ?? fm?.[2] ?? "").trim();
        if (!/\.(?:bat|cmd|com|exe|scr|ps1|vbs|hta)(?:$|["; ])/i.test(fn))
          return;
        const reflected = o.query.some(
          (q) =>
            q.value.length >= 2 &&
            (fn.includes(q.value) || o.resBody.includes(q.value)),
        );
        if (!reflected) return;
        emit({
          // RFD is an endpoint property; the filename embeds reflected input that
          // varies per request, so key on the path, not the filename.
          dedupe: hashValue(o.path),
          confidence: "medium",
          title: `Reflected File Download via '${fn}'`,
          evidence:
            "Attachment with an executable filename reflects request input (Reflected File Download).",
        });
      },
    },
  ),

  // §24b.317 — One-time / magic-link token in the URL.
  defineCheck(
    {
      id: "pii-one-time-token-url",
      title: "One-time token in URL",
      tier: "candidate",
      cwe: ["CWE-598"],
      owasp: "A07:2021 Identification and Authentication Failures",
    },
    {
      run: ({ o, emit }) => {
        const nameRe =
          /reset|verify|confirm|invit|activat|magic|one.?time|\botp\b|unsubscribe/i;
        // Token-like value: ≥8 chars with both a digit and a letter — rejects
        // benign names like `?invitation_source=newsletter`.
        const tokenLike = (v: string): boolean =>
          v.length >= 8 && /\d/.test(v) && /[a-zA-Z]/.test(v);
        for (const q of o.query) {
          if (!nameRe.test(q.name) || !tokenLike(q.value)) continue;
          emit({
            // Per param name: the token value is unique every request (reset/verify
            // links), so value-keying spammed one finding per link issued.
            dedupe: hashValue(q.name),
            confidence: "medium",
            title: `One-time token in URL parameter '${q.name}'`,
            evidence: `One-time/magic-link token in URL (\`${q.name}\`) — leaks via logs/history/Referer.`,
          });
        }
        const ref = o.reqHeaders.get("referer");
        if (
          ref !== undefined &&
          /[?&](?:reset|verify|confirm|invit|activat|otp)[\w]*=[^&\s]{8,}/i.test(
            ref,
          )
        )
          emit({
            dedupe: "referer-token",
            confidence: "medium",
            evidence:
              "One-time token carried in the outbound `Referer` header.",
          });
      },
    },
  ),

  // §24b.318 — Sensitive custom auth header over cleartext.
  defineCheck(
    {
      id: "pii-auth-header-cleartext",
      title: "Custom auth header over plain HTTP",
      tier: "confirmed",
      cwe: ["CWE-319"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: (o) => !o.tls,
      run: ({ o, emit }) => {
        const names = [
          "x-api-key",
          "apikey",
          "api-key",
          "x-auth-token",
          "x-access-token",
          "x-session-token",
        ];
        for (const name of names) {
          const v = o.reqHeaders.get(name);
          if (v === undefined || v === "") continue;
          emit({
            // Per header name: the token value rotates per session; the issue is
            // "this header crosses HTTP on this host".
            dedupe: hashValue(name),
            confidence: "high",
            title: `'${name}' header sent over plain HTTP`,
            evidence: `\`${name}\` sent over plain HTTP (credential in cleartext).`,
          });
        }
      },
    },
  ),

  // §24b.319 — Additional regulated PII (VIN check-digit, EIN/VAT/TIN, biometrics).
  defineCheck(
    {
      id: "pii-additional-regulated",
      title: "Additional regulated identifier exposed",
      tier: "candidate",
      cwe: ["CWE-359"],
      owasp: "A02:2021 Cryptographic Failures",
    },
    {
      when: hasContent,
      run: ({ o, emit }) => {
        const t = text(o);
        for (const m of t.matchAll(
          /(?<![A-Z0-9])[A-HJ-NPR-Z0-9]{17}(?![A-Z0-9])/g,
        )) {
          if (!vinValid(m[0])) continue;
          emit({
            dedupe: hashValue(m[0]),
            confidence: "high",
            evidence: `Vehicle Identification Number (…${m[0].slice(-4)}) exposed (check-digit valid).`,
          });
        }
        for (const p of byKey(
          o,
          /\bein\b|tax_?id|employer_?id|\bvat\b|\btin\b/i,
        )) {
          if (!/^[A-Za-z]{0,2}\d{2}-?\d{6,9}$/.test(p.value.trim())) continue;
          emit({
            dedupe: hashValue(p.value),
            confidence: "medium",
            title: `Tax identifier (EIN/VAT/TIN) in '${p.name}' field`,
            evidence: `Tax identifier (EIN/VAT/TIN, …${last4(p.value)}) in a \`${p.name}\` field.`,
          });
        }
        for (const p of byKey(
          o,
          /faceprint|voiceprint|biometric|fingerprint_?template/i,
        )) {
          if (p.value === "") continue;
          emit({
            dedupe: hashValue(`${p.name}:${p.value}`),
            confidence: "medium",
            title: `Biometric template reference in '${p.name}' field`,
            evidence: `Biometric template reference in a \`${p.name}\` field.`,
          });
        }
      },
    },
  ),
];
