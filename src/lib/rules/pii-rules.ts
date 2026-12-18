/**
 * Deterministic Personal Identifiable Information (PII) & Privacy Detectors (#2837)
 *
 * Scans added lines across code, JSON/YAML/CSV fixtures, seed scripts, and configs for:
 *  1. Payment card numbers validated via Luhn checksum (`SEC_PII_PAYMENT_CARD`)
 *  2. Indian Aadhaar numbers validated via Verhoeff checksum (`SEC_PII_AADHAAR`)
 *  3. US Social Security Numbers following SSA area/group/serial rules (`SEC_PII_US_SSN`)
 *
 * Excludes well-known test numbers (e.g., Stripe/Braintree test cards, UIDAI dummy
 * numbers, `123-45-6789`) and values inside obvious placeholder context, masks PII
 * values in reported snippets, maps findings to the `privacy` category, and supports
 * configurable severity and disabling through `.secureflow.json`.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import { normalizeSeverity, type Severity } from "@/lib/severity";

export const PII_RULE_IDS = {
  PAYMENT_CARD: "SEC_PII_PAYMENT_CARD",
  AADHAAR: "SEC_PII_AADHAAR",
  US_SSN: "SEC_PII_US_SSN",
} as const;

export type PiiRuleId = (typeof PII_RULE_IDS)[keyof typeof PII_RULE_IDS];

export const PII_PRIVACY_CATEGORY = "privacy";
export const DEFAULT_PII_SEVERITY: Severity = "HIGH";

export interface PiiRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  severity?: Severity | string;
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

// Well-known test / sandbox payment card numbers (exact digit strings)
const KNOWN_TEST_CARD_NUMBERS = new Set<string>([
  "4242424242424242", // Stripe / Braintree Visa
  "4000000000000002", // Stripe Visa decline
  "4000056655665556", // Stripe Visa
  "4111111111111111", // Classic test Visa
  "4012888888881881", // Braintree / Authorize.Net Visa
  "4222222222222", // 13-digit test Visa
  "4444333322221111", // Test Visa
  "5555555555554444", // Stripe / Braintree Mastercard
  "5105105105105100", // Mastercard test
  "5200828282828210", // Stripe 3DS Mastercard
  "5454545454545454", // PayPal test Mastercard
  "2223003122003222", // Mastercard 2-series test
  "378282246310005", // Stripe / Adyen Amex
  "371449635398431", // Braintree Amex
  "378734493671000", // Stripe Amex
  "6011111111111117", // Discover test
  "6011000990139424", // Stripe Discover test
  "30569309025904", // Diners test
  "38520000023237", // Diners test
  "3530111333300000", // JCB test
  "3566002020360505", // Stripe JCB test
]);

// Well-known UIDAI sample / dummy Aadhaar numbers
const KNOWN_TEST_AADHAAR_NUMBERS = new Set<string>([
  "999999990019",
  "999999990026",
  "999999990042",
  "999999990057",
  "999941057058",
  "999911112222",
  "234567890123",
  "222222222222",
  "333333333333",
  "444444444444",
  "555555555555",
  "666666666666",
  "777777777777",
  "888888888888",
  "999999999999",
]);

// Well-known fake / advertising / sample US SSNs
const KNOWN_TEST_SSN_NUMBERS = new Set<string>([
  "123456789",
  "078051120", // Woolworth wallet sample SSN
  "219099999", // SSA published sample SSN
  "457555462", // LifeLock advertising SSN
  "111111111",
  "222222222",
  "333333333",
  "444444444",
  "555555555",
  "777777777",
  "888888888",
  "111223333",
  "987654321",
]);

// Verhoeff dihedral group D5 multiplication table
const VERHOEFF_D: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

// Verhoeff permutation table
const VERHOEFF_P: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/**
 * Validates a numeric string using the Luhn (mod 10) checksum algorithm (#2837).
 */
export function isValidLuhn(rawDigits: string): boolean {
  const digits = rawDigits.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (!Number.isInteger(digit)) return false;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Validates a numeric string using the Verhoeff checksum algorithm (#2837).
 */
export function isValidVerhoeff(rawDigits: string): boolean {
  const digits = rawDigits.replace(/\D/g, "");
  if (!digits) return false;

  let c = 0;
  const reversed = digits.split("").reverse();
  for (let i = 0; i < reversed.length; i++) {
    const digit = Number(reversed[i]);
    if (!Number.isInteger(digit) || digit < 0 || digit > 9) return false;
    c = VERHOEFF_D[c]![VERHOEFF_P[i % 8]![digit]!]!;
  }
  return c === 0;
}

function isRepeatingOrTrivialSequential(digits: string): boolean {
  if (/^(\d)\1+$/.test(digits)) return true;
  if ("01234567890123456789".includes(digits)) return true;
  if ("98765432109876543210".includes(digits)) return true;
  return false;
}

function isKnownPaymentCardBrand(digits: string): boolean {
  const len = digits.length;
  // Visa: 4xxx (13, 16, or 19 digits)
  if (digits.startsWith("4") && (len === 13 || len === 16 || len === 19)) {
    return true;
  }
  // Mastercard: 51-55 or 2221-2720 (16 digits)
  if (len === 16) {
    const prefix2 = Number(digits.slice(0, 2));
    const prefix4 = Number(digits.slice(0, 4));
    if ((prefix2 >= 51 && prefix2 <= 55) || (prefix4 >= 2221 && prefix4 <= 2720)) {
      return true;
    }
  }
  // American Express: 34 or 37 (15 digits)
  if (len === 15 && (digits.startsWith("34") || digits.startsWith("37"))) {
    return true;
  }
  // Discover: 6011, 65, 644-649, 622126-622925 (16 or 19 digits)
  if (len === 16 || len === 19) {
    const prefix3 = Number(digits.slice(0, 3));
    const prefix6 = Number(digits.slice(0, 6));
    if (
      digits.startsWith("6011") ||
      digits.startsWith("65") ||
      (prefix3 >= 644 && prefix3 <= 649) ||
      (prefix6 >= 622126 && prefix6 <= 622925)
    ) {
      return true;
    }
  }
  // Diners Club: 300-305, 36, 38-39 (14-16 digits)
  if (len >= 14 && len <= 16) {
    const prefix3 = Number(digits.slice(0, 3));
    const prefix2 = Number(digits.slice(0, 2));
    if ((prefix3 >= 300 && prefix3 <= 305) || prefix2 === 36 || prefix2 === 38 || prefix2 === 39) {
      return true;
    }
  }
  // JCB: 3528-3589 (16-19 digits)
  if (len >= 16 && len <= 19) {
    const prefix4 = Number(digits.slice(0, 4));
    if (prefix4 >= 3528 && prefix4 <= 3589) {
      return true;
    }
  }
  // UnionPay: 62 (16-19 digits)
  if (len >= 16 && len <= 19 && digits.startsWith("62")) {
    return true;
  }
  return false;
}

/**
 * Validates whether a candidate string is a real, non-test payment card number.
 */
export function isPaymentCardCandidate(raw: string): boolean {
  const digits = raw.replace(/\D/g, "");
  if (!isKnownPaymentCardBrand(digits)) return false;
  if (KNOWN_TEST_CARD_NUMBERS.has(digits) || isRepeatingOrTrivialSequential(digits)) {
    return false;
  }
  return isValidLuhn(digits);
}

/**
 * Validates whether a candidate 12-digit string is a Verhoeff-valid, non-test Aadhaar number.
 */
export function isAadhaarCandidate(raw: string): boolean {
  const digits = raw.replace(/\D/g, "");
  if (!/^[2-9]\d{11}$/.test(digits)) return false;
  if (KNOWN_TEST_AADHAAR_NUMBERS.has(digits) || isRepeatingOrTrivialSequential(digits)) {
    return false;
  }
  return isValidVerhoeff(digits);
}

/**
 * Validates whether a candidate 9-digit string follows SSA US SSN rules and is not a known test SSN.
 */
export function isUsSsnCandidate(raw: string): boolean {
  const digits = raw.replace(/\D/g, "");
  if (!/^\d{9}$/.test(digits)) return false;
  if (KNOWN_TEST_SSN_NUMBERS.has(digits) || isRepeatingOrTrivialSequential(digits)) {
    return false;
  }

  const area = Number(digits.slice(0, 3));
  const group = Number(digits.slice(3, 5));
  const serial = Number(digits.slice(5, 9));

  // Invalid SSA area / group / serial ranges
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0) return false;
  if (serial === 0) return false;
  // Exclude 987-65-432x advertising / sequential range
  if (digits.startsWith("98765432")) return false;

  return true;
}

const OBVIOUS_PLACEHOLDER_CONTEXT_PATTERN =
  /(?:placeholder|dummy|fake|example|sample|mock|redact(?:ed)?|masked|not[_-]?real|test[_-]?(?:card|pan|cc|ssn|aadhaar|uid)|sandbox[_-]?(?:card|pan)|stripe[_-]?test)/i;

function isObviousPlaceholderContext(
  line: string,
  matchStart: number,
  matchEnd: number,
  customPlaceholders: readonly string[],
): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;

  for (const cp of customPlaceholders) {
    if (cp && line.toLowerCase().includes(cp.toLowerCase())) {
      return true;
    }
  }

  // Template / interpolation syntax wrapping the value (`${...}`, `<...>`, `{{...}}`)
  const before = line.slice(Math.max(0, matchStart - 24), matchStart);
  const after = line.slice(matchEnd, Math.min(line.length, matchEnd + 24));
  if (/\$\{\s*$|<\s*$|{{\s*$/.test(before) || /^\s*}|^\s*>|^\s*}}/.test(after)) {
    return true;
  }

  // Explicit placeholder keyword on the key, property, attribute, or inline comment
  if (OBVIOUS_PLACEHOLDER_CONTEXT_PATTERN.test(line)) {
    return true;
  }

  return false;
}

function maskPiiValue(raw: string, kind: "card" | "aadhaar" | "ssn"): string {
  const digits = raw.replace(/\D/g, "");
  if (kind === "card") {
    return `${digits.slice(0, 4)}${"*".repeat(Math.max(4, digits.length - 8))}${digits.slice(-4)}`;
  }
  if (kind === "aadhaar") {
    return `${digits.slice(0, 4)}-****-${digits.slice(-4)}`;
  }
  return `***-**-${digits.slice(-4)}`;
}

function buildSafeSnippet(line: string, rawMatch: string, masked: string): string {
  return line.trim().split(rawMatch).join(masked);
}

function extractLines(source: string): AnalyzedLine[] {
  if (!source || !source.trim()) return [];
  const isDiff =
    source.includes("@@") &&
    (source.includes("\n+") || source.startsWith("+") || source.includes("--- "));

  if (isDiff) {
    try {
      const parsed = parseUnifiedPatch(source);
      if (parsed.lines.length > 0) {
        return parsed.lines.map((l) => ({
          number: l.number,
          content: l.content,
          kind: l.kind,
        }));
      }
    } catch {
      // Fall through to line-by-line parsing
    }
  }

  return source.split(/\r?\n/).map((content, idx) => ({
    number: idx + 1,
    content,
    kind: "added" as const,
  }));
}

function isBinaryOrIgnoredPath(filename: string): boolean {
  const lower = filename.toLowerCase();
  return /\.(?:png|jpe?g|gif|webp|ico|svg|woff2?|ttf|eot|pdf|zip|tar|gz|lock)$/i.test(lower);
}

/**
 * Runs deterministic PII and privacy detectors across all changed files (#2837).
 */
export function runPiiSecurityRules(
  fileChanges: readonly FileChange[],
  options: PiiRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) {
    return [];
  }

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("pii") ||
    disabledSet.has("privacy") ||
    disabledSet.has("piiRules") ||
    disabledSet.has("pii-rules")
  ) {
    return [];
  }

  const severity: Severity = normalizeSeverity(options.severity ?? DEFAULT_PII_SEVERITY);
  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    if (!file.filename || isBinaryOrIgnoredPath(file.filename)) continue;

    const source = file.patch && file.patch.trim() ? file.patch : file.content;
    if (!source || !source.trim()) continue;

    const lines = extractLines(source);
    const langInfo = detectFileLanguage(file.filename, source);

    for (const line of lines) {
      if (line.kind !== "added") continue;
      const content = line.content;
      if (!content.trim()) continue;

      const cardMatches: Array<{ raw: string; start: number; end: number }> = [];

      // 1. Payment Card Numbers (13-19 digits, optionally grouped by space or hyphen)
      if (!disabledSet.has(PII_RULE_IDS.PAYMENT_CARD)) {
        const cardRegex = /(?<![A-Za-z0-9_./-])((?:\d[ -]?){12,18}\d)(?![A-Za-z0-9_./-])/g;
        let match: RegExpExecArray | null;
        while ((match = cardRegex.exec(content)) !== null) {
          const raw = match[1]!;
          const start = match.index;
          const end = start + raw.length;
          if (!isPaymentCardCandidate(raw)) continue;
          if (isObviousPlaceholderContext(content, start, end, customPlaceholders)) continue;

          cardMatches.push({ raw, start, end });
          const dedupKey = `${file.filename}:${line.number}:${PII_RULE_IDS.PAYMENT_CARD}:${raw}`;
          if (seenKeys.has(dedupKey)) continue;
          seenKeys.add(dedupKey);

          const masked = maskPiiValue(raw, "card");
          const safeSnippet = buildSafeSnippet(content, raw, masked);
          const title = "Exposed Payment Card Number (PII)";
          const remediation =
            "Remove the real payment card number and use tokenized values or official sandbox test cards (e.g., 4242 4242 4242 4242).";

          const baseFp = computeFingerprint(repositoryId, file.filename, title, safeSnippet);
          const dynFp = computeDynamicFingerprint(repositoryId, file.filename, title, safeSnippet);

          findings.push({
            type: title,
            category: PII_PRIVACY_CATEGORY,
            severity,
            cwe: "CWE-359",
            policyName: "Prevent PII Logging",
            description: `[${PII_RULE_IDS.PAYMENT_CARD}] Detected Luhn-valid payment card number (${masked}) in ${file.filename} at line ${line.number}. ${remediation}`,
            remediation,
            fileLocation: file.filename,
            lineStart: line.number,
            lineEnd: line.number,
            codeSnippet: safeSnippet,
            fingerprint: baseFp,
            dynamicFingerprint: dynFp.fingerprint,
            matchedSignatures: [PII_RULE_IDS.PAYMENT_CARD, "pii-privacy-deterministic"],
            confidence: "HIGH",
            confidenceReason: "Luhn-validated payment card number outside known test card ranges",
            language: langInfo.language,
          });
        }
      }

      const overlapsCardMatch = (start: number, end: number): boolean =>
        cardMatches.some((cm) => start < cm.end && end > cm.start);

      // 2. Aadhaar Numbers (12 digits starting with 2-9, Verhoeff validated)
      if (!disabledSet.has(PII_RULE_IDS.AADHAAR)) {
        const aadhaarRegex =
          /(?<![A-Za-z0-9_./-])([2-9]\d{3}[ -]?\d{4}[ -]?\d{4})(?![A-Za-z0-9_./-])/g;
        let match: RegExpExecArray | null;
        while ((match = aadhaarRegex.exec(content)) !== null) {
          const raw = match[1]!;
          const start = match.index;
          const end = start + raw.length;
          if (overlapsCardMatch(start, end)) continue;
          if (!isAadhaarCandidate(raw)) continue;
          if (isObviousPlaceholderContext(content, start, end, customPlaceholders)) continue;

          const dedupKey = `${file.filename}:${line.number}:${PII_RULE_IDS.AADHAAR}:${raw}`;
          if (seenKeys.has(dedupKey)) continue;
          seenKeys.add(dedupKey);

          const masked = maskPiiValue(raw, "aadhaar");
          const safeSnippet = buildSafeSnippet(content, raw, masked);
          const title = "Exposed Aadhaar Number (PII)";
          const remediation =
            "Remove the real Aadhaar number and replace it with anonymized synthetic fixtures or masked tokens.";

          const baseFp = computeFingerprint(repositoryId, file.filename, title, safeSnippet);
          const dynFp = computeDynamicFingerprint(repositoryId, file.filename, title, safeSnippet);

          findings.push({
            type: title,
            category: PII_PRIVACY_CATEGORY,
            severity,
            cwe: "CWE-359",
            policyName: "Prevent PII Logging",
            description: `[${PII_RULE_IDS.AADHAAR}] Detected Verhoeff-validated Aadhaar number (${masked}) in ${file.filename} at line ${line.number}. ${remediation}`,
            remediation,
            fileLocation: file.filename,
            lineStart: line.number,
            lineEnd: line.number,
            codeSnippet: safeSnippet,
            fingerprint: baseFp,
            dynamicFingerprint: dynFp.fingerprint,
            matchedSignatures: [PII_RULE_IDS.AADHAAR, "pii-privacy-deterministic"],
            confidence: "HIGH",
            confidenceReason: "Verhoeff-validated 12-digit Aadhaar identifier",
            language: langInfo.language,
          });
        }
      }

      // 3. US SSN formats (AAA-GG-SSSS or AAA GG SSSS, or 9 digits with explicit SSN context)
      if (!disabledSet.has(PII_RULE_IDS.US_SSN)) {
        const formattedSsnRegex =
          /(?<![A-Za-z0-9_./-])(\d{3}[ -]\d{2}[ -]\d{4})(?![A-Za-z0-9_./-])/g;
        let match: RegExpExecArray | null;
        const matchedSsns: Array<{ raw: string; start: number; end: number }> = [];

        while ((match = formattedSsnRegex.exec(content)) !== null) {
          matchedSsns.push({
            raw: match[1]!,
            start: match.index,
            end: match.index + match[1]!.length,
          });
        }

        if (/\b(?:ssn|social[_ -]?security(?:[_ -]?number)?)\b/i.test(content)) {
          const compactSsnRegex = /(?<![A-Za-z0-9_./-])(\d{9})(?![A-Za-z0-9_./-])/g;
          while ((match = compactSsnRegex.exec(content)) !== null) {
            matchedSsns.push({
              raw: match[1]!,
              start: match.index,
              end: match.index + match[1]!.length,
            });
          }
        }

        for (const cand of matchedSsns) {
          if (overlapsCardMatch(cand.start, cand.end)) continue;
          if (!isUsSsnCandidate(cand.raw)) continue;
          if (isObviousPlaceholderContext(content, cand.start, cand.end, customPlaceholders))
            continue;

          const dedupKey = `${file.filename}:${line.number}:${PII_RULE_IDS.US_SSN}:${cand.raw}`;
          if (seenKeys.has(dedupKey)) continue;
          seenKeys.add(dedupKey);

          const masked = maskPiiValue(cand.raw, "ssn");
          const safeSnippet = buildSafeSnippet(content, cand.raw, masked);
          const title = "Exposed US Social Security Number (PII)";
          const remediation =
            "Remove the US Social Security Number and use invalid reserved ranges (e.g., 900-xx-xxxx or 000-xx-xxxx) for synthetic fixtures.";

          const baseFp = computeFingerprint(repositoryId, file.filename, title, safeSnippet);
          const dynFp = computeDynamicFingerprint(repositoryId, file.filename, title, safeSnippet);

          findings.push({
            type: title,
            category: PII_PRIVACY_CATEGORY,
            severity,
            cwe: "CWE-359",
            policyName: "Prevent PII Logging",
            description: `[${PII_RULE_IDS.US_SSN}] Detected US Social Security Number (${masked}) in ${file.filename} at line ${line.number}. ${remediation}`,
            remediation,
            fileLocation: file.filename,
            lineStart: line.number,
            lineEnd: line.number,
            codeSnippet: safeSnippet,
            fingerprint: baseFp,
            dynamicFingerprint: dynFp.fingerprint,
            matchedSignatures: [PII_RULE_IDS.US_SSN, "pii-privacy-deterministic"],
            confidence: "HIGH",
            confidenceReason: "Valid SSA area/group/serial US SSN format",
            language: langInfo.language,
          });
        }
      }
    }
  }

  return findings;
}
