/**
 * Deterministic bidirectional-override (Trojan Source) and mixed-script
 * homoglyph analyzer (#2692).
 *
 * Scans added diff lines for Unicode bidi control characters (CVE-2021-42574)
 * and mixed-script identifiers mixing Latin with Cyrillic/Greek lookalikes
 * (CWE-1007).
 */
import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export type UnicodeHardeningKind = "bidi-override" | "mixed-script-homoglyph";

export interface UnicodeHardeningMatch {
  kind: UnicodeHardeningKind;
  cwe: "CWE-1007";
  severity: "critical" | "high";
  lineNumber: number;
  snippet: string;
  codePoints: string[];
  message: string;
}

export interface UnicodeHardeningOptions {
  enabled?: boolean;
  repositoryId?: string;
}

const BIDI_CONTROL_CHARS = new Set<number>([
  0x061c, // Arabic Letter Mark
  0x200e, // Left-to-Right Mark
  0x200f, // Right-to-Left Mark
  0x202a, // Left-to-Right Embedding
  0x202b, // Right-to-Left Embedding
  0x202c, // Pop Directional Formatting
  0x202d, // Left-to-Right Override
  0x202e, // Right-to-Left Override
  0x2066, // Left-to-Right Isolate
  0x2067, // Right-to-Left Isolate
  0x2068, // First Strong Isolate
  0x2069, // Pop Directional Isolate
]);

// Common Cyrillic & Greek confusable codepoints visually similar to Latin letters
const CONFUSABLE_MAP = new Map<number, string>([
  [0x0410, "A"], [0x0430, "a"],
  [0x0412, "B"],
  [0x0421, "C"], [0x0441, "c"],
  [0x0415, "E"], [0x0435, "e"],
  [0x041a, "K"], [0x043a, "k"],
  [0x041c, "M"],
  [0x041d, "H"],
  [0x041e, "O"], [0x043e, "o"],
  [0x0420, "P"], [0x0440, "p"],
  [0x0422, "T"],
  [0x0425, "X"], [0x0445, "x"],
  [0x0443, "y"],
  [0x0456, "i"], [0x0406, "I"],
  [0x0458, "j"],
  [0x0455, "s"],
  [0x0391, "A"], [0x03b1, "a"],
  [0x0392, "B"],
  [0x0395, "E"],
  [0x0396, "Z"],
  [0x0397, "H"],
  [0x0399, "I"], [0x03b9, "i"],
  [0x039a, "K"],
  [0x039c, "M"],
  [0x039d, "N"],
  [0x039f, "O"], [0x03bf, "o"],
  [0x03a1, "P"],
  [0x03a4, "T"],
  [0x03a7, "X"],
]);

function toHexCp(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

const TOKEN_RE = /[\p{L}\p{N}_$]+/gu;

function hasLatin(token: string): boolean {
  return /[A-Za-z]/.test(token);
}

export function analyzeUnicodeHardeningLine(
  line: string,
  lineNumber: number,
): UnicodeHardeningMatch[] {
  const matches: UnicodeHardeningMatch[] = [];
  const bidiCps: string[] = [];

  for (const ch of line) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && BIDI_CONTROL_CHARS.has(cp)) {
      const hex = toHexCp(cp);
      if (!bidiCps.includes(hex)) {
        bidiCps.push(hex);
      }
    }
  }

  if (bidiCps.length > 0) {
    matches.push({
      kind: "bidi-override",
      cwe: "CWE-1007",
      severity: "critical",
      lineNumber,
      snippet: line.trim(),
      codePoints: bidiCps,
      message: `Trojan Source bidirectional control character(s) detected (${bidiCps.join(", ")}). Remove invisible directional overrides or isolates.`,
    });
  }

  const homoglyphCps: string[] = [];
  for (const tokenMatch of line.matchAll(TOKEN_RE)) {
    const token = tokenMatch[0];
    if (!hasLatin(token)) continue;
    for (const ch of token) {
      const cp = ch.codePointAt(0);
      if (cp !== undefined && CONFUSABLE_MAP.has(cp)) {
        const hex = `${toHexCp(cp)}(~${CONFUSABLE_MAP.get(cp)})`;
        if (!homoglyphCps.includes(hex)) {
          homoglyphCps.push(hex);
        }
      }
    }
  }

  if (homoglyphCps.length > 0) {
    matches.push({
      kind: "mixed-script-homoglyph",
      cwe: "CWE-1007",
      severity: "high",
      lineNumber,
      snippet: line.trim(),
      codePoints: homoglyphCps,
      message: `Mixed-script homoglyph identifier detected (${homoglyphCps.join(", ")}). Replace confusable Cyrillic/Greek characters with ASCII Latin.`,
    });
  }

  return matches;
}

export function analyzeUnicodeHardening(
  patch: string,
): UnicodeHardeningMatch[] {
  const parsed = parseUnifiedPatch(patch);
  const added = addedLines(parsed);
  const results: UnicodeHardeningMatch[] = [];

  for (const line of added) {
    results.push(...analyzeUnicodeHardeningLine(line.content, line.newLine));
  }

  return results;
}

export function runUnicodeHardeningRules(
  files: FileChange[],
  options: UnicodeHardeningOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const repositoryId = options.repositoryId ?? "default";
  const findings: ScanFinding[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    if (!file.patch) continue;
    const matches = analyzeUnicodeHardening(file.patch);
    for (const match of matches) {
      const key = `${file.filename}:${match.lineNumber}:${match.kind}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const type = `unicode-${match.kind}`;
      const location = `${file.filename}:${match.lineNumber}`;
      const { fingerprint, signatureVersion } = computeDynamicFingerprint(
        repositoryId,
        location,
        type,
        match.snippet,
      );

      findings.push({
        type,
        severity: match.severity,
        confidence: 0.96,
        title:
          match.kind === "bidi-override"
            ? "Bidirectional override / Trojan Source character detected"
            : "Mixed-script homoglyph identifier detected",
        description: match.message,
        file: file.filename,
        line: match.lineNumber,
        cwe: match.cwe,
        recommendation:
          match.kind === "bidi-override"
            ? "Remove all Unicode bidirectional control characters (U+202A-U+202E, U+2066-U+2069, U+200E-U+200F, U+061C) from source files."
            : "Replace non-Latin homoglyph characters inside mixed-script identifiers with standard ASCII characters.",
        codeSnippet: match.snippet,
        fingerprint,
        signatureVersion,
      });
    }
  }

  return findings;
}
