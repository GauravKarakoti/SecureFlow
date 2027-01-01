/**
 * Deterministic prototype-pollution & unsafe deep-merge static analyzer (#2738).
 */
import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export type PrototypePollutionHardeningKind =
  | "proto-property-access"
  | "constructor-prototype-mutation"
  | "unsafe-object-assign"
  | "unguarded-recursive-merge";

export interface PrototypePollutionHardeningMatch {
  kind: PrototypePollutionHardeningKind;
  cwe: "CWE-1321";
  severity: "critical" | "high";
  lineNumber: number;
  snippet: string;
  message: string;
}

const PROTO_ACCESS_RE = /(?:__proto__|\[\s*['"]__proto__['"]\s*\])/;
const CONSTRUCTOR_PROTO_RE = /\bconstructor\s*(?:\.\s*prototype|\[\s*['"]prototype['"]\s*\])/;
const UNSAFE_ASSIGN_RE =
  /Object\.assign\s*\(\s*[^\s,][^,]*,\s*(?:req\.(?:body|query|params)|payload|input|rawBody)\b/;
const MERGE_FN_RE = /\bfunction\s+(?:deep)?[Mm]erge\s*\(|\bconst\s+(?:deep)?[Mm]erge\s*=/;
const KEY_GUARD_RE = /(?:__proto__|Object\.hasOwn|hasOwnProperty|Object\.create\s*\(\s*null\s*\))/;

export function analyzePrototypePollutionLine(
  line: string,
  lineNumber: number,
  fullAddedText = "",
): PrototypePollutionHardeningMatch[] {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("*")) {
    return [];
  }

  const matches: PrototypePollutionHardeningMatch[] = [];

  if (PROTO_ACCESS_RE.test(line) && !/===|!==|includes\s*\(\s*['"]__proto__['"]/.test(line)) {
    matches.push({
      kind: "proto-property-access",
      cwe: "CWE-1321",
      severity: "critical",
      lineNumber,
      snippet: trimmed,
      message:
        "Direct __proto__ access or assignment detected. Reject __proto__, constructor, and prototype keys before indexing.",
    });
  }

  if (CONSTRUCTOR_PROTO_RE.test(line)) {
    matches.push({
      kind: "constructor-prototype-mutation",
      cwe: "CWE-1321",
      severity: "critical",
      lineNumber,
      snippet: trimmed,
      message:
        "constructor.prototype mutation/access detected (CWE-1321). Avoid traversing constructor.prototype with dynamic keys.",
    });
  }

  if (UNSAFE_ASSIGN_RE.test(line)) {
    matches.push({
      kind: "unsafe-object-assign",
      cwe: "CWE-1321",
      severity: "high",
      lineNumber,
      snippet: trimmed,
      message:
        "Object.assign merges untrusted request payload directly into target object. Pick allowlisted keys explicitly.",
    });
  }

  if (MERGE_FN_RE.test(line) && !KEY_GUARD_RE.test(fullAddedText)) {
    matches.push({
      kind: "unguarded-recursive-merge",
      cwe: "CWE-1321",
      severity: "high",
      lineNumber,
      snippet: trimmed,
      message:
        "Custom merge helper lacks __proto__/constructor/hasOwnProperty guard against prototype pollution.",
    });
  }

  return matches;
}

export function analyzePrototypePollutionPatch(patch: string): PrototypePollutionHardeningMatch[] {
  const hunks = parseUnifiedPatch(patch);
  const added = addedLines(hunks);
  const fullAddedText = added.map((l) => l.content).join("\n");
  const results: PrototypePollutionHardeningMatch[] = [];

  for (const line of added) {
    results.push(...analyzePrototypePollutionLine(line.content, line.number, fullAddedText));
  }

  return results;
}

export function runPrototypePollutionHardeningRules(
  files: FileChange[],
  repositoryId = "repo",
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    if (!file.patch) continue;
    const matches = analyzePrototypePollutionPatch(file.patch);
    for (const m of matches) {
      const key = `${file.filename}:${m.lineNumber}:${m.kind}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const dyn = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Prototype Pollution",
        m.snippet,
      );

      findings.push({
        type: "Prototype Pollution",
        severity: m.severity === "critical" ? "CRITICAL" : "HIGH",
        description: `[${m.kind}] (${m.cwe}) ${m.message}`,
        fileLocation: file.filename,
        lineStart: m.lineNumber,
        lineEnd: m.lineNumber,
        codeSnippet: m.snippet,
        remediation:
          "Use Object.create(null) or an explicit key allowlist, and block __proto__, constructor, and prototype keys.",
        dynamicFingerprint: dyn.fingerprint,
        fingerprint: dyn.fingerprint,
        matchedSignatures: [m.kind, m.cwe],
        confidence: "HIGH",
        confidenceReason: `Deterministic prototype-pollution hardening check (${m.kind})`,
      });
    }
  }

  return findings;
}
