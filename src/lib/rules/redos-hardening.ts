import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export interface RedosHardeningFinding extends ScanFinding {
  ruleId: string;
}

const CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|go|rb)$/i;
const OVERLAPPING_ALT_RE = /\(([^()|]+)\|([^()|]+)\)[+*]/;

function hasNestedQuantifierGroup(line: string): boolean {
  for (let i = 0; i < line.length; i++) {
    if (line[i] === "\\") {
      i++;
      continue;
    }
    if (line[i] !== "(") continue;

    let hasInnerQuantifier = false;
    let closed = false;
    let j = i + 1;
    while (j < line.length) {
      const ch = line[j]!;
      if (ch === "\\") {
        j += 2;
        continue;
      }
      if (ch === "(") {
        break;
      }
      if (ch === ")") {
        closed = true;
        break;
      }
      if (ch === "+" || ch === "*") {
        hasInnerQuantifier = true;
      }
      j++;
    }

    if (!closed && j >= line.length) {
      return false;
    }
    if (closed && hasInnerQuantifier) {
      const next = line[j + 1];
      if (next === "+" || next === "*" || next === "?" || next === "{") {
        return true;
      }
    }
  }
  return false;
}
const DYNAMIC_REGEXP_RE = /\bnew\s+RegExp\s*\(\s*(?!["'`])([^,)]+)/;
const ESCAPE_GUARD_RE = /\b(?:escapeRegExp|escapeRegex|lodash\.escapeRegExp)\b/;

export function analyzeRedosHardening(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): RedosHardeningFinding[] {
  const findings: RedosHardeningFinding[] = [];

  for (const file of files) {
    if (!file.patch || !CODE_EXT_RE.test(file.filename)) continue;
    const lines = addedLines(parseUnifiedPatch(file.patch));

    for (const line of lines) {
      const c = line.content;

      if (hasNestedQuantifierGroup(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "REDOS_NESTED_QUANTIFIER",
          type: "Vulnerability",
          severity: "CRITICAL",
          cwe: "CWE-1333",
          confidence: "HIGH",
          description: `Catastrophic backtracking nested-quantifier regex detected: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["REDOS_NESTED_QUANTIFIER"],
          remediation: "Eliminate nested quantifiers or use atomic/linear-time regex matching.",
        });
      } else {
        const altMatch = OVERLAPPING_ALT_RE.exec(c);
        if (
          altMatch &&
          (altMatch[1]!.includes(altMatch[2]!) || altMatch[2]!.includes(altMatch[1]!))
        ) {
          const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
          findings.push({
            ruleId: "REDOS_OVERLAPPING_ALTERNATION",
            type: "Vulnerability",
            severity: "HIGH",
            cwe: "CWE-1333",
            confidence: "HIGH",
            description: `Overlapping quantified alternation in regex may cause exponential backtracking: ${c.trim()}`,
            fileLocation: file.filename,
            codeSnippet: c,
            lineStart: line.number,
            lineEnd: line.number,
            dynamicFingerprint: fp.fingerprint,
            signatureVersion: fp.signatureVersion,
            matchedSignatures: ["REDOS_OVERLAPPING_ALTERNATION"],
            remediation: "Make alternation branches mutually exclusive before applying + or *.",
          });
        }
      }

      if (DYNAMIC_REGEXP_RE.test(c) && !ESCAPE_GUARD_RE.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "REDOS_UNESCAPED_DYNAMIC_REGEXP",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-1333",
          confidence: "HIGH",
          description: `Dynamic new RegExp() constructed from runtime expression without escaping: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["REDOS_UNESCAPED_DYNAMIC_REGEXP"],
          remediation:
            "Escape runtime strings with escapeRegExp() or use String.prototype.includes().",
        });
      }
    }
  }

  return findings;
}
