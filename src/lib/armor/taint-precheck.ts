import { computeDynamicFingerprint } from "./fingerprint";
import { extractAddedLinesOnly } from "./precheck";
import type { FileChange, ScanFinding } from "./scanner";

interface TaintSinkRule {
  id: string;
  cwe: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  title: string;
  sinkRegex: RegExp;
  sanitizerRegex?: RegExp;
  remediation: string;
}

const UNTRUSTED_SOURCE_RE =
  /\b(?:req\.(?:query|body|params|headers)|request\.(?:json|text|nextUrl)|searchParams\.get|process\.argv|userInput|input)\b/;

const TAINT_SINK_RULES: readonly TaintSinkRule[] = [
  {
    id: "taint-command-injection",
    cwe: "CWE-78",
    severity: "CRITICAL",
    title: "Potential OS Command Injection from untrusted input",
    sinkRegex: /\b(?:exec|execSync|spawnSync)\s*\(\s*(?:`[^`]*\$\{|[^)]*\+)/,
    sanitizerRegex: /\b(?:execFile|execFileSync)\b/,
    remediation:
      "Use execFile/spawn with an explicit argument array instead of shell interpolation.",
  },
  {
    id: "taint-sql-injection",
    cwe: "CWE-89",
    severity: "CRITICAL",
    title: "Potential SQL Injection via interpolated query",
    sinkRegex:
      /\.(?:query|execute|\$queryRawUnsafe)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/i,
    sanitizerRegex: /\$(?:queryRaw\b|1\b)|\?\s*,/,
    remediation: "Use parameterized queries ($1, ?) or Prisma tagged template literals.",
  },
  {
    id: "taint-dom-xss",
    cwe: "CWE-79",
    severity: "HIGH",
    title: "Potential Cross-Site Scripting (XSS) via unsanitized HTML sink",
    sinkRegex: /(?:\.innerHTML\s*=|dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:)/,
    sanitizerRegex: /\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml)\b/,
    remediation: "Sanitize HTML with DOMPurify.sanitize() or render plain text nodes.",
  },
  {
    id: "taint-code-injection",
    cwe: "CWE-94",
    severity: "CRITICAL",
    title: "Potential Code Injection via dynamic evaluation",
    sinkRegex: /\b(?:eval|Function)\s*\(/,
    remediation:
      "Avoid dynamic eval()/new Function() on runtime strings; use safe JSON/AST parsers.",
  },
];

import {
  detectSanitizerBypassVectors,
  propagateInterProceduralTaint,
} from "./taint-sanitizer-guard";
import {
  rankTaintFindings,
  scoreTaintFinding,
  type ScoredTaintFinding,
  type TaintFlowScore,
} from "./taint-flow-scorer";

export { rankTaintFindings, scoreTaintFinding };
export type { ScoredTaintFinding, TaintFlowScore };

export function analyzeAndRankDiffTaintFlows(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): ScoredTaintFinding[] {
  return rankTaintFindings(analyzeDiffTaintFlows(files, repositoryId));
}

export function analyzeDiffTaintFlows(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): ScanFinding[] {
  const findings: ScanFinding[] = [];

  for (const file of files) {
    if (!file.patch) continue;
    const added = extractAddedLinesOnly(file.patch);
    const seenTaintedVars = propagateInterProceduralTaint(
      added.map((entry) => entry.content),
    ).taintedVars;

    for (const line of added) {
      const assignMatch = line.content.match(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)/);
      if (assignMatch && UNTRUSTED_SOURCE_RE.test(assignMatch[2]!)) {
        seenTaintedVars.add(assignMatch[1]!);
      }

      const bypass = detectSanitizerBypassVectors(line.content);

      for (const rule of TAINT_SINK_RULES) {
        const isShellWrapperBypass =
          rule.id === "taint-command-injection" && bypass.codes.includes("SHELL_WRAPPER_BYPASS");
        if (!isShellWrapperBypass && !rule.sinkRegex.test(line.content)) continue;
        if (
          !bypass.bypassDetected &&
          rule.sanitizerRegex &&
          rule.sanitizerRegex.test(line.content)
        ) {
          continue;
        }

        const directSource = UNTRUSTED_SOURCE_RE.test(line.content);
        const varSource = Array.from(seenTaintedVars).some((v) =>
          new RegExp(`\\b${v}\\b`).test(line.content),
        );
        const confidence = directSource || varSource || bypass.bypassDetected ? "HIGH" : "MEDIUM";
        const fp = computeDynamicFingerprint(
          repositoryId,
          file.filename,
          "Vulnerability",
          `${rule.id}:${line.content.trim()}`,
        );

        findings.push({
          type: "Vulnerability",
          severity: rule.severity,
          cwe: rule.cwe,
          confidence,
          confidenceReason: bypass.bypassDetected
            ? `Sanitizer bypass vector (${bypass.codes.join(", ")}) reaches ${rule.id} sink`
            : confidence === "HIGH"
              ? `Untrusted source reaches ${rule.id} sink`
              : `Dangerous ${rule.id} sink pattern detected`,
          description: `${rule.title}: ${line.content.trim()}`,
          fileLocation: file.filename,
          codeSnippet: line.content,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: bypass.bypassDetected ? [rule.id, ...bypass.codes] : [rule.id],
          remediation: rule.remediation,
        });
      }
    }
  }

  return findings;
}
