/**
 * Deterministic stack-trace & debug-endpoint exposure analyzer (#2740).
 */
import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export type ErrorStackHardeningKind =
  | "http-stack-leak"
  | "debug-flag-enabled"
  | "diagnostic-endpoint";

export interface ErrorStackHardeningMatch {
  kind: ErrorStackHardeningKind;
  cwe: "CWE-209" | "CWE-489";
  severity: "HIGH" | "MEDIUM";
  lineNumber: number;
  snippet: string;
  message: string;
}

const HTTP_STACK_LEAK_RE =
  /(?:res\.(?:json|send|status\([^)]+\)\.json)|NextResponse\.json|Response\.json)\s*\([^)]*\b(?:err|error|e)\.stack\b/;
const DEBUG_FLAG_RE =
  /\b(?:debug\s*:\s*true|showStack\s*:\s*true|includeStack\s*:\s*true|app\.set\(\s*['"]env['"]\s*,\s*['"]development['"]\s*\))/;
const DIAGNOSTIC_ROUTE_RE =
  /\b(?:app|router)\.(?:get|all)\s*\(\s*['"]\/(?:debug|__debug|phpinfo|actuator\/env|heapdump)['"]/i;

export function analyzeErrorStackLine(
  line: string,
  lineNumber: number,
): ErrorStackHardeningMatch[] {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("*")) {
    return [];
  }

  const matches: ErrorStackHardeningMatch[] = [];

  if (HTTP_STACK_LEAK_RE.test(line)) {
    matches.push({
      kind: "http-stack-leak",
      cwe: "CWE-209",
      severity: "HIGH",
      lineNumber,
      snippet: trimmed,
      message:
        "Exception stack trace serialized into HTTP response. Return an opaque error ID and log stack traces server-side only.",
    });
  }

  if (DEBUG_FLAG_RE.test(line)) {
    matches.push({
      kind: "debug-flag-enabled",
      cwe: "CWE-489",
      severity: "MEDIUM",
      lineNumber,
      snippet: trimmed,
      message:
        "Hardcoded debug/stack-exposure flag enabled. Gate debug output strictly on non-production environment checks.",
    });
  }

  if (DIAGNOSTIC_ROUTE_RE.test(line)) {
    matches.push({
      kind: "diagnostic-endpoint",
      cwe: "CWE-489",
      severity: "HIGH",
      lineNumber,
      snippet: trimmed,
      message:
        "Unauthenticated or sensitive diagnostic debug endpoint exposed.",
    });
  }

  return matches;
}

export function analyzeErrorStackPatch(
  patch: string,
): ErrorStackHardeningMatch[] {
  const hunks = parseUnifiedPatch(patch);
  const added = addedLines(hunks);
  const results: ErrorStackHardeningMatch[] = [];

  for (const line of added) {
    results.push(...analyzeErrorStackLine(line.content, line.number));
  }
  return results;
}

export function runErrorStackHardeningRules(
  files: FileChange[],
  repositoryId = "repo",
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    if (!file.patch) continue;
    const matches = analyzeErrorStackPatch(file.patch);
    for (const m of matches) {
      const key = `${file.filename}:${m.lineNumber}:${m.kind}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const dyn = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Error Stack & Debug Exposure",
        m.snippet,
      );

      findings.push({
        type: "Error Stack & Debug Exposure",
        severity: m.severity,
        description: `[${m.kind}] (${m.cwe}) ${m.message}`,
        fileLocation: file.filename,
        lineStart: m.lineNumber,
        lineEnd: m.lineNumber,
        codeSnippet: m.snippet,
        remediation:
          "Strip stack traces from client HTTP payloads and disable hardcoded debug flags or diagnostic endpoints in production.",
        dynamicFingerprint: dyn.fingerprint,
        fingerprint: dyn.fingerprint,
        matchedSignatures: [m.kind, m.cwe],
        confidence: "HIGH",
        confidenceReason: `Deterministic error/debug exposure rule (${m.kind})`,
      });
    }
  }

  return findings;
}
