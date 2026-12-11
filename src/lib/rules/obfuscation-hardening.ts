/**
 * Deterministic base64/hex-eval and dynamic-require obfuscation analyzer (#2693).
 *
 * Detects obfuscated code execution sinks (`eval(Buffer.from(...,'base64'))`,
 * `eval(atob(...))`, `Function(...)`, dense `\xNN` / `\uNNNN` escape sequences,
 * and computed `require(...)` calls) in added diff lines.
 */
import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export type ObfuscationHardeningKind =
  | "encoded-eval"
  | "hex-unicode-escape"
  | "dynamic-require";

export interface ObfuscationHardeningMatch {
  kind: ObfuscationHardeningKind;
  cwe: "CWE-506" | "CWE-95";
  severity: "critical" | "high";
  lineNumber: number;
  snippet: string;
  message: string;
}

export interface ObfuscationHardeningOptions {
  enabled?: boolean;
  repositoryId?: string;
}

const ENCODED_EVAL_RE =
  /\b(?:eval|Function)\s*\(\s*(?:Buffer\.from\s*\([^)]*,\s*['"](?:base64|hex)['"]\s*\)|atob\s*\(|decodeURIComponent\s*\()/;
const HEX_ESCAPE_RUN_RE = /(?:\\x[0-9a-fA-F]{2}){4,}|(?:\\u[0-9a-fA-F]{4}){4,}/;
const DYNAMIC_REQUIRE_RE =
  /\brequire\s*\(\s*(?!['"][^'"]+['"]\s*\))[^)\s][^)]*\)/;

export function analyzeObfuscationHardeningLine(
  line: string,
  lineNumber: number,
): ObfuscationHardeningMatch[] {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("*")) {
    return [];
  }

  const matches: ObfuscationHardeningMatch[] = [];

  if (ENCODED_EVAL_RE.test(line)) {
    matches.push({
      kind: "encoded-eval",
      cwe: "CWE-95",
      severity: "critical",
      lineNumber,
      snippet: trimmed,
      message:
        "Dynamic evaluation of base64/hex-decoded payload detected. Avoid eval/Function on encoded strings.",
    });
  }

  if (HEX_ESCAPE_RUN_RE.test(line)) {
    matches.push({
      kind: "hex-unicode-escape",
      cwe: "CWE-506",
      severity: "high",
      lineNumber,
      snippet: trimmed,
      message:
        "Dense hex/unicode escape sequence detected (potential obfuscated payload).",
    });
  }

  if (DYNAMIC_REQUIRE_RE.test(line)) {
    matches.push({
      kind: "dynamic-require",
      cwe: "CWE-95",
      severity: "high",
      lineNumber,
      snippet: trimmed,
      message:
        "Computed dynamic require() target detected. Use static module specifiers or an explicit allowlist.",
    });
  }

  return matches;
}

export function analyzeObfuscationHardening(
  patch: string,
): ObfuscationHardeningMatch[] {
  const parsed = parseUnifiedPatch(patch);
  const added = addedLines(parsed);
  const results: ObfuscationHardeningMatch[] = [];

  for (const line of added) {
    results.push(...analyzeObfuscationHardeningLine(line.content, line.newLine));
  }

  return results;
}

export function runObfuscationHardeningRules(
  files: FileChange[],
  options: ObfuscationHardeningOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const repositoryId = options.repositoryId ?? "default";
  const findings: ScanFinding[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    if (!file.patch) continue;
    const matches = analyzeObfuscationHardening(file.patch);
    for (const match of matches) {
      const key = `${file.filename}:${match.lineNumber}:${match.kind}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const type = `obfuscation-${match.kind}`;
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
        confidence: 0.94,
        title:
          match.kind === "encoded-eval"
            ? "Encoded payload passed to eval/Function"
            : match.kind === "hex-unicode-escape"
              ? "Obfuscated hex/unicode escape sequence"
              : "Computed dynamic require() call",
        description: match.message,
        file: file.filename,
        line: match.lineNumber,
        cwe: match.cwe,
        recommendation:
          "Replace obfuscated or dynamically evaluated/imported code with explicit static imports and readable source.",
        codeSnippet: match.snippet,
        fingerprint,
        signatureVersion,
      });
    }
  }

  return findings;
}
