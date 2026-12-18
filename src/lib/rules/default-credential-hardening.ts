/**
 * Deterministic hardcoded default-credential & fallback-secret analyzer (#2741).
 */
import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export type DefaultCredentialHardeningKind =
  | "env-secret-fallback"
  | "hardcoded-default-password";

export interface DefaultCredentialHardeningMatch {
  kind: DefaultCredentialHardeningKind;
  cwe: "CWE-798";
  severity: "CRITICAL" | "HIGH";
  lineNumber: number;
  snippet: string;
  message: string;
}

const TEST_OR_FIXTURE_RE =
  /(?:^|\/)(?:__tests__|__mocks__|tests?|fixtures?|examples?|docs?)\/|\.(?:test|spec)\.[jt]sx?$/i;

const ENV_SECRET_FALLBACK_RE =
  /\bprocess\.env\.[A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD|PASS|AUTH|SALT|SIGNING)[A-Z0-9_]*\s*(?:\?\?|\|\|)\s*['"][^'"]{3,}['"]/i;

const HARDCODED_DEFAULT_PASS_RE =
  /\b(?:defaultPassword|adminPassword|rootPassword|fallbackSecret|jwtSecret)\s*[:=]\s*['"](?:admin|password|password123|changeme|secret|dev-secret|123456|letmein|qwerty)['"]/i;

export function analyzeDefaultCredentialLine(
  line: string,
  lineNumber: number,
  filename = "",
): DefaultCredentialHardeningMatch[] {
  if (filename && TEST_OR_FIXTURE_RE.test(filename.replace(/\\/g, "/"))) {
    return [];
  }

  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("*")) {
    return [];
  }

  const matches: DefaultCredentialHardeningMatch[] = [];

  if (ENV_SECRET_FALLBACK_RE.test(line)) {
    matches.push({
      kind: "env-secret-fallback",
      cwe: "CWE-798",
      severity: "CRITICAL",
      lineNumber,
      snippet: trimmed,
      message:
        "Hardcoded fallback literal for environment secret/key/password. Fail fast when required secret env vars are unset.",
    });
  }

  if (HARDCODED_DEFAULT_PASS_RE.test(line)) {
    matches.push({
      kind: "hardcoded-default-password",
      cwe: "CWE-798",
      severity: "HIGH",
      lineNumber,
      snippet: trimmed,
      message:
        "Hardcoded default credential or weak fallback secret literal detected in non-test file.",
    });
  }

  return matches;
}

export function analyzeDefaultCredentialPatch(
  patch: string,
  filename = "",
): DefaultCredentialHardeningMatch[] {
  const hunks = parseUnifiedPatch(patch);
  const added = addedLines(hunks);
  const results: DefaultCredentialHardeningMatch[] = [];

  for (const line of added) {
    results.push(...analyzeDefaultCredentialLine(line.content, line.number, filename));
  }
  return results;
}

export function runDefaultCredentialHardeningRules(
  files: readonly FileChange[],
  repositoryId = "default-repo",
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    if (!file.patch) continue;
    const matches = analyzeDefaultCredentialPatch(file.patch, file.filename);
    for (const m of matches) {
      const key = `${file.filename}:${m.lineNumber}:${m.kind}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const dyn = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        m.snippet,
      );

      findings.push({
        type: "Secret",
        severity: m.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic default-credential hardening rule (${m.kind})`,
        description: `[${m.kind}] (${m.cwe}) ${m.message}`,
        fileLocation: file.filename,
        lineStart: m.lineNumber,
        lineEnd: m.lineNumber,
        codeSnippet: m.snippet,
        remediation:
          "Remove hardcoded fallback secrets and require explicit environment configuration at startup.",
        matchedSignatures: [m.kind, m.cwe],
        cwe: m.cwe,
        fingerprint: dyn.fingerprint,
        dynamicFingerprint: dyn.fingerprint,
        signatureVersion: dyn.signatureVersion,
      });
    }
  }

  return findings;
}
