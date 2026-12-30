import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export interface OpenRedirectHardeningFinding extends ScanFinding {
  ruleId: string;
}

const CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|go|rb)$/i;
const REDIRECT_SINK_RE =
  /\b(?:NextResponse\.redirect|res\.redirect|redirect)\s*\(|window\.location(?:\.href)?\s*=/;
const USER_REDIRECT_PARAM_RE =
  /\b(?:req\.(?:query|body|params)|searchParams\.get|next|returnTo|redirectUrl|callbackUrl)\b/i;
const NAIVE_SLASH_CHECK_RE = /\.startsWith\s*\(\s*["']\/["']\s*\)/;
const STRICT_RELATIVE_GUARD_RE =
  /startsWith\s*\(\s*["']\/\/["']\s*\)|startsWith\s*\(\s*["']\/\\\\["']\s*\)|isSafeRelativeRedirect/;

export function analyzeOpenRedirectHardening(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): OpenRedirectHardeningFinding[] {
  const findings: OpenRedirectHardeningFinding[] = [];

  for (const file of files) {
    if (!file.patch || !CODE_EXT_RE.test(file.filename)) continue;
    const lines = addedLines(parseUnifiedPatch(file.patch));
    const hasStrictGuard = lines.some((l) => STRICT_RELATIVE_GUARD_RE.test(l.content));

    for (const line of lines) {
      const c = line.content;

      if (REDIRECT_SINK_RE.test(c) && USER_REDIRECT_PARAM_RE.test(c) && !hasStrictGuard) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "OPEN_REDIRECT_UNVALIDATED_SINK",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-601",
          confidence: "HIGH",
          description: `User-controlled redirect target passed to redirect sink without relative-path validation: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["OPEN_REDIRECT_UNVALIDATED_SINK"],
          remediation:
            "Validate redirect targets against an allowlist or ensure single-leading-slash relative paths rejecting '//' and '/\\'.",
        });
      }

      if (NAIVE_SLASH_CHECK_RE.test(c) && !hasStrictGuard) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "OPEN_REDIRECT_PROTOCOL_RELATIVE_BYPASS",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-601",
          confidence: "HIGH",
          description: `Naive startsWith("/") redirect check is bypassed by protocol-relative "//evil.com" or "/\\evil.com": ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["OPEN_REDIRECT_PROTOCOL_RELATIVE_BYPASS"],
          remediation: "Reject paths starting with '//' or '/\\' after checking startsWith('/').",
        });
      }
    }
  }

  return findings;
}
