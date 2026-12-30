import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export interface SsrfHardeningFinding extends ScanFinding {
  ruleId: string;
}

const CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|go|rb)$/i;
const USER_URL_VAR_RE =
  /\b(?:req\.(?:query|body|params)|request\.(?:nextUrl|url)|searchParams\.get|targetUrl|webhookUrl|callbackUrl|redirectUrl)\b/i;
const HTTP_SINK_RE =
  /\b(?:fetch|axios(?:\.(?:get|post|put|request))?|http\.request|https\.request|got)\s*\(/;
const SAFE_GUARD_RE =
  /\b(?:validateOutboundWebhookUrl|validateOutboundUrlSafety|redirect\s*:\s*["']manual["']|maxRedirects\s*:\s*0)/;

export function analyzeSsrfHardening(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): SsrfHardeningFinding[] {
  const findings: SsrfHardeningFinding[] = [];

  for (const file of files) {
    if (!file.patch || !CODE_EXT_RE.test(file.filename)) continue;
    const lines = addedLines(parseUnifiedPatch(file.patch));

    for (const line of lines) {
      const c = line.content;

      if (HTTP_SINK_RE.test(c) && USER_URL_VAR_RE.test(c) && !SAFE_GUARD_RE.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "SSRF_UNVALIDATED_HTTP_SINK",
          type: "Vulnerability",
          severity: "CRITICAL",
          cwe: "CWE-918",
          confidence: "HIGH",
          description: `User-controlled URL passed to outbound HTTP client without SSRF guard or redirect disabling: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["SSRF_UNVALIDATED_HTTP_SINK"],
          remediation:
            "Validate URLs with validateOutboundWebhookUrl() / validateOutboundUrlSafety() and set redirect: 'manual' (or maxRedirects: 0).",
        });
      }

      if (/\.startsWith\s*\(\s*["']https?:\/\//i.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "SSRF_WEAK_PREFIX_CHECK",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-918",
          confidence: "HIGH",
          description: `Naive startsWith() URL prefix check can be bypassed by userinfo (@) or open redirects: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["SSRF_WEAK_PREFIX_CHECK"],
          remediation:
            "Parse with new URL(), reject embedded credentials, and validate hostname against an exact allowlist.",
        });
      }
    }
  }

  return findings;
}
