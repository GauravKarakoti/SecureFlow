import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export interface CorsCookieHardeningFinding extends ScanFinding {
  ruleId: string;
}

const CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|go|rb)$/i;
const CORS_WILDCARD_RE =
  /Access-Control-Allow-Origin["']?\s*[,:=]\s*["']\*["']|origin\s*:\s*(?:true|["']\*["'])/i;
const CORS_CREDENTIALS_RE =
  /Access-Control-Allow-Credentials["']?\s*[,:=]\s*(?:["']true["']|true)|credentials\s*:\s*true/i;
const CORS_REFLECT_RE = /Access-Control-Allow-Origin["']?\s*[,:=]\s*req\.headers\.origin/i;
const COOKIE_CALL_RE = /\b(?:cookies\.set|res\.cookie|setCookie)\s*\(/i;

export function analyzeCorsCookieHardening(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): CorsCookieHardeningFinding[] {
  const findings: CorsCookieHardeningFinding[] = [];

  for (const file of files) {
    if (!file.patch || !CODE_EXT_RE.test(file.filename)) continue;
    const lines = addedLines(parseUnifiedPatch(file.patch));
    const hasCredentials = lines.some((l) => CORS_CREDENTIALS_RE.test(l.content));

    for (const line of lines) {
      const c = line.content;

      if (CORS_WILDCARD_RE.test(c) && hasCredentials) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "CORS_WILDCARD_WITH_CREDENTIALS",
          type: "Vulnerability",
          severity: "CRITICAL",
          cwe: "CWE-942",
          confidence: "HIGH",
          description: `Wildcard CORS origin combined with credentials enabled: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["CORS_WILDCARD_WITH_CREDENTIALS"],
          remediation: "Restrict Access-Control-Allow-Origin to an explicit origin allowlist.",
        });
      }

      if (CORS_REFLECT_RE.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "CORS_UNVALIDATED_ORIGIN_REFLECTION",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-942",
          confidence: "HIGH",
          description: `Request Origin header reflected directly into Access-Control-Allow-Origin: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["CORS_UNVALIDATED_ORIGIN_REFLECTION"],
          remediation: "Validate req.headers.origin against a strict allowlist before reflecting.",
        });
      }

      if (
        COOKIE_CALL_RE.test(c) &&
        (/httpOnly\s*:\s*false/i.test(c) || /secure\s*:\s*false/i.test(c))
      ) {
        const cwe = /secure\s*:\s*false/i.test(c) ? "CWE-614" : "CWE-1004";
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Misconfig", c);
        findings.push({
          ruleId: "COOKIE_INSECURE_FLAG",
          type: "Misconfig",
          severity: "HIGH",
          cwe,
          confidence: "HIGH",
          description: `Cookie explicitly disables httpOnly or secure protection: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["COOKIE_INSECURE_FLAG"],
          remediation: "Set httpOnly: true, secure: true, and sameSite: 'lax' or 'strict'.",
        });
      }
    }
  }

  return findings;
}
