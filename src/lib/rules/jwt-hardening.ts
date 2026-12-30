import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export interface JwtHardeningFinding extends ScanFinding {
  ruleId: string;
}

const CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|go|rb)$/i;

export function analyzeJwtHardening(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): JwtHardeningFinding[] {
  const findings: JwtHardeningFinding[] = [];

  for (const file of files) {
    if (!file.patch || !CODE_EXT_RE.test(file.filename)) continue;
    const lines = addedLines(parseUnifiedPatch(file.patch));

    for (const line of lines) {
      const c = line.content;

      if (/(?:alg(?:orithm)?s?\s*[:=]\s*(?:\[\s*)?["']none["'])/i.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "JWT_ALG_NONE_ACCEPTED",
          type: "Vulnerability",
          severity: "CRITICAL",
          cwe: "CWE-347",
          confidence: "HIGH",
          description: `JWT configuration permits insecure "none" algorithm: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["JWT_ALG_NONE_ACCEPTED"],
          remediation:
            "Explicitly restrict JWT algorithms to strong primitives (e.g., ['RS256'] or ['HS256']).",
        });
      }

      if (/\bjwt\.decode\s*\(/i.test(c) && !/\bjwt\.verify\s*\(/i.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "JWT_UNVERIFIED_DECODE",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-347",
          confidence: "HIGH",
          description: `jwt.decode() parses claims without cryptographic signature verification: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["JWT_UNVERIFIED_DECODE"],
          remediation:
            "Use jwt.verify() with an explicit algorithms allowlist and secret/public key.",
        });
      }

      if (/\bignoreExpiration\s*:\s*true\b/i.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "JWT_IGNORE_EXPIRATION",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-347",
          confidence: "HIGH",
          description: `JWT verification disables expiration enforcement (ignoreExpiration: true): ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["JWT_IGNORE_EXPIRATION"],
          remediation: "Enforce exp/iss/aud claims in jwt.verify() without ignoreExpiration: true.",
        });
      }

      const signSecretMatch = c.match(/\bjwt\.(?:sign|verify)\s*\([^,]+,\s*["']([^"']{1,24})["']/);
      if (signSecretMatch) {
        const fp = computeDynamicFingerprint(
          repositoryId,
          file.filename,
          "Vulnerability",
          "jwt-weak-hmac",
        );
        findings.push({
          ruleId: "JWT_WEAK_HARDCODED_HMAC",
          type: "Vulnerability",
          severity: "CRITICAL",
          cwe: "CWE-327",
          confidence: "HIGH",
          description: "JWT signed or verified with a short/hardcoded literal HMAC secret.",
          fileLocation: file.filename,
          codeSnippet: c.replace(signSecretMatch[1]!, "[REDACTED]"),
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["JWT_WEAK_HARDCODED_HMAC"],
          remediation: "Load a high-entropy (>=32 bytes) signing key from environment/KMS.",
        });
      }
    }
  }

  return findings;
}
