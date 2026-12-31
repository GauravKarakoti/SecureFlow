import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export interface CryptoHardeningFinding extends ScanFinding {
  ruleId: string;
}

const CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|go|rb)$/i;
const WEAK_HASH_RE = /\b(?:createHash\s*\(\s*["'](?:md5|sha1)["']\)|hashlib\.(?:md5|sha1)\s*\()/i;
const INSECURE_CIPHER_RE =
  /\bcreateCipheriv\s*\(\s*["'](?:aes-\d+-ecb|des|des-ede3|rc4|bf-ecb)["']/i;
const STATIC_IV_RE =
  /\bcreateCipheriv\s*\([^,]+,[^,]+,\s*(?:["'][^"']+["']|Buffer\.from\s*\(\s*["'][^"']+["']|Buffer\.alloc\s*\(\s*\d+\s*,\s*0\s*\))/i;
const MATH_RANDOM_SECURITY_RE =
  /\b(?:token|secret|key|session|nonce|salt|otp|password)\b.*Math\.random\s*\(|Math\.random\s*\(.*\b(?:token|secret|key|session|nonce|salt|otp)\b/i;

export function analyzeCryptoHardening(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): CryptoHardeningFinding[] {
  const findings: CryptoHardeningFinding[] = [];

  for (const file of files) {
    if (!file.patch || !CODE_EXT_RE.test(file.filename)) continue;
    const lines = addedLines(parseUnifiedPatch(file.patch));

    for (const line of lines) {
      const c = line.content;

      if (WEAK_HASH_RE.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "CRYPTO_WEAK_HASH",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-327",
          confidence: "HIGH",
          description: `Weak cryptographic hash (MD5/SHA-1) detected: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["CRYPTO_WEAK_HASH"],
          remediation:
            "Use SHA-256/SHA-512 for integrity digests or Argon2/scrypt/bcrypt for passwords.",
        });
      }

      if (INSECURE_CIPHER_RE.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "CRYPTO_INSECURE_CIPHER_MODE",
          type: "Vulnerability",
          severity: "CRITICAL",
          cwe: "CWE-327",
          confidence: "HIGH",
          description: `Insecure cipher or ECB mode detected: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["CRYPTO_INSECURE_CIPHER_MODE"],
          remediation:
            "Use authenticated encryption such as aes-256-gcm with a unique random 12-byte IV.",
        });
      }

      if (STATIC_IV_RE.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "CRYPTO_STATIC_IV",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-329",
          confidence: "HIGH",
          description: `Hardcoded or zeroed initialization vector (IV) in createCipheriv: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["CRYPTO_STATIC_IV"],
          remediation: "Generate a fresh random IV per encryption via crypto.randomBytes(12).",
        });
      }

      if (MATH_RANDOM_SECURITY_RE.test(c)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
        findings.push({
          ruleId: "CRYPTO_INSECURE_RANDOM",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-338",
          confidence: "HIGH",
          description: `Non-cryptographic Math.random() used for security-sensitive value: ${c.trim()}`,
          fileLocation: file.filename,
          codeSnippet: c,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["CRYPTO_INSECURE_RANDOM"],
          remediation:
            "Use crypto.randomBytes() or crypto.randomUUID() for tokens, nonces, and keys.",
        });
      }
    }
  }

  return findings;
}
