import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export interface IacHardeningFinding extends ScanFinding {
  ruleId: string;
}

const K8S_EXT_RE = /\.(?:ya?ml)$/i;
const TF_EXT_RE = /\.(?:tf|tf\.json)$/i;
const SENSITIVE_ADMIN_PORTS = new Set([22, 3389, 5432]);

export function analyzeIacHardening(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): IacHardeningFinding[] {
  const findings: IacHardeningFinding[] = [];

  for (const file of files) {
    if (!file.patch) continue;
    const norm = file.filename.replace(/\\/g, "/");
    const isYaml = K8S_EXT_RE.test(norm);
    const isTf = TF_EXT_RE.test(norm);
    if (!isYaml && !isTf) continue;

    const lines = addedLines(parseUnifiedPatch(file.patch));

    if (isYaml) {
      for (const line of lines) {
        const c = line.content;
        if (/\b(?:privileged|hostNetwork|hostPID)\s*:\s*true\b/i.test(c)) {
          const fp = computeDynamicFingerprint(repositoryId, file.filename, "Misconfig", c);
          findings.push({
            ruleId: "IAC_K8S_PRIVILEGED_POD",
            type: "Misconfig",
            severity: "CRITICAL",
            cwe: "CWE-250",
            confidence: "HIGH",
            description: `Kubernetes pod enables privileged/host namespace flag: ${c.trim()}`,
            fileLocation: file.filename,
            codeSnippet: c,
            lineStart: line.number,
            lineEnd: line.number,
            dynamicFingerprint: fp.fingerprint,
            signatureVersion: fp.signatureVersion,
            matchedSignatures: ["IAC_K8S_PRIVILEGED_POD"],
            remediation: "Set privileged: false and disable hostNetwork/hostPID.",
          });
        } else if (/\brunAsUser\s*:\s*0\b/.test(c) || /\bCAP_SYS_ADMIN\b/.test(c)) {
          const fp = computeDynamicFingerprint(repositoryId, file.filename, "Misconfig", c);
          findings.push({
            ruleId: "IAC_K8S_ROOT_OR_SYS_ADMIN",
            type: "Misconfig",
            severity: "HIGH",
            cwe: "CWE-250",
            confidence: "HIGH",
            description: `Kubernetes container runs as root or requests CAP_SYS_ADMIN: ${c.trim()}`,
            fileLocation: file.filename,
            codeSnippet: c,
            lineStart: line.number,
            lineEnd: line.number,
            dynamicFingerprint: fp.fingerprint,
            signatureVersion: fp.signatureVersion,
            matchedSignatures: ["IAC_K8S_ROOT_OR_SYS_ADMIN"],
            remediation: "Set runAsNonRoot: true, non-zero runAsUser, and drop ALL capabilities.",
          });
        }
      }
    }

    if (isTf) {
      const hasOpenCidr = lines.some((l) => /0\.0\.0\.0\/0/.test(l.content));
      for (const line of lines) {
        const c = line.content;
        if (/\b(?:Action|Resource)\s*=\s*(?:\[\s*)?"\*"/.test(c)) {
          const fp = computeDynamicFingerprint(repositoryId, file.filename, "Misconfig", c);
          findings.push({
            ruleId: "IAC_TF_WILDCARD_IAM",
            type: "Misconfig",
            severity: "HIGH",
            cwe: "CWE-732",
            confidence: "HIGH",
            description: `Terraform IAM policy grants wildcard permissions: ${c.trim()}`,
            fileLocation: file.filename,
            codeSnippet: c,
            lineStart: line.number,
            lineEnd: line.number,
            dynamicFingerprint: fp.fingerprint,
            signatureVersion: fp.signatureVersion,
            matchedSignatures: ["IAC_TF_WILDCARD_IAM"],
            remediation: "Scope IAM Action and Resource ARNs to least-privilege operations.",
          });
        }

        const portMatch = c.match(/\b(?:from_port|to_port)\s*=\s*(\d+)\b/);
        if (hasOpenCidr && portMatch && SENSITIVE_ADMIN_PORTS.has(Number(portMatch[1]))) {
          const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", c);
          findings.push({
            ruleId: "IAC_TF_OPEN_ADMIN_PORT",
            type: "Vulnerability",
            severity: "CRITICAL",
            cwe: "CWE-284",
            confidence: "HIGH",
            description: `Terraform security group exposes admin port ${portMatch[1]} to 0.0.0.0/0.`,
            fileLocation: file.filename,
            codeSnippet: c,
            lineStart: line.number,
            lineEnd: line.number,
            dynamicFingerprint: fp.fingerprint,
            signatureVersion: fp.signatureVersion,
            matchedSignatures: ["IAC_TF_OPEN_ADMIN_PORT"],
            remediation: "Restrict ingress cidr_blocks to VPN/bastion CIDRs instead of 0.0.0.0/0.",
          });
        }
      }
    }
  }

  return findings;
}
