import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export interface WorkflowHardeningFinding extends ScanFinding {
  ruleId: string;
}

const SHA_PINNED_RE = /^[^@\s]+@[0-9a-f]{40}(?:\s|$)/i;
const OIDC_WRITE_RE = /\bid-token\s*:\s*write\b/i;
const WRITE_ALL_RE = /\bpermissions\s*:\s*write-all\b/i;
const PR_TARGET_RE = /\bpull_request_target\b/;
const UNTRUSTED_EXPR_RE =
  /\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.ref)|comment\.body|issue\.(?:title|body))\s*\}\}/;

function isWorkflowPath(filename: string): boolean {
  const norm = filename.replace(/\\/g, "/").toLowerCase();
  return norm.includes(".github/workflows/") && (norm.endsWith(".yml") || norm.endsWith(".yaml"));
}

export function analyzeWorkflowHardening(
  files: readonly FileChange[],
  repositoryId: string = "default-repo",
): WorkflowHardeningFinding[] {
  const findings: WorkflowHardeningFinding[] = [];

  for (const file of files) {
    if (!isWorkflowPath(file.filename) || !file.patch) continue;
    const parsed = parseUnifiedPatch(file.patch);
    const lines = addedLines(parsed);
    const hasPrTarget = lines.some((l) => PR_TARGET_RE.test(l.content));

    for (const line of lines) {
      const content = line.content;

      if (OIDC_WRITE_RE.test(content) && hasPrTarget) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", content);
        findings.push({
          ruleId: "WORKFLOW_OIDC_PR_TARGET",
          type: "Vulnerability",
          severity: "CRITICAL",
          cwe: "CWE-829",
          confidence: "HIGH",
          description:
            "OIDC id-token: write combined with pull_request_target allows untrusted cloud role assumption.",
          fileLocation: file.filename,
          codeSnippet: content,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["WORKFLOW_OIDC_PR_TARGET"],
          remediation:
            "Restrict id-token: write to protected branch push/workflow_dispatch jobs, never pull_request_target.",
        });
      }

      if (WRITE_ALL_RE.test(content)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Misconfig", content);
        findings.push({
          ruleId: "WORKFLOW_WRITE_ALL_PERMISSIONS",
          type: "Misconfig",
          severity: "HIGH",
          cwe: "CWE-829",
          confidence: "HIGH",
          description: "Workflow grants permissions: write-all instead of least-privilege scopes.",
          fileLocation: file.filename,
          codeSnippet: content,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["WORKFLOW_WRITE_ALL_PERMISSIONS"],
          remediation:
            "Replace permissions: write-all with explicit minimal scopes such as contents: read.",
        });
      }

      const usesMatch = content.match(/\buses\s*:\s*([^\s#]+)/);
      if (usesMatch && !usesMatch[1]!.startsWith("./") && !SHA_PINNED_RE.test(usesMatch[1]!)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Misconfig", content);
        findings.push({
          ruleId: "WORKFLOW_UNPINNED_SHA",
          type: "Misconfig",
          severity: "MEDIUM",
          cwe: "CWE-829",
          confidence: "HIGH",
          description: `Third-party action "${usesMatch[1]}" is not pinned to a 40-character commit SHA.`,
          fileLocation: file.filename,
          codeSnippet: content,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["WORKFLOW_UNPINNED_SHA"],
          remediation: "Pin external actions to a full 40-char commit SHA.",
        });
      }

      if (UNTRUSTED_EXPR_RE.test(content)) {
        const fp = computeDynamicFingerprint(repositoryId, file.filename, "Vulnerability", content);
        findings.push({
          ruleId: "WORKFLOW_SCRIPT_INJECTION_EXPR",
          type: "Vulnerability",
          severity: "HIGH",
          cwe: "CWE-94",
          confidence: "HIGH",
          description: "Untrusted GitHub event expression interpolated directly in workflow step.",
          fileLocation: file.filename,
          codeSnippet: content,
          lineStart: line.number,
          lineEnd: line.number,
          dynamicFingerprint: fp.fingerprint,
          signatureVersion: fp.signatureVersion,
          matchedSignatures: ["WORKFLOW_SCRIPT_INJECTION_EXPR"],
          remediation:
            "Bind github.event.* expressions to env: variables before referencing in run:.",
        });
      }
    }
  }

  return findings;
}
