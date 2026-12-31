/**
 * Deterministic Autofix PR Orchestrator (#3263)
 *
 * Applies safe mechanical codemods upon explicit maintainer request, commits to
 * an isolated branch, rescans the patched branch content to verify the target
 * finding disappears with zero newly introduced findings, and opens a labeled,
 * finding-linked PR only after verification passes. Any failure deletes the
 * branch immediately and records an auditable failure entry surfaced in the UI.
 */

import { createHash } from "node:crypto";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { applyScopedUnifiedDiff, isAllowedAutoRemediationPath } from "@/lib/armor/auto-remediation";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { verifyUnifiedPatchSafety } from "@/lib/patch/patch-safety";
import { runCorsCookieSecurityRules } from "@/lib/rules/cors-cookie-rules";
import { runOutboundSecurityRules } from "@/lib/rules/outbound-rules";
import { runPatternSecurityRules } from "@/lib/rules/pattern-rules";
import {
  DEFAULT_AUTOFIX_LABELS,
  isAutofixAllowed,
  parseSecureFlowConfig,
  resolveAutofixConfig,
  type GateConfig,
} from "@/lib/scanner/gate-config";
import {
  applyDeterministicAutofix,
  selectAutofixCodemod,
  type AutofixCodemodId,
  type AutofixFindingInput,
} from "./autofix-codemods";

export const AUTOFIX_PR_CREATED_ACTION = "AUTOFIX_PR_CREATED" as const;
export const AUTOFIX_PR_FAILED_ACTION = "AUTOFIX_PR_FAILED" as const;

export interface AutofixOctokitClient {
  rest: {
    repos: {
      get: (args: { owner: string; repo: string }) => Promise<{ data: { default_branch: string } }>;
      getContent?: (args: {
        owner: string;
        repo: string;
        path: string;
        ref?: string;
      }) => Promise<{ data: { content?: string; encoding?: string; type?: string } }>;
    };
    git: {
      getRef: (args: {
        owner: string;
        repo: string;
        ref: string;
      }) => Promise<{ data: { object: { sha: string } } }>;
      getCommit: (args: {
        owner: string;
        repo: string;
        commit_sha: string;
      }) => Promise<{ data: { tree: { sha: string } } }>;
      getTree: (args: { owner: string; repo: string; tree_sha: string }) => Promise<{
        data: { tree: Array<{ path?: string; type?: string; mode?: string; sha?: string }> };
      }>;
      getBlob: (args: {
        owner: string;
        repo: string;
        file_sha: string;
      }) => Promise<{ data: { content: string; encoding: string } }>;
      createBlob: (args: {
        owner: string;
        repo: string;
        content: string;
        encoding: string;
      }) => Promise<{ data: { sha: string } }>;
      createTree: (args: {
        owner: string;
        repo: string;
        base_tree: string;
        tree: Array<{ path: string; mode: string; type: string; sha: string }>;
      }) => Promise<{ data: { sha: string } }>;
      createCommit: (args: {
        owner: string;
        repo: string;
        message: string;
        tree: string;
        parents: string[];
      }) => Promise<{ data: { sha: string } }>;
      createRef: (args: {
        owner: string;
        repo: string;
        ref: string;
        sha: string;
      }) => Promise<{ data: unknown }>;
      deleteRef: (args: { owner: string; repo: string; ref: string }) => Promise<unknown>;
    };
    pulls: {
      create: (args: {
        owner: string;
        repo: string;
        title: string;
        head: string;
        base: string;
        body: string;
        draft?: boolean;
      }) => Promise<{ data: { number: number; html_url: string } }>;
    };
    issues: {
      addLabels: (args: {
        owner: string;
        repo: string;
        issue_number: number;
        labels: string[];
      }) => Promise<unknown>;
    };
  };
}

export interface AutofixPrismaClient {
  remediationPatch?: {
    upsert?: (args: unknown) => Promise<unknown>;
  };
  auditLog?: {
    create?: (args: unknown) => Promise<unknown>;
  };
}

export interface VerificationScanResult {
  passed: boolean;
  targetDisappeared: boolean;
  newFindingsCount: number;
  beforeCount: number;
  afterCount: number;
  newFindingDescriptions: string[];
  reason?: string;
}

export type AutofixScanRunner = (
  fileChanges: readonly FileChange[],
  gateConfig?: GateConfig | null,
) => ScanFinding[];

export function runDefaultAutofixVerificationRules(
  fileChanges: readonly FileChange[],
  gateConfig?: GateConfig | null,
): ScanFinding[] {
  const mutableFiles = [...fileChanges];
  const disabledRules = gateConfig?.disabledRules;
  const rawResults: ScanFinding[] = [
    ...runCorsCookieSecurityRules(mutableFiles, { disabledRules }),
    ...runPatternSecurityRules(mutableFiles, { disabledRules }),
    ...runOutboundSecurityRules(mutableFiles, { disabledRules }),
  ];

  return rawResults.map((finding) => ({
    ...finding,
    matchedSignatures: finding.matchedSignatures ?? [],
  }));
}

function toAddedDiffPatch(source: string): string {
  const lines = source.replace(/\r\n?/g, "\n").split("\n");
  if (lines.at(-1) === "") lines.pop();
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((l) => `+${l}`)].join("\n");
}

function doesFindingMatchCodemodTarget(
  scanFinding: ScanFinding,
  codemodId: AutofixCodemodId,
  targetLine?: number | null,
): boolean {
  const lineMatches =
    typeof targetLine !== "number" ||
    !Number.isFinite(targetLine) ||
    typeof scanFinding.lineStart !== "number" ||
    Math.abs(scanFinding.lineStart - targetLine) <= 10;
  if (!lineMatches) return false;

  const detectedCodemod = selectAutofixCodemod({
    type: scanFinding.type,
    cwe: scanFinding.cwe,
    fileLocation: scanFinding.fileLocation,
    lineStart: scanFinding.lineStart,
    codeSnippet: scanFinding.codeSnippet,
    description: scanFinding.description,
    matchedSignatures: scanFinding.matchedSignatures,
  });
  return detectedCodemod === codemodId;
}

function findingIdentityKey(f: ScanFinding): string {
  const sig = Array.isArray(f.matchedSignatures) ? f.matchedSignatures.join(",") : "";
  return `${f.fileLocation}::${f.type}::${sig}::${f.codeSnippet ?? ""}`;
}

/**
 * Rescans original vs patched file contents and requires:
 *  1. Target finding disappears on the patched code
 *  2. Zero new findings appear on the patched code
 */
export function verifyAutofixResolution(args: {
  filePath: string;
  originalSource: string;
  patchedSource: string;
  codemodId: AutofixCodemodId;
  targetLine?: number | null;
  gateConfig?: GateConfig | null;
  scanRunner?: AutofixScanRunner;
}): VerificationScanResult {
  const scanner = args.scanRunner ?? runDefaultAutofixVerificationRules;

  const beforeFindings = scanner(
    [
      {
        filename: args.filePath,
        patch: toAddedDiffPatch(args.originalSource),
        content: args.originalSource,
      },
    ],
    args.gateConfig,
  );
  const afterFindings = scanner(
    [
      {
        filename: args.filePath,
        patch: toAddedDiffPatch(args.patchedSource),
        content: args.patchedSource,
      },
    ],
    args.gateConfig,
  );

  const remainingTarget = afterFindings.filter((f) =>
    doesFindingMatchCodemodTarget(f, args.codemodId, args.targetLine),
  );
  const targetDisappeared = remainingTarget.length === 0;

  const beforeCounts = new Map<string, number>();
  for (const bf of beforeFindings) {
    const k = findingIdentityKey(bf);
    beforeCounts.set(k, (beforeCounts.get(k) ?? 0) + 1);
  }

  const seenAfter = new Map<string, number>();
  const newFindings: string[] = [];
  for (const af of afterFindings) {
    const k = findingIdentityKey(af);
    const prev = seenAfter.get(k) ?? 0;
    seenAfter.set(k, prev + 1);
    if (prev + 1 > (beforeCounts.get(k) ?? 0)) {
      newFindings.push(`${af.type}: ${af.description}`);
    }
  }

  const syntaxIntegrity = verifyPatchedSyntaxIntegrity(
    args.originalSource,
    args.patchedSource,
    args.filePath,
  );
  const passed = targetDisappeared && newFindings.length === 0 && syntaxIntegrity.valid;
  let reason: string | undefined;
  if (!syntaxIntegrity.valid) {
    reason = syntaxIntegrity.reason;
  } else if (!targetDisappeared) {
    reason = "Verification scan detected the target finding still present on the patched branch.";
  } else if (newFindings.length > 0) {
    reason = `Verification scan detected ${newFindings.length} new finding(s) on the patched branch: ${newFindings[0]}`;
  }

  return {
    passed,
    targetDisappeared,
    newFindingsCount: newFindings.length,
    beforeCount: beforeFindings.length,
    afterCount: afterFindings.length,
    newFindingDescriptions: newFindings,
    ...(reason ? { reason } : {}),
  };
}

async function readScopedSourceFromTree(
  octokit: AutofixOctokitClient,
  owner: string,
  repo: string,
  rootTreeSha: string,
  filePath: string,
): Promise<string | null> {
  const segments = filePath.split("/");
  let treeSha = rootTreeSha;

  for (let index = 0; index < segments.length; index++) {
    const segment = segments[index]!;
    const tree = await octokit.rest.git.getTree({ owner, repo, tree_sha: treeSha });
    const entry = tree.data.tree.find((item) => item.path === segment);
    if (!entry || !entry.sha) return null;

    if (index === segments.length - 1) {
      if (entry.type !== "blob" || (entry.mode && !["100644", "100755"].includes(entry.mode))) {
        return null;
      }
      const blob = await octokit.rest.git.getBlob({ owner, repo, file_sha: entry.sha });
      const encoding = blob.data.encoding === "base64" ? "base64" : "utf8";
      return Buffer.from(blob.data.content, encoding).toString("utf8");
    }

    if (entry.type !== "tree") return null;
    treeSha = entry.sha;
  }

  return null;
}

export async function loadBaseGateConfig(
  octokit: AutofixOctokitClient,
  owner: string,
  repo: string,
  baseRef: string,
  explicitGateConfig?: GateConfig | null,
): Promise<GateConfig | null> {
  if (explicitGateConfig) return explicitGateConfig;
  if (typeof octokit.rest.repos.getContent !== "function") return null;

  try {
    const res = await octokit.rest.repos.getContent({
      owner,
      repo,
      path: ".secureflow.json",
      ref: baseRef,
    });
    const content = res?.data?.content;
    if (typeof content !== "string" || !content.trim()) return null;
    const decoded =
      res.data.encoding === "base64" ? Buffer.from(content, "base64").toString("utf8") : content;
    return parseSecureFlowConfig(decoded);
  } catch {
    return null;
  }
}

export interface RunAutofixPrInput {
  userId: string;
  approved: boolean;
  owner: string;
  repo: string;
  finding: AutofixFindingInput & { id: string };
  gateConfig?: GateConfig | null;
  appUrl?: string;
  octokit: AutofixOctokitClient;
  prismaClient?: AutofixPrismaClient;
  scanRunner?: AutofixScanRunner;
}

export type RunAutofixPrResult =
  | {
      ok: true;
      branch: string;
      commitSha: string;
      pullRequestUrl: string;
      pullRequestNumber: number;
      codemodId: AutofixCodemodId;
      labels: string[];
      patchDiff: string;
      verification: VerificationScanResult;
    }
  | {
      ok: false;
      status: number;
      error: string;
      branchDeleted: boolean;
      codemodId?: AutofixCodemodId;
      verification?: VerificationScanResult;
    };

async function recordAutofixAudit(
  prismaClient: AutofixPrismaClient | undefined,
  data: {
    userId: string;
    action: typeof AUTOFIX_PR_CREATED_ACTION | typeof AUTOFIX_PR_FAILED_ACTION;
    findingId: string;
    decision: "ALLOW" | "DENY";
    metadata: Record<string, unknown>;
  },
) {
  if (typeof prismaClient?.auditLog?.create !== "function") return;
  try {
    await prismaClient.auditLog.create({
      data: sanitizeAuditLogInput({
        userId: data.userId,
        action: data.action,
        resource: `finding:${data.findingId}`,
        decision: data.decision,
        metadata: data.metadata,
      }),
    });
  } catch {
    // Audit logging must not mask error returns
  }
}

async function updateRemediationPatchStatus(
  prismaClient: AutofixPrismaClient | undefined,
  findingId: string,
  patchDiff: string,
  status: string,
) {
  if (typeof prismaClient?.remediationPatch?.upsert !== "function") return;
  try {
    await prismaClient.remediationPatch.upsert({
      where: { findingId },
      update: { patchDiff, status },
      create: { findingId, patchDiff, status },
    });
  } catch {
    // Do not hide primary error if persistence upsert fails
  }
}

/**
 * Executes the end-to-end verified deterministic autofix workflow:
 *   explicit approval -> per-repo/rule opt-in -> codemod -> isolated branch
 *   -> verification rescan -> open labeled PR (or delete branch + report failure).
 */
export async function runDeterministicAutofixPr(
  input: RunAutofixPrInput,
): Promise<RunAutofixPrResult> {
  const { userId, owner, repo, finding, octokit, prismaClient } = input;

  if (!input.approved) {
    return {
      ok: false,
      status: 400,
      error: "Explicit maintainer confirmation is required before running autofix.",
      branchDeleted: false,
    };
  }

  if (!isAllowedAutoRemediationPath(finding.fileLocation)) {
    return {
      ok: false,
      status: 403,
      error: "Finding path is outside the allowed src/** autofix scope.",
      branchDeleted: false,
    };
  }

  const codemodId = selectAutofixCodemod(finding);
  if (!codemodId) {
    return {
      ok: false,
      status: 400,
      error: `No safe deterministic codemod is available for '${finding.type}'.`,
      branchDeleted: false,
    };
  }

  let createdBranch: string | null = null;
  let patchDiffForAudit = "";

  const failAndCleanup = async (
    status: number,
    error: string,
    extra: { verification?: VerificationScanResult } = {},
  ): Promise<RunAutofixPrResult> => {
    let branchDeleted = false;
    if (createdBranch) {
      try {
        await octokit.rest.git.deleteRef({
          owner,
          repo,
          ref: `heads/${createdBranch}`,
        });
        branchDeleted = true;
      } catch {
        branchDeleted = false;
      }
    }

    if (patchDiffForAudit) {
      await updateRemediationPatchStatus(
        prismaClient,
        finding.id,
        patchDiffForAudit,
        "AUTOFIX_FAILED",
      );
    }

    await recordAutofixAudit(prismaClient, {
      userId,
      action: AUTOFIX_PR_FAILED_ACTION,
      findingId: finding.id,
      decision: "DENY",
      metadata: {
        findingId: finding.id,
        repository: `${owner}/${repo}`,
        fileLocation: finding.fileLocation,
        codemodId,
        branch: createdBranch,
        branchDeleted,
        error,
        ...(extra.verification ? { verification: extra.verification } : {}),
      },
    });

    return {
      ok: false,
      status,
      error,
      branchDeleted,
      codemodId,
      ...(extra.verification ? { verification: extra.verification } : {}),
    };
  };

  try {
    const repoInfo = await octokit.rest.repos.get({ owner, repo });
    const baseBranch = repoInfo.data.default_branch;

    const gateConfig = await loadBaseGateConfig(octokit, owner, repo, baseBranch, input.gateConfig);

    if (!isAutofixAllowed(gateConfig, codemodId)) {
      return await failAndCleanup(
        403,
        `Autofix is not opted in for ${owner}/${repo} and rule '${codemodId}'. Enable it in .secureflow.json under autofix.enabled and autofix.enabledRules.`,
      );
    }

    const baseRef = await octokit.rest.git.getRef({ owner, repo, ref: `heads/${baseBranch}` });
    const baseCommit = await octokit.rest.git.getCommit({
      owner,
      repo,
      commit_sha: baseRef.data.object.sha,
    });

    const originalSource = await readScopedSourceFromTree(
      octokit,
      owner,
      repo,
      baseCommit.data.tree.sha,
      finding.fileLocation,
    );
    if (originalSource === null) {
      return await failAndCleanup(
        409,
        "Target source file could not be read from the base branch.",
      );
    }

    const codemodResult = applyDeterministicAutofix(finding, originalSource);
    if (!codemodResult.applicable || !codemodResult.fixedContent || !codemodResult.patchDiff) {
      return await failAndCleanup(
        422,
        codemodResult.reason ?? "Deterministic codemod could not produce a safe patch.",
      );
    }

    const patchSafety = verifyUnifiedPatchSafety(codemodResult.patchDiff, {
      expectedPath: finding.fileLocation,
    });
    if (!patchSafety.safe) {
      return await failAndCleanup(
        422,
        `Generated patch failed safety checks: ${patchSafety.violations.map((v) => v.message).join("; ")}`,
      );
    }

    patchDiffForAudit = codemodResult.patchDiff;
    const patchedContent = applyScopedUnifiedDiff(
      codemodResult.patchDiff,
      finding.fileLocation,
      originalSource,
    );

    const preCommitSyntax = verifyPatchedSyntaxIntegrity(
      originalSource,
      patchedContent,
      finding.fileLocation,
    );
    if (!preCommitSyntax.valid) {
      return await failAndCleanup(
        422,
        preCommitSyntax.reason ?? "Generated autofix failed delimiter syntax integrity check.",
      );
    }

    // Create branch with patched commit so we can rescan the branch before creating any PR
    const blob = await octokit.rest.git.createBlob({
      owner,
      repo,
      content: patchedContent,
      encoding: "utf-8",
    });
    const tree = await octokit.rest.git.createTree({
      owner,
      repo,
      base_tree: baseCommit.data.tree.sha,
      tree: [{ path: finding.fileLocation, mode: "100644", type: "blob", sha: blob.data.sha }],
    });
    const commit = await octokit.rest.git.createCommit({
      owner,
      repo,
      message: `fix(security): ${codemodResult.shortTitle ?? codemodId.toLowerCase()} (#${finding.id.slice(-8)})`,
      tree: tree.data.sha,
      parents: [baseRef.data.object.sha],
    });

    const patchHash = createHash("sha256")
      .update(codemodResult.patchDiff)
      .digest("hex")
      .slice(0, 10);
    const branch = `secureflow/autofix-${finding.id.slice(-8)}-${patchHash}`;

    await octokit.rest.git.createRef({
      owner,
      repo,
      ref: `refs/heads/${branch}`,
      sha: commit.data.sha,
    });
    createdBranch = branch;

    // Rescan the newly created branch before creating the PR
    let branchSourceToVerify = patchedContent;
    try {
      const branchRef = await octokit.rest.git.getRef({ owner, repo, ref: `heads/${branch}` });
      const branchCommit = await octokit.rest.git.getCommit({
        owner,
        repo,
        commit_sha: branchRef.data.object.sha,
      });
      const fetchedBranchSource = await readScopedSourceFromTree(
        octokit,
        owner,
        repo,
        branchCommit.data.tree.sha,
        finding.fileLocation,
      );
      if (typeof fetchedBranchSource === "string" && fetchedBranchSource.length > 0) {
        branchSourceToVerify = fetchedBranchSource;
      }
    } catch {
      // Minimal test mocks without branch re-read fall back to committed patchedContent
    }

    const verification = verifyAutofixResolution({
      filePath: finding.fileLocation,
      originalSource,
      patchedSource: branchSourceToVerify,
      codemodId,
      targetLine: finding.lineStart,
      gateConfig,
      scanRunner: input.scanRunner,
    });

    if (!verification.passed) {
      return await failAndCleanup(
        422,
        verification.reason ?? "Patched branch failed security verification rescan.",
        { verification },
      );
    }

    const autofixConfig = resolveAutofixConfig(gateConfig);
    const labels =
      autofixConfig.labels && autofixConfig.labels.length > 0
        ? autofixConfig.labels
        : [...DEFAULT_AUTOFIX_LABELS];

    const appUrl = (input.appUrl ?? process.env.NEXT_PUBLIC_APP_URL ?? "").replace(/\/+$/, "");
    const findingLink = appUrl
      ? `[Finding ${finding.id}](${appUrl}/dashboard/findings/${finding.id})`
      : `Finding \`${finding.id}\``;

    const prBody = [
      "## SecureFlow Verified Autofix",
      "",
      `- **Linked Finding:** ${findingLink}`,
      `- **Codemod Rule:** \`${codemodId}\``,
      `- **File:** \`${finding.fileLocation}\``,
      `- **Summary:** ${codemodResult.summary}`,
      `- **Verification Rescan:** Passed (target finding resolved; ${verification.newFindingsCount} new findings introduced)`,
      "",
      "Please review and run CI checks before merging.",
    ].join("\n");

    const prRes = await octokit.rest.pulls.create({
      owner,
      repo,
      title: `fix(security): ${codemodResult.shortTitle ?? "apply verified autofix"} in ${finding.fileLocation}`,
      head: branch,
      base: baseBranch,
      draft: false,
      body: prBody,
    });

    if (typeof octokit.rest.issues?.addLabels === "function") {
      await octokit.rest.issues.addLabels({
        owner,
        repo,
        issue_number: prRes.data.number,
        labels,
      });
    }

    await updateRemediationPatchStatus(
      prismaClient,
      finding.id,
      codemodResult.patchDiff,
      "PR_CREATED",
    );

    await recordAutofixAudit(prismaClient, {
      userId,
      action: AUTOFIX_PR_CREATED_ACTION,
      findingId: finding.id,
      decision: "ALLOW",
      metadata: {
        findingId: finding.id,
        repository: `${owner}/${repo}`,
        fileLocation: finding.fileLocation,
        codemodId,
        branch,
        commitSha: commit.data.sha,
        pullRequestUrl: prRes.data.html_url,
        pullRequestNumber: prRes.data.number,
        labels,
        verification,
      },
    });

    return {
      ok: true,
      branch,
      commitSha: commit.data.sha,
      pullRequestUrl: prRes.data.html_url,
      pullRequestNumber: prRes.data.number,
      codemodId,
      labels,
      patchDiff: codemodResult.patchDiff,
      verification,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : "Autofix execution failed";
    return await failAndCleanup(502, `Autofix failed: ${message}`);
  }
}

import { verifyPatchedSyntaxIntegrity } from "./multi-codemod-syntax-guard";
