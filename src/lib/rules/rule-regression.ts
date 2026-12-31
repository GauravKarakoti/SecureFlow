import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { historicalSampleToFileChange, type HistoricalDiffSample } from "./historical-corpus";
import { runAllRegisteredRules, type RuleExecutionFinding } from "./registry";

export const DEFAULT_APPROVAL_LABEL = "rule-regression-approved";
export const RULE_REGRESSION_COMMENT_MARKER = "<!-- secureflow-rule-regression -->";

export interface RuleRegressionThresholds {
  /** Maximum newly added findings before requiring explicit approval label. */
  maxAdded: number;
  /** Maximum removed findings before requiring explicit approval label. */
  maxRemoved: number;
  /** Maximum modified findings (severity/type/cwe/confidence shifts). */
  maxChanged: number;
  /** Maximum combined delta (`added + removed + changed`) before requiring label. */
  maxTotalDelta: number;
  /** Label name that unlocks merging a large rule regression change. */
  approvalLabel: string;
}

export const DEFAULT_REGRESSION_THRESHOLDS: RuleRegressionThresholds = {
  maxAdded: 5,
  maxRemoved: 3,
  maxChanged: 5,
  maxTotalDelta: 5,
  approvalLabel: DEFAULT_APPROVAL_LABEL,
};

export interface CorpusFindingRecord {
  sampleId: string;
  ruleId: string;
  runnerId: string;
  runnerName: string;
  matchKey: string;
  severity: string;
  type: string;
  cwe?: string;
  confidence?: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  maskedSnippet: string;
  description: string;
}

export interface RuleRegressionSnapshot {
  ref: string;
  corpusCount: number;
  findings: CorpusFindingRecord[];
}

export interface RuleChangeExample {
  sampleId: string;
  fileLocation: string;
  lineStart: number;
  severity: string;
  type: string;
  maskedSnippet: string;
  description: string;
}

export interface RuleModifiedExample {
  sampleId: string;
  fileLocation: string;
  lineStart: number;
  beforeSeverity: string;
  afterSeverity: string;
  beforeType: string;
  afterType: string;
  maskedSnippet: string;
}

export interface RuleRegressionDelta {
  ruleId: string;
  runnerId: string;
  baselineCount: number;
  candidateCount: number;
  addedCount: number;
  removedCount: number;
  changedCount: number;
  netDelta: number;
  addedExamples: RuleChangeExample[];
  removedExamples: RuleChangeExample[];
  changedExamples: RuleModifiedExample[];
}

export interface RuleRegressionGateDecision {
  isLargeChange: boolean;
  requiresApproval: boolean;
  approvalLabel: string;
  approved: boolean;
  prLabels: string[];
  reasons: string[];
}

export interface RuleRegressionReport {
  baselineRef: string;
  candidateRef: string;
  corpusSize: number;
  totalBaselineFindings: number;
  totalCandidateFindings: number;
  totalAdded: number;
  totalRemoved: number;
  totalChanged: number;
  totalDelta: number;
  rulesWithChanges: number;
  rules: RuleRegressionDelta[];
  gate: RuleRegressionGateDecision;
}

export type RuleRunnerExecutor = (
  files: readonly FileChange[],
  context?: { repositoryId?: string },
) => RuleExecutionFinding[];

/**
 * Resolves a deterministic rule ID for a finding emitted by a registered runner.
 */
export function resolveFindingRuleId(entry: RuleExecutionFinding): string {
  const sig = entry.finding.matchedSignatures?.find(
    (s) => typeof s === "string" && s.trim().length > 0,
  );
  if (sig) return sig.trim();
  if (typeof entry.finding.policyName === "string" && entry.finding.policyName.trim().length > 0) {
    return entry.finding.policyName.trim();
  }
  return entry.runnerId;
}

/**
 * Executes a deterministic rule runner over every anonymized corpus sample
 * and returns normalized, strictly masked finding records.
 */
export function runCorpusEvaluation(
  samples: readonly HistoricalDiffSample[],
  options: {
    ref?: string;
    executor?: RuleRunnerExecutor;
  } = {},
): RuleRegressionSnapshot {
  const executor = options.executor ?? runAllRegisteredRules;
  const records: CorpusFindingRecord[] = [];

  for (const sample of samples) {
    const file = historicalSampleToFileChange(sample);
    const executions = executor([file], {
      repositoryId: `regression-${sample.category}`,
    });

    const occurrenceCounter = new Map<string, number>();

    for (const entry of executions) {
      const finding: ScanFinding = entry.finding;
      const ruleId = resolveFindingRuleId(entry);
      const lineStart =
        typeof finding.lineStart === "number" && finding.lineStart > 0 ? finding.lineStart : 1;
      const lineEnd =
        typeof finding.lineEnd === "number" && finding.lineEnd >= lineStart
          ? finding.lineEnd
          : lineStart;
      const baseKey = `${sample.id}::${ruleId}::${finding.fileLocation || sample.filename}::${lineStart}`;
      const occ = occurrenceCounter.get(baseKey) ?? 0;
      occurrenceCounter.set(baseKey, occ + 1);

      records.push({
        sampleId: sample.id,
        ruleId,
        runnerId: entry.runnerId,
        runnerName: entry.runnerName,
        matchKey: `${baseKey}#${occ}`,
        severity: String(finding.severity || "MEDIUM").toUpperCase(),
        type: String(finding.type || "Security Issue"),
        cwe: finding.cwe,
        confidence: finding.confidence,
        fileLocation: finding.fileLocation || sample.filename,
        lineStart,
        lineEnd,
        maskedSnippet: maskFindingText(String(finding.codeSnippet || "")).slice(0, 180),
        description: maskFindingText(String(finding.description || "")).slice(0, 220),
      });
    }
  }

  return {
    ref: options.ref ?? "HEAD",
    corpusCount: samples.length,
    findings: records,
  };
}

function hasFindingChanged(before: CorpusFindingRecord, after: CorpusFindingRecord): boolean {
  return (
    before.severity !== after.severity ||
    before.type !== after.type ||
    (before.cwe ?? "") !== (after.cwe ?? "") ||
    (before.confidence ?? "") !== (after.confidence ?? "")
  );
}

/**
 * Compares baseline (old rules) vs candidate (new rules) snapshots and
 * determines whether an explicit approval label is required.
 */
export function compareRuleSnapshots(params: {
  baseline: RuleRegressionSnapshot;
  candidate: RuleRegressionSnapshot;
  thresholds?: Partial<RuleRegressionThresholds>;
  prLabels?: readonly string[];
  maxExamplesPerRule?: number;
}): RuleRegressionReport {
  const { baseline, candidate } = params;
  const maxExamples = params.maxExamplesPerRule ?? 3;
  const thresholds: RuleRegressionThresholds = {
    ...DEFAULT_REGRESSION_THRESHOLDS,
    ...params.thresholds,
  };
  const normalizedLabels = (params.prLabels ?? []).map((l) => l.trim()).filter(Boolean);

  const baselineByKey = new Map<string, CorpusFindingRecord>();
  for (const record of baseline.findings) {
    baselineByKey.set(record.matchKey, record);
  }

  const candidateByKey = new Map<string, CorpusFindingRecord>();
  for (const record of candidate.findings) {
    candidateByKey.set(record.matchKey, record);
  }

  const deltaMap = new Map<string, RuleRegressionDelta>();

  const ensureRule = (ruleId: string, runnerId: string): RuleRegressionDelta => {
    let existing = deltaMap.get(ruleId);
    if (!existing) {
      existing = {
        ruleId,
        runnerId,
        baselineCount: 0,
        candidateCount: 0,
        addedCount: 0,
        removedCount: 0,
        changedCount: 0,
        netDelta: 0,
        addedExamples: [],
        removedExamples: [],
        changedExamples: [],
      };
      deltaMap.set(ruleId, existing);
    }
    return existing;
  };

  for (const before of baseline.findings) {
    const entry = ensureRule(before.ruleId, before.runnerId);
    entry.baselineCount += 1;

    const after = candidateByKey.get(before.matchKey);
    if (!after) {
      entry.removedCount += 1;
      if (entry.removedExamples.length < maxExamples) {
        entry.removedExamples.push({
          sampleId: before.sampleId,
          fileLocation: before.fileLocation,
          lineStart: before.lineStart,
          severity: before.severity,
          type: before.type,
          maskedSnippet: before.maskedSnippet,
          description: before.description,
        });
      }
    } else if (hasFindingChanged(before, after)) {
      entry.changedCount += 1;
      if (entry.changedExamples.length < maxExamples) {
        entry.changedExamples.push({
          sampleId: after.sampleId,
          fileLocation: after.fileLocation,
          lineStart: after.lineStart,
          beforeSeverity: before.severity,
          afterSeverity: after.severity,
          beforeType: before.type,
          afterType: after.type,
          maskedSnippet: after.maskedSnippet || before.maskedSnippet,
        });
      }
    }
  }

  for (const after of candidate.findings) {
    const entry = ensureRule(after.ruleId, after.runnerId);
    entry.candidateCount += 1;

    if (!baselineByKey.has(after.matchKey)) {
      entry.addedCount += 1;
      if (entry.addedExamples.length < maxExamples) {
        entry.addedExamples.push({
          sampleId: after.sampleId,
          fileLocation: after.fileLocation,
          lineStart: after.lineStart,
          severity: after.severity,
          type: after.type,
          maskedSnippet: after.maskedSnippet,
          description: after.description,
        });
      }
    }
  }

  const rules = [...deltaMap.values()]
    .map((r) => ({
      ...r,
      netDelta: r.candidateCount - r.baselineCount,
    }))
    .sort((a, b) => {
      const aActivity = a.addedCount + a.removedCount + a.changedCount;
      const bActivity = b.addedCount + b.removedCount + b.changedCount;
      if (aActivity !== bActivity) return bActivity - aActivity;
      return a.ruleId.localeCompare(b.ruleId);
    });

  const totalAdded = rules.reduce((sum, r) => sum + r.addedCount, 0);
  const totalRemoved = rules.reduce((sum, r) => sum + r.removedCount, 0);
  const totalChanged = rules.reduce((sum, r) => sum + r.changedCount, 0);
  const totalDelta = totalAdded + totalRemoved + totalChanged;

  const reasons: string[] = [];
  if (totalAdded > thresholds.maxAdded) {
    reasons.push(`Added ${totalAdded} findings (exceeds maxAdded=${thresholds.maxAdded})`);
  }
  if (totalRemoved > thresholds.maxRemoved) {
    reasons.push(`Removed ${totalRemoved} findings (exceeds maxRemoved=${thresholds.maxRemoved})`);
  }
  if (totalChanged > thresholds.maxChanged) {
    reasons.push(`Changed ${totalChanged} findings (exceeds maxChanged=${thresholds.maxChanged})`);
  }
  if (totalDelta > thresholds.maxTotalDelta) {
    reasons.push(
      `Total finding delta ${totalDelta} (exceeds maxTotalDelta=${thresholds.maxTotalDelta})`,
    );
  }

  const isLargeChange = reasons.length > 0;
  const hasApprovalLabel = normalizedLabels.some(
    (label) => label.toLowerCase() === thresholds.approvalLabel.toLowerCase(),
  );

  return {
    baselineRef: baseline.ref,
    candidateRef: candidate.ref,
    corpusSize: Math.max(baseline.corpusCount, candidate.corpusCount),
    totalBaselineFindings: baseline.findings.length,
    totalCandidateFindings: candidate.findings.length,
    totalAdded,
    totalRemoved,
    totalChanged,
    totalDelta,
    rulesWithChanges: rules.filter((r) => r.addedCount + r.removedCount + r.changedCount > 0)
      .length,
    rules,
    gate: {
      isLargeChange,
      requiresApproval: isLargeChange,
      approvalLabel: thresholds.approvalLabel,
      approved: !isLargeChange || hasApprovalLabel,
      prLabels: normalizedLabels,
      reasons,
    },
  };
}

function escapeMarkdownCell(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}

/**
 * Renders the regression diff report as Markdown suitable for PR comments and
 * GitHub Actions Step Summaries. All snippets shown are strictly masked.
 */
export function formatRuleRegressionMarkdown(report: RuleRegressionReport): string {
  const lines: string[] = [RULE_REGRESSION_COMMENT_MARKER, "## Rule Regression Report", ""];

  if (report.gate.requiresApproval && !report.gate.approved) {
    lines.push(
      `> **Approval Required**: Large rule impact detected (${report.gate.reasons.join("; ")}). Add the \`${report.gate.approvalLabel}\` label after reviewing the examples below.`,
      "",
    );
  } else if (report.gate.requiresApproval && report.gate.approved) {
    lines.push(
      `> **Large Change Approved**: Threshold exceeded (${report.gate.reasons.join("; ")}), acknowledged via label \`${report.gate.approvalLabel}\`.`,
      "",
    );
  } else if (report.totalDelta === 0) {
    lines.push(
      `No finding additions, removals, or severity/type shifts detected across ${report.corpusSize} historical diffs.`,
      "",
    );
  } else {
    lines.push(
      `Small rule delta detected (${report.totalAdded} added, ${report.totalRemoved} removed, ${report.totalChanged} changed) across ${report.corpusSize} historical diffs — within auto-pass threshold.`,
      "",
    );
  }

  lines.push(
    `- **Baseline ref:** \`${report.baselineRef}\` (${report.totalBaselineFindings} findings)`,
    `- **Candidate ref:** \`${report.candidateRef}\` (${report.totalCandidateFindings} findings)`,
    `- **Corpus size:** ${report.corpusSize} anonymized diffs`,
    `- **Delta summary:** +${report.totalAdded} added / -${report.totalRemoved} removed / ~${report.totalChanged} changed (${report.rulesWithChanges} rule(s) impacted)`,
    "",
  );

  const changedRules = report.rules.filter(
    (r) => r.addedCount > 0 || r.removedCount > 0 || r.changedCount > 0,
  );

  if (changedRules.length > 0) {
    lines.push(
      "### Impact by Rule",
      "",
      "| Rule ID | Baseline | Candidate | Added | Removed | Changed | Net |",
      "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    );

    for (const rule of changedRules) {
      const net = rule.netDelta > 0 ? `+${rule.netDelta}` : `${rule.netDelta}`;
      lines.push(
        `| \`${escapeMarkdownCell(rule.ruleId)}\` | ${rule.baselineCount} | ${rule.candidateCount} | +${rule.addedCount} | -${rule.removedCount} | ~${rule.changedCount} | ${net} |`,
      );
    }
    lines.push("");

    lines.push("### Examples");
    for (const rule of changedRules) {
      if (
        rule.addedExamples.length === 0 &&
        rule.removedExamples.length === 0 &&
        rule.changedExamples.length === 0
      ) {
        continue;
      }
      lines.push("", `#### \`${rule.ruleId}\``);

      for (const ex of rule.addedExamples) {
        const snippet = ex.maskedSnippet ? ` — \`${escapeMarkdownCell(ex.maskedSnippet)}\`` : "";
        lines.push(
          `- **ADDED** [${ex.severity}] \`${ex.sampleId}\` (\`${ex.fileLocation}:${ex.lineStart}\`)${snippet}`,
        );
      }
      for (const ex of rule.removedExamples) {
        const snippet = ex.maskedSnippet ? ` — \`${escapeMarkdownCell(ex.maskedSnippet)}\`` : "";
        lines.push(
          `- **REMOVED** [${ex.severity}] \`${ex.sampleId}\` (\`${ex.fileLocation}:${ex.lineStart}\`)${snippet}`,
        );
      }
      for (const ex of rule.changedExamples) {
        const snippet = ex.maskedSnippet ? ` — \`${escapeMarkdownCell(ex.maskedSnippet)}\`` : "";
        lines.push(
          `- **CHANGED** \`${ex.sampleId}\` (\`${ex.fileLocation}:${ex.lineStart}\`): ${ex.beforeSeverity} (${ex.beforeType}) -> ${ex.afterSeverity} (${ex.afterType})${snippet}`,
        );
      }
    }
    lines.push("");
  }

  return lines.join("\n");
}

/**
 * Fetches current PR labels from the GitHub REST API when a token and PR context
 * are available (useful if event payload labels are missing or stale).
 */
export async function fetchPullRequestLabels(params: {
  repository: string;
  prNumber: string;
  token: string;
  fetchImpl?: typeof fetch;
}): Promise<string[]> {
  const { repository, prNumber, token, fetchImpl = globalThis.fetch } = params;
  if (!repository || !prNumber || !token || typeof fetchImpl !== "function") {
    return [];
  }

  const res = await fetchImpl(
    `https://api.github.com/repos/${repository}/issues/${prNumber}/labels?per_page=100`,
    {
      method: "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "SecureFlow-Rule-Regression",
      },
    },
  );
  if (!res.ok) return [];
  const data = (await res.json()) as Array<{ name?: string }>;
  if (!Array.isArray(data)) return [];
  return data
    .map((item) => (typeof item?.name === "string" ? item.name.trim() : ""))
    .filter(Boolean);
}

/**
 * Posts or updates the rule regression report comment on a GitHub Pull Request.
 * Safely skips forked or tokenless environments without failing the workflow.
 */
export async function upsertRuleRegressionComment(params: {
  repository: string;
  prNumber: string;
  token: string;
  isFork?: boolean;
  commentBody: string;
  fetchImpl?: typeof fetch;
}): Promise<{ action: string; commentId?: number; reason?: string }> {
  const {
    repository,
    prNumber,
    token,
    isFork = false,
    commentBody,
    fetchImpl = globalThis.fetch,
  } = params;

  if (isFork) {
    return {
      action: "skipped_fork",
      reason: "Forked PR token is read-only; report written to job log and GITHUB_STEP_SUMMARY.",
    };
  }
  if (!token || !repository || !prNumber || typeof fetchImpl !== "function") {
    return {
      action: "skipped_no_token",
      reason: "GitHub token or PR context missing.",
    };
  }

  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "User-Agent": "SecureFlow-Rule-Regression",
  };
  const baseUrl = `https://api.github.com/repos/${repository}`;

  try {
    const listRes = await fetchImpl(`${baseUrl}/issues/${prNumber}/comments?per_page=100`, {
      method: "GET",
      headers,
    });
    if (listRes.status === 401 || listRes.status === 403) {
      return {
        action: "skipped_readonly_token",
        reason: `GitHub returned ${listRes.status}; PR comments require write scope.`,
      };
    }
    if (!listRes.ok) {
      return {
        action: "error",
        reason: `Failed listing PR comments: HTTP ${listRes.status}`,
      };
    }

    const comments = (await listRes.json()) as Array<{ id?: number; body?: string }>;
    const existing = Array.isArray(comments)
      ? comments.find(
          (c) => typeof c?.body === "string" && c.body.includes(RULE_REGRESSION_COMMENT_MARKER),
        )
      : undefined;

    if (existing?.id) {
      const updateRes = await fetchImpl(`${baseUrl}/issues/comments/${existing.id}`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ body: commentBody }),
      });
      if (!updateRes.ok) {
        return {
          action: "error",
          reason: `Failed updating PR comment: HTTP ${updateRes.status}`,
        };
      }
      return { action: "updated", commentId: existing.id };
    }

    const createRes = await fetchImpl(`${baseUrl}/issues/${prNumber}/comments`, {
      method: "POST",
      headers,
      body: JSON.stringify({ body: commentBody }),
    });
    if (createRes.status === 401 || createRes.status === 403) {
      return {
        action: "skipped_readonly_token",
        reason: `GitHub returned ${createRes.status}; skipped comment creation.`,
      };
    }
    if (!createRes.ok) {
      return {
        action: "error",
        reason: `Failed creating PR comment: HTTP ${createRes.status}`,
      };
    }
    const created = (await createRes.json()) as { id?: number };
    return { action: "created", commentId: created?.id };
  } catch (err) {
    return {
      action: "error",
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

import {
  evaluateSeverityWeightedRecallRegression,
  type RecallRegressionGateResult,
} from "./recall-latency-gate";

/**
 * Combines rule snapshot delta reporting with strict CRITICAL / pinned sample
 * recall regression enforcement (#3386).
 */
export function compareRuleSnapshotsWithRecallGate(input: {
  baseline: RuleRegressionSnapshot;
  candidate: RuleRegressionSnapshot;
  pinnedCriticalSampleIds?: readonly string[];
  minHighRecall?: number;
  thresholds?: Partial<RuleRegressionThresholds>;
  prLabels?: readonly string[];
}): {
  report: RuleRegressionReport;
  recallGate: RecallRegressionGateResult;
  passed: boolean;
} {
  const report = compareRuleSnapshots({
    baseline: input.baseline,
    candidate: input.candidate,
    thresholds: input.thresholds,
    prLabels: input.prLabels,
  });
  const recallGate = evaluateSeverityWeightedRecallRegression({
    baselineFindings: input.baseline.findings,
    candidateFindings: input.candidate.findings,
    pinnedCriticalSampleIds: input.pinnedCriticalSampleIds,
    minHighRecall: input.minHighRecall,
  });

  return {
    report,
    recallGate,
    passed: recallGate.passed && (!report.gate.requiresApproval || report.gate.approved),
  };
}
