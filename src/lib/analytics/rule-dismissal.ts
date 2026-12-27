/**
 * Rule Dismissal & Precision Analytics (#2921)
 *
 * Aggregates findings per rule ID across a user's repositories:
 *  - total findings
 *  - dismissed as false positive
 *  - confirmed or fixed
 *  - dismissal rate (%)
 *  - low-confidence marker when sample size is below threshold
 */

import prisma from "@/lib/prisma";
import { normalizePromptVersion, UNKNOWN_PROMPT_VERSION } from "@/ai/prompt-registry";
import { ANALYTICS_RANGES, DEFAULT_ANALYTICS_RANGE } from "./range";

export const LOW_CONFIDENCE_THRESHOLD = 5;

const DETERMINISTIC_RULE_PREFIXES = [
  "RULE:",
  "SEC_",
  "PATTERN",
  "IAC",
  "QNX-",
  "CUSTOM-",
  "SECRET_",
  "WEAK_CRYPTO",
  "JWT_",
  "SSRF_",
  "CORS_",
  "OPEN_REDIRECT",
  "PATH_TRAVERSAL",
  "REDOS_",
  "LICENSE_",
  "WORKFLOW_",
  "SUBMODULE",
  "NOTEBOOK",
  "POSTMAN",
  "PRIVACY",
  "GRAPHQL",
  "FRONTEND",
  "CI_",
  "BICEP",
  "ARM_",
  "ANSIBLE",
  "SERVERLESS",
  "MOBILE_",
];

const LIFECYCLE_TAGS = new Set(["PR", "BASELINE", "POST_MERGE"]);

export interface RawRuleFindingRow {
  id: string;
  type: string;
  severity: string;
  fingerprint: string;
  cwe?: string | null;
  tag?: string | null;
  complianceTags?: readonly string[] | null;
  suppressionStatus?: string | null;
  suppressionRuleId?: string | null;
  promptVersion?: string | null;
  scanPromptVersion?: string | null;
  createdAt: Date | string;
  repositoryId: string;
}

export interface RawRuleTriageRow {
  repositoryId: string;
  fingerprint: string;
  status: string;
  dismissalReason?: string | null;
  resolvedAt?: Date | string | null;
}

export interface RuleDismissalMetric {
  ruleId: string;
  source: "deterministic" | "ai";
  totalCount: number;
  dismissedFalsePositiveCount: number;
  confirmedOrFixedCount: number;
  otherDismissedCount: number;
  openCount: number;
  dismissalRate: number;
  lowConfidence: boolean;
}

export interface PromptVersionDismissalMetric {
  promptVersion: string;
  totalCount: number;
  dismissedFalsePositiveCount: number;
  confirmedOrFixedCount: number;
  otherDismissedCount: number;
  openCount: number;
  dismissalRate: number;
  confirmationRate: number;
  lowConfidence: boolean;
}

export interface RuleRepositoryOption {
  id: string;
  fullName: string;
}

export interface RuleDismissalAnalyticsResponse {
  rules: RuleDismissalMetric[];
  promptVersions?: PromptVersionDismissalMetric[];
  repositories: RuleRepositoryOption[];
  summary: {
    totalRules: number;
    totalFindings: number;
    totalDismissedFalsePositive: number;
    totalConfirmedOrFixed: number;
    overallDismissalRate: number;
    lowConfidenceRules: number;
    minFindingsForConfidence: number;
  };
  filter: {
    repositoryId: string;
    days: number | null;
    startDate: string;
    endDate: string;
  };
}

export interface AggregateRuleDismissalOptions {
  minFindingsForConfidence?: number;
}

function isDeterministicRuleTag(tag: string): boolean {
  const upper = tag.trim().toUpperCase();
  return DETERMINISTIC_RULE_PREFIXES.some((prefix) => upper.startsWith(prefix));
}

/**
 * Resolves the canonical rule ID and origin (`deterministic` vs `ai`) for a persisted finding.
 */
export function resolveFindingRuleIdentity(finding: {
  type: string;
  cwe?: string | null;
  tag?: string | null;
  complianceTags?: readonly string[] | null;
  suppressionRuleId?: string | null;
}): { ruleId: string; source: "deterministic" | "ai" } {
  const tags = Array.isArray(finding.complianceTags) ? finding.complianceTags : [];

  for (const rawTag of tags) {
    const trimmed = String(rawTag ?? "").trim();
    if (!trimmed) continue;
    if (/^rule:/i.test(trimmed)) {
      const ruleName = trimmed.slice(5).trim();
      if (ruleName) {
        return { ruleId: ruleName, source: "deterministic" };
      }
    }
    if (isDeterministicRuleTag(trimmed)) {
      return { ruleId: trimmed, source: "deterministic" };
    }
  }

  const singleTag = typeof finding.tag === "string" ? finding.tag.trim() : "";
  if (singleTag && !LIFECYCLE_TAGS.has(singleTag.toUpperCase())) {
    return {
      ruleId: singleTag,
      source: isDeterministicRuleTag(singleTag) ? "deterministic" : "ai",
    };
  }

  const cwe = typeof finding.cwe === "string" ? finding.cwe.trim().toUpperCase() : "";
  const typeLabel = String(finding.type || "OTHER")
    .trim()
    .toUpperCase();
  return {
    ruleId: cwe ? `${typeLabel} (${cwe})` : typeLabel,
    source: "ai",
  };
}

/**
 * Classifies a finding's triage record into dismissed-as-FP, confirmed/fixed, accepted risk, or open.
 */
export function classifyRuleTriageOutcome(
  triage?: Pick<RawRuleTriageRow, "status" | "dismissalReason" | "resolvedAt"> | null,
): "dismissed_fp" | "confirmed_or_fixed" | "other_dismissed" | "open" {
  if (!triage) return "open";

  const status = String(triage.status || "")
    .trim()
    .toUpperCase();
  const reason = triage.dismissalReason
    ? String(triage.dismissalReason).trim().toUpperCase()
    : null;

  if (status === "FALSE_POSITIVE" || status === "IGNORED") {
    return "dismissed_fp";
  }

  if (status === "DISMISSED") {
    if (reason === "ACCEPTED_RISK" || reason === "WONT_FIX") {
      return "other_dismissed";
    }
    return "dismissed_fp";
  }

  if (
    status === "RESOLVED" ||
    status === "FIXED" ||
    status === "CONFIRMED" ||
    Boolean(triage.resolvedAt)
  ) {
    return "confirmed_or_fixed";
  }

  return "open";
}

/**
 * Pure aggregation: groups findings per rule ID, joins against repository+fingerprint triage rows,
 * flags low-confidence rules, and sorts descending by dismissal rate.
 */
export function aggregateRuleDismissals(
  findings: readonly RawRuleFindingRow[],
  triages: readonly RawRuleTriageRow[],
  options: AggregateRuleDismissalOptions = {},
): RuleDismissalMetric[] {
  const minFindings =
    typeof options.minFindingsForConfidence === "number" && options.minFindingsForConfidence >= 1
      ? Math.floor(options.minFindingsForConfidence)
      : LOW_CONFIDENCE_THRESHOLD;

  const triageMap = new Map<string, RawRuleTriageRow>();
  for (const t of triages) {
    if (!t.repositoryId || !t.fingerprint) continue;
    triageMap.set(`${t.repositoryId}:${t.fingerprint}`, t);
  }

  const buckets = new Map<
    string,
    {
      ruleId: string;
      source: "deterministic" | "ai";
      totalCount: number;
      dismissedFalsePositiveCount: number;
      confirmedOrFixedCount: number;
      otherDismissedCount: number;
      openCount: number;
    }
  >();

  for (const f of findings) {
    const { ruleId, source } = resolveFindingRuleIdentity(f);
    let bucket = buckets.get(ruleId);
    if (!bucket) {
      bucket = {
        ruleId,
        source,
        totalCount: 0,
        dismissedFalsePositiveCount: 0,
        confirmedOrFixedCount: 0,
        otherDismissedCount: 0,
        openCount: 0,
      };
      buckets.set(ruleId, bucket);
    } else if (source === "deterministic") {
      bucket.source = "deterministic";
    }

    bucket.totalCount += 1;
    const triage = f.fingerprint ? triageMap.get(`${f.repositoryId}:${f.fingerprint}`) : undefined;
    const outcome = classifyRuleTriageOutcome(triage);

    if (outcome === "dismissed_fp") bucket.dismissedFalsePositiveCount += 1;
    else if (outcome === "confirmed_or_fixed") bucket.confirmedOrFixedCount += 1;
    else if (outcome === "other_dismissed") bucket.otherDismissedCount += 1;
    else bucket.openCount += 1;
  }

  const rows: RuleDismissalMetric[] = Array.from(buckets.values()).map((b) => {
    const dismissalRate =
      b.totalCount > 0 ? Math.round((b.dismissedFalsePositiveCount / b.totalCount) * 1000) / 10 : 0;
    return {
      ruleId: b.ruleId,
      source: b.source,
      totalCount: b.totalCount,
      dismissedFalsePositiveCount: b.dismissedFalsePositiveCount,
      confirmedOrFixedCount: b.confirmedOrFixedCount,
      otherDismissedCount: b.otherDismissedCount,
      openCount: b.openCount,
      dismissalRate,
      lowConfidence: b.totalCount < minFindings,
    };
  });

  return rows.sort((a, b) => {
    if (b.dismissalRate !== a.dismissalRate) return b.dismissalRate - a.dismissalRate;
    if (b.dismissedFalsePositiveCount !== a.dismissedFalsePositiveCount) {
      return b.dismissedFalsePositiveCount - a.dismissedFalsePositiveCount;
    }
    if (b.totalCount !== a.totalCount) return b.totalCount - a.totalCount;
    return a.ruleId.localeCompare(b.ruleId);
  });
}

export function resolveFindingPromptVersion(finding: {
  promptVersion?: string | null;
  scanPromptVersion?: string | null;
}): string {
  return normalizePromptVersion(finding.promptVersion ?? finding.scanPromptVersion);
}

/**
 * Aggregates finding triage outcomes (dismissal & confirmation rates) grouped
 * by `promptVersion` (#3202). Legacy rows without a stored prompt version are
 * reported under `"unknown"`.
 */
export function aggregatePromptVersionDismissals(
  findings: readonly RawRuleFindingRow[],
  triages: readonly RawRuleTriageRow[],
  options: AggregateRuleDismissalOptions = {},
): PromptVersionDismissalMetric[] {
  const minFindings =
    typeof options.minFindingsForConfidence === "number" && options.minFindingsForConfidence >= 1
      ? Math.floor(options.minFindingsForConfidence)
      : LOW_CONFIDENCE_THRESHOLD;

  const triageMap = new Map<string, RawRuleTriageRow>();
  for (const t of triages) {
    if (!t.repositoryId || !t.fingerprint) continue;
    triageMap.set(`${t.repositoryId}:${t.fingerprint}`, t);
  }

  const buckets = new Map<
    string,
    {
      promptVersion: string;
      totalCount: number;
      dismissedFalsePositiveCount: number;
      confirmedOrFixedCount: number;
      otherDismissedCount: number;
      openCount: number;
    }
  >();

  for (const f of findings) {
    const promptVersion = resolveFindingPromptVersion(f);
    let bucket = buckets.get(promptVersion);
    if (!bucket) {
      bucket = {
        promptVersion,
        totalCount: 0,
        dismissedFalsePositiveCount: 0,
        confirmedOrFixedCount: 0,
        otherDismissedCount: 0,
        openCount: 0,
      };
      buckets.set(promptVersion, bucket);
    }

    bucket.totalCount += 1;
    const triage = f.fingerprint ? triageMap.get(`${f.repositoryId}:${f.fingerprint}`) : undefined;
    const outcome = classifyRuleTriageOutcome(triage);

    if (outcome === "dismissed_fp") bucket.dismissedFalsePositiveCount += 1;
    else if (outcome === "confirmed_or_fixed") bucket.confirmedOrFixedCount += 1;
    else if (outcome === "other_dismissed") bucket.otherDismissedCount += 1;
    else bucket.openCount += 1;
  }

  const rows: PromptVersionDismissalMetric[] = Array.from(buckets.values()).map((b) => {
    const dismissalRate =
      b.totalCount > 0 ? Math.round((b.dismissedFalsePositiveCount / b.totalCount) * 1000) / 10 : 0;
    const confirmationRate =
      b.totalCount > 0 ? Math.round((b.confirmedOrFixedCount / b.totalCount) * 1000) / 10 : 0;
    return {
      promptVersion: b.promptVersion,
      totalCount: b.totalCount,
      dismissedFalsePositiveCount: b.dismissedFalsePositiveCount,
      confirmedOrFixedCount: b.confirmedOrFixedCount,
      otherDismissedCount: b.otherDismissedCount,
      openCount: b.openCount,
      dismissalRate,
      confirmationRate,
      lowConfidence: b.totalCount < minFindings,
    };
  });

  return rows.sort((a, b) => {
    if (a.promptVersion === UNKNOWN_PROMPT_VERSION && b.promptVersion !== UNKNOWN_PROMPT_VERSION) {
      return 1;
    }
    if (b.promptVersion === UNKNOWN_PROMPT_VERSION && a.promptVersion !== UNKNOWN_PROMPT_VERSION) {
      return -1;
    }
    return b.promptVersion.localeCompare(a.promptVersion);
  });
}

function parseUtcDayStart(yyyyMmDd: string): Date | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(yyyyMmDd.trim());
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const dt = new Date(Date.UTC(year, month - 1, day, 0, 0, 0, 0));
  if (dt.getUTCFullYear() !== year || dt.getUTCMonth() !== month - 1 || dt.getUTCDate() !== day) {
    return null;
  }
  return dt;
}

function parseUtcDayEnd(yyyyMmDd: string): Date | null {
  const start = parseUtcDayStart(yyyyMmDd);
  if (!start) return null;
  return new Date(start.getTime() + 24 * 60 * 60 * 1000 - 1);
}

/**
 * Resolves UTC date bounds from either explicit `from`/`to` dates (`YYYY-MM-DD`)
 * or a rolling window `days` (`7 | 30 | 90`, defaulting to `30`).
 */
export function resolveRuleAnalyticsDateBounds(
  options: {
    days?: number | null;
    from?: string | null;
    to?: string | null;
    now?: Date;
  } = {},
): {
  valid: boolean;
  error?: string;
  days: number | null;
  startDate: Date;
  endDate: Date;
} {
  const now = options.now ?? new Date();
  const hasFrom = typeof options.from === "string" && options.from.trim().length > 0;
  const hasTo = typeof options.to === "string" && options.to.trim().length > 0;

  if (hasFrom || hasTo) {
    const startDate = hasFrom
      ? parseUtcDayStart(options.from!)
      : new Date(
          Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - 29, 0, 0, 0, 0),
        );
    const endDate = hasTo
      ? parseUtcDayEnd(options.to!)
      : new Date(
          Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 23, 59, 59, 999),
        );

    if (!startDate || !endDate) {
      return {
        valid: false,
        error: "Invalid date format; expected YYYY-MM-DD for 'from' and 'to'.",
        days: null,
        startDate: now,
        endDate: now,
      };
    }
    if (startDate.getTime() > endDate.getTime()) {
      return {
        valid: false,
        error: "'from' date cannot be after 'to' date.",
        days: null,
        startDate,
        endDate,
      };
    }
    return { valid: true, days: null, startDate, endDate };
  }

  const effectiveDays = ANALYTICS_RANGES.includes(options.days as (typeof ANALYTICS_RANGES)[number])
    ? (options.days as number)
    : DEFAULT_ANALYTICS_RANGE;
  const endDate = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 23, 59, 59, 999),
  );
  const startDate = new Date(
    Date.UTC(
      now.getUTCFullYear(),
      now.getUTCMonth(),
      now.getUTCDate() - (effectiveDays - 1),
      0,
      0,
      0,
      0,
    ),
  );

  return { valid: true, days: effectiveDays, startDate, endDate };
}

/**
 * Fetches rule dismissal analytics strictly scoped to repositories owned by `userId`.
 */
export async function fetchRuleDismissalAnalytics(
  userId: string,
  options: {
    repositoryId?: string | null;
    days?: number | null;
    from?: string | null;
    to?: string | null;
    minFindingsForConfidence?: number;
    now?: Date;
  } = {},
): Promise<RuleDismissalAnalyticsResponse> {
  const bounds = resolveRuleAnalyticsDateBounds(options);
  const rawRepoId = options.repositoryId?.trim();
  const requestedRepoId = rawRepoId && rawRepoId !== "all" ? rawRepoId : undefined;
  const minFindings = options.minFindingsForConfidence ?? LOW_CONFIDENCE_THRESHOLD;

  // Always scope repositories strictly to the authenticated owner (`userId`).
  const ownedRepos = await prisma.repository.findMany({
    where: { userId },
    orderBy: { fullName: "asc" },
    select: { id: true, fullName: true },
  });

  const scopedRepoId =
    requestedRepoId && ownedRepos.some((r: { id: string }) => r.id === requestedRepoId)
      ? requestedRepoId
      : requestedRepoId
        ? null // Unowned or nonexistent repository must return empty results
        : undefined;

  if (scopedRepoId === null) {
    return {
      rules: [],
      promptVersions: [],
      repositories: ownedRepos,
      summary: {
        totalRules: 0,
        totalFindings: 0,
        totalDismissedFalsePositive: 0,
        totalConfirmedOrFixed: 0,
        overallDismissalRate: 0,
        lowConfidenceRules: 0,
        minFindingsForConfidence: minFindings,
      },
      filter: {
        repositoryId: requestedRepoId!,
        days: bounds.days,
        startDate: bounds.startDate.toISOString(),
        endDate: bounds.endDate.toISOString(),
      },
    };
  }

  const repoFilter = scopedRepoId ? { id: scopedRepoId, userId } : { userId };
  const triageRepoWhere = scopedRepoId
    ? { repositoryId: scopedRepoId, repository: { userId } }
    : { repository: { userId } };

  const [findingsRows, triageRows] = await Promise.all([
    prisma.finding.findMany({
      where: {
        createdAt: { gte: bounds.startDate, lte: bounds.endDate },
        scanResult: {
          pullRequest: {
            repository: repoFilter,
          },
        },
      },
      select: {
        id: true,
        type: true,
        severity: true,
        fingerprint: true,
        cwe: true,
        tag: true,
        complianceTags: true,
        suppressionStatus: true,
        suppressionRuleId: true,
        promptVersion: true,
        createdAt: true,
        scanResult: {
          select: {
            promptVersion: true,
            pullRequest: {
              select: {
                repositoryId: true,
              },
            },
          },
        },
      },
    }),
    prisma.findingTriage.findMany({
      where: triageRepoWhere,
      select: {
        repositoryId: true,
        fingerprint: true,
        status: true,
        dismissalReason: true,
        resolvedAt: true,
      },
    }),
  ]);

  const rawFindings: RawRuleFindingRow[] = findingsRows.map((f: any) => ({
    id: f.id,
    type: String(f.type),
    severity: String(f.severity),
    fingerprint: f.fingerprint,
    cwe: f.cwe,
    tag: f.tag,
    complianceTags: f.complianceTags,
    suppressionStatus: f.suppressionStatus,
    suppressionRuleId: f.suppressionRuleId,
    promptVersion: f.promptVersion ?? null,
    scanPromptVersion: f.scanResult?.promptVersion ?? null,
    createdAt: f.createdAt,
    repositoryId: f.scanResult.pullRequest.repositoryId,
  }));

  const rules = aggregateRuleDismissals(rawFindings, triageRows, {
    minFindingsForConfidence: minFindings,
  });
  const promptVersions = aggregatePromptVersionDismissals(rawFindings, triageRows, {
    minFindingsForConfidence: minFindings,
  });

  const totalFindings = rules.reduce((sum, r) => sum + r.totalCount, 0);
  const totalDismissedFalsePositive = rules.reduce(
    (sum, r) => sum + r.dismissedFalsePositiveCount,
    0,
  );
  const totalConfirmedOrFixed = rules.reduce((sum, r) => sum + r.confirmedOrFixedCount, 0);
  const overallDismissalRate =
    totalFindings > 0 ? Math.round((totalDismissedFalsePositive / totalFindings) * 1000) / 10 : 0;
  const lowConfidenceRules = rules.filter((r) => r.lowConfidence).length;

  return {
    rules,
    promptVersions,
    repositories: ownedRepos,
    summary: {
      totalRules: rules.length,
      totalFindings,
      totalDismissedFalsePositive,
      totalConfirmedOrFixed,
      overallDismissalRate,
      lowConfidenceRules,
      minFindingsForConfidence: minFindings,
    },
    filter: {
      repositoryId: scopedRepoId ?? "all",
      days: bounds.days,
      startDate: bounds.startDate.toISOString(),
      endDate: bounds.endDate.toISOString(),
    },
  };
}
