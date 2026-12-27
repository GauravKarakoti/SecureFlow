/**
 * Repository Overview Detail Aggregation Service (#2601).
 *
 * Aggregates per-repository visibility into a single view while strictly
 * enforcing user repository ownership (`userId` scoped lookup first):
 *  - Recent scans (linked to PR and scan detail views)
 *  - Open vs. fixed (RESOLVED) & dismissed finding counts
 *  - Open findings by severity (via RepositoryHealthItem)
 *  - Most triggered policies across deduplicated findings
 */

import prisma from "@/lib/prisma";
import { doesFindingMatchPolicy } from "@/lib/policies/effectiveness";
import { resolvePolicyGuidance } from "@/lib/policies/built-in";
import { extractPresetFromComplianceTags } from "@/lib/policies/presets";
import { SUPERSEDED_SUPPRESSION_STATUS } from "@/lib/scanner/pull-request-head";
import { computeScanDurationMs } from "@/lib/scans/telemetry";
import { fetchRepositoryDetailData } from "./health-service";
import { resolveEffectiveRepositoryPolicy } from "@/lib/policies/org-inheritance";
import {
  buildRepositoryOverrideInput,
  findOrganizationPolicySetForUser,
  loadRepositoryOverrideSafe,
} from "@/lib/policies/org-inheritance-service";
import type {
  RepositoryDetailData,
  RepositoryOpenVsFixedCounts,
  RepositoryRecentScanItem,
  RepositoryTriggeredPolicyItem,
} from "./types";

export interface RawDetailFindingRecord {
  id: string;
  type: string;
  severity: string;
  fileLocation: string;
  explanation: string | null;
  cwe?: string | null;
  complianceTags?: string[] | null;
  fingerprint: string;
  createdAt: Date;
}

export interface RawDetailTriageRecord {
  fingerprint: string;
  status: string;
}

export interface RawPolicyTemplateRecord {
  id: string;
  name: string;
  description: string;
  severity: string;
  isDefault: boolean;
  rules?: unknown;
}

export interface RawRecentScanRecord {
  id: string;
  headSha: string | null;
  riskScore: number;
  policyDecision: string;
  scanType: string;
  startedAt: Date | null;
  completedAt: Date | null;
  durationMs: number | null;
  createdAt: Date;
  pullRequest: {
    id: string;
    prNumber: number;
    title: string;
    status: string;
  };
  _count?: {
    findings?: number;
  };
  findings?: Array<{ id: string }>;
}

const SEVERITY_TIE_WEIGHT: Record<string, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

const DISMISSED_STATUSES = new Set(["FALSE_POSITIVE", "IGNORED", "DISMISSED"]);

/**
 * Deduplicates non-superseded findings deterministically by fingerprint
 * (newest first, breaking ties by highest severity).
 */
export function deduplicateRepositoryFindings(
  findings: readonly RawDetailFindingRecord[],
): RawDetailFindingRecord[] {
  const sorted = [...findings].sort((a, b) => {
    const timeDiff = b.createdAt.getTime() - a.createdAt.getTime();
    if (timeDiff !== 0) return timeDiff;
    const weightDiff =
      (SEVERITY_TIE_WEIGHT[b.severity] ?? 0) - (SEVERITY_TIE_WEIGHT[a.severity] ?? 0);
    if (weightDiff !== 0) return weightDiff;
    return a.id.localeCompare(b.id);
  });

  const seen = new Set<string>();
  const unique: RawDetailFindingRecord[] = [];
  for (const finding of sorted) {
    const key = finding.fingerprint?.trim() || finding.id;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(finding);
  }
  return unique;
}

/**
 * Computes Open vs. Fixed (`RESOLVED`) counts across unique findings for a repository.
 */
export function aggregateOpenVsFixed(
  uniqueFindings: readonly RawDetailFindingRecord[],
  triages: readonly RawDetailTriageRecord[],
): RepositoryOpenVsFixedCounts {
  const statusByFingerprint = new Map<string, string>();
  for (const triage of triages) {
    statusByFingerprint.set(triage.fingerprint, triage.status);
  }

  let open = 0;
  let fixed = 0;
  let dismissed = 0;

  for (const finding of uniqueFindings) {
    const status = finding.fingerprint ? statusByFingerprint.get(finding.fingerprint) : undefined;
    if (status === "RESOLVED") {
      fixed += 1;
    } else if (status && DISMISSED_STATUSES.has(status)) {
      dismissed += 1;
    } else {
      open += 1;
    }
  }

  const total = open + fixed + dismissed;
  const openPlusFixed = open + fixed;
  const fixRate = openPlusFixed > 0 ? Math.round((fixed / openPlusFixed) * 100) : 0;

  return { open, fixed, dismissed, total, fixRate };
}

/**
 * Maps raw recent `ScanResult` rows into UI-ready `RepositoryRecentScanItem` summaries.
 */
export function aggregateRecentScans(
  scans: readonly RawRecentScanRecord[],
): RepositoryRecentScanItem[] {
  return scans.map((scan) => {
    const durationMs =
      typeof scan.durationMs === "number"
        ? scan.durationMs
        : computeScanDurationMs(scan.startedAt, scan.completedAt);
    const findingsCount =
      typeof scan._count?.findings === "number"
        ? scan._count.findings
        : Array.isArray(scan.findings)
          ? scan.findings.length
          : 0;

    return {
      id: scan.id,
      pullRequestId: scan.pullRequest.id,
      prNumber: scan.pullRequest.prNumber,
      prTitle: scan.pullRequest.title,
      prStatus: scan.pullRequest.status,
      headSha: scan.headSha,
      policyDecision: scan.policyDecision,
      riskScore: scan.riskScore,
      scanType: scan.scanType,
      findingsCount,
      durationMs,
      createdAt: scan.createdAt.toISOString(),
    };
  });
}

/**
 * Aggregates the most frequently triggered policies across deduplicated findings.
 * Matches custom/database `PolicyTemplate` rules first, then framework presets and built-in policies.
 */
export function aggregateTriggeredPolicies(
  uniqueFindings: readonly RawDetailFindingRecord[],
  triages: readonly RawDetailTriageRecord[],
  policyTemplates: readonly RawPolicyTemplateRecord[],
  limit = 8,
): RepositoryTriggeredPolicyItem[] {
  if (uniqueFindings.length === 0) return [];

  const statusByFingerprint = new Map<string, string>();
  for (const triage of triages) {
    statusByFingerprint.set(triage.fingerprint, triage.status);
  }

  const countsByPolicyId = new Map<string, RepositoryTriggeredPolicyItem>();

  const recordHit = (
    policyId: string,
    name: string,
    severity: string,
    triageStatus: string | undefined,
  ) => {
    const existing = countsByPolicyId.get(policyId) ?? {
      id: policyId,
      name,
      severity,
      triggerCount: 0,
      openCount: 0,
      fixedCount: 0,
    };

    existing.triggerCount += 1;
    if (triageStatus === "RESOLVED") {
      existing.fixedCount += 1;
    } else if (!triageStatus || !DISMISSED_STATUSES.has(triageStatus)) {
      existing.openCount += 1;
    }
    countsByPolicyId.set(policyId, existing);
  };

  for (const finding of uniqueFindings) {
    const triageStatus = finding.fingerprint
      ? statusByFingerprint.get(finding.fingerprint)
      : undefined;
    const matchedPolicyIdsForFinding = new Set<string>();

    for (const template of policyTemplates) {
      if (doesFindingMatchPolicy(finding, template)) {
        matchedPolicyIdsForFinding.add(template.id);
        recordHit(template.id, template.name, template.severity, triageStatus);
      }
    }

    const preset = extractPresetFromComplianceTags(finding.complianceTags);
    if (preset && !matchedPolicyIdsForFinding.has(`preset:${preset.presetId}`)) {
      matchedPolicyIdsForFinding.add(`preset:${preset.presetId}`);
      recordHit(`preset:${preset.presetId}`, preset.presetName, finding.severity, triageStatus);
    }

    if (matchedPolicyIdsForFinding.size === 0) {
      const builtIn = resolvePolicyGuidance({
        type: finding.type,
        ruleId: finding.cwe ?? undefined,
      });
      if (builtIn.policyName) {
        const builtInKey = `builtin:${builtIn.policyName.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
        recordHit(builtInKey, builtIn.policyName, finding.severity, triageStatus);
      }
    }
  }

  return Array.from(countsByPolicyId.values())
    .sort((a, b) => {
      if (b.triggerCount !== a.triggerCount) return b.triggerCount - a.triggerCount;
      if (b.openCount !== a.openCount) return b.openCount - a.openCount;
      return a.name.localeCompare(b.name);
    })
    .slice(0, limit);
}

/**
 * Loads full repository overview statistics for `repositoryId`, verifying that
 * `userId` owns the active repository before aggregating child scans, findings,
 * and triggered policies. Returns `null` when missing or unauthorized.
 */
export async function fetchRepositoryOverview(
  userId: string,
  repositoryId: string,
  options?: { recentScansLimit?: number },
): Promise<RepositoryDetailData | null> {
  if (!userId || !repositoryId) return null;

  const ownedRepo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId, isActive: true },
    select: { id: true },
  });

  if (!ownedRepo) {
    return null;
  }

  const recentScansLimit = options?.recentScansLimit ?? 10;

  const [healthItem, recentScanRows, totalScans, findingRows, triageRows, policyTemplates] =
    await Promise.all([
      fetchRepositoryDetailData(userId, repositoryId),
      prisma.scanResult.findMany({
        where: {
          pullRequest: {
            repositoryId,
            repository: { userId },
          },
        },
        orderBy: { createdAt: "desc" },
        take: recentScansLimit,
        select: {
          id: true,
          headSha: true,
          riskScore: true,
          policyDecision: true,
          scanType: true,
          startedAt: true,
          completedAt: true,
          durationMs: true,
          createdAt: true,
          pullRequest: {
            select: {
              id: true,
              prNumber: true,
              title: true,
              status: true,
            },
          },
          _count: {
            select: {
              findings: true,
            },
          },
        },
      }),
      typeof prisma.scanResult?.count === "function"
        ? prisma.scanResult.count({
            where: {
              pullRequest: {
                repositoryId,
                repository: { userId },
              },
            },
          })
        : Promise.resolve(null),
      prisma.finding.findMany({
        where: {
          scanResult: {
            pullRequest: {
              repositoryId,
              repository: { userId },
            },
          },
          NOT: { suppressionStatus: SUPERSEDED_SUPPRESSION_STATUS },
        },
        select: {
          id: true,
          type: true,
          severity: true,
          fileLocation: true,
          explanation: true,
          cwe: true,
          complianceTags: true,
          fingerprint: true,
          createdAt: true,
        },
      }),
      prisma.findingTriage.findMany({
        where: {
          repositoryId,
          repository: { userId },
        },
        select: {
          fingerprint: true,
          status: true,
        },
      }),
      typeof (prisma as { policyTemplate?: { findMany?: unknown } }).policyTemplate?.findMany ===
      "function"
        ? prisma.policyTemplate.findMany({
            select: {
              id: true,
              name: true,
              description: true,
              severity: true,
              isDefault: true,
              rules: true,
            },
          })
        : Promise.resolve([]),
    ]);

  if (!healthItem) {
    return null;
  }

  const recentScans = aggregateRecentScans(recentScanRows as RawRecentScanRecord[]);
  const uniqueFindings = deduplicateRepositoryFindings(findingRows as RawDetailFindingRecord[]);
  const openVsFixed = aggregateOpenVsFixed(uniqueFindings, triageRows as RawDetailTriageRecord[]);
  const triggeredPolicies = aggregateTriggeredPolicies(
    uniqueFindings,
    triageRows as RawDetailTriageRecord[],
    (policyTemplates ?? []) as RawPolicyTemplateRecord[],
  );

  let effectivePolicy = null;
  try {
    const [repoSettingsRow, orgSet, overrideRow] = await Promise.all([
      prisma.repository.findFirst({
        where: { id: repositoryId, userId, isActive: true },
        select: {
          id: true,
          owner: true,
          skipDrafts: true,
          requestChangesOnCritical: true,
          commitEmailCheckEnabled: true,
          enabledPresets: true,
        },
      }),
      findOrganizationPolicySetForUser(userId, healthItem.owner),
      loadRepositoryOverrideSafe(repositoryId),
    ]);
    if (orgSet || overrideRow || (policyTemplates && policyTemplates.length > 0)) {
      effectivePolicy = resolveEffectiveRepositoryPolicy({
        organizationPolicySet: orgSet,
        repositoryOverride: repoSettingsRow
          ? buildRepositoryOverrideInput(repoSettingsRow, overrideRow)
          : null,
        policyTemplates: (policyTemplates ?? []).map((t: any) => ({
          id: t.id,
          name: t.name,
          description: t.description ?? "",
          severity: t.severity,
          enforcementMode: t.enforcementMode ?? "ENFORCE",
          isDefault: Boolean(t.isDefault),
        })),
      });
    }
  } catch {
    effectivePolicy = null;
  }

  return {
    repository: healthItem,
    recentScans,
    openVsFixed,
    triggeredPolicies,
    totalScans: typeof totalScans === "number" ? totalScans : recentScans.length,
    ...(effectivePolicy ? { effectivePolicy } : {}),
  };
}
