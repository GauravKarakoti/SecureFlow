/**
 * Database-backed Dismissal Pattern Suggestion Service (#3264)
 *
 * Aggregates repeated dismissals across repositories owned/accessible by the
 * installation, filters out maintainer-rejected signatures (`AuditLog`) and
 * active suppression/downgrade rules, and creates scoped, expiring rules only
 * after explicit maintainer confirmation.
 */

import prisma from "@/lib/prisma";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { decryptFindings } from "@/lib/security/finding-encryption";
import { maskFindingText } from "@/lib/armor/secret-masking";
import {
  buildConfirmedRulePlan,
  PATTERN_SUGGESTION_APPROVE_ACTION,
  PATTERN_SUGGESTION_REJECT_ACTION,
  resolvePatternSuggestionThreshold,
  suggestDismissalPatternRules,
  type ConfirmSuggestionInput,
  type DismissedFindingSample,
  type DismissalPatternSuggestion,
} from "./pattern-suggestions";

export interface PatternSuggestionsPrismaClient {
  findingTriage?: { findMany?: (args: unknown) => Promise<any[]> };
  finding?: { findMany?: (args: unknown) => Promise<any[]> };
  suppressionRule?: {
    findMany?: (args: unknown) => Promise<any[]>;
    create?: (args: unknown) => Promise<any>;
  };
  auditLog?: {
    findMany?: (args: unknown) => Promise<any[]>;
    create?: (args: unknown) => Promise<any>;
  };
}

export interface ListPatternSuggestionsOptions {
  userId?: string;
  repositoryId?: string;
  threshold?: number;
  limit?: number;
  now?: Date;
  prismaClient?: PatternSuggestionsPrismaClient;
}

export async function listDismissalPatternSuggestions(
  options: ListPatternSuggestionsOptions = {},
): Promise<DismissalPatternSuggestion[]> {
  const db = (options.prismaClient ?? prisma) as PatternSuggestionsPrismaClient;
  const now = options.now ?? new Date();
  const threshold = resolvePatternSuggestionThreshold(options.threshold);

  if (
    typeof db.findingTriage?.findMany !== "function" ||
    typeof db.finding?.findMany !== "function"
  ) {
    return [];
  }

  const triageRows = await db.findingTriage.findMany({
    where: {
      status: { in: ["DISMISSED", "FALSE_POSITIVE", "IGNORED"] },
      ...(options.repositoryId ? { repositoryId: options.repositoryId } : {}),
      ...(options.userId ? { repository: { userId: options.userId } } : {}),
    },
    select: {
      repositoryId: true,
      fingerprint: true,
      status: true,
      dismissalReason: true,
      dismissedAt: true,
      dismissedById: true,
      repository: { select: { fullName: true } },
    },
    orderBy: { updatedAt: "desc" },
    take: options.limit ?? 500,
  });

  if (!Array.isArray(triageRows) || triageRows.length === 0) {
    return [];
  }

  const repoIds = Array.from(new Set(triageRows.map((t) => String(t.repositoryId))));
  const fingerprints = Array.from(new Set(triageRows.map((t) => String(t.fingerprint))));

  const [rawFindings, existingRules, rejectLogs] = await Promise.all([
    db.finding.findMany({
      where: {
        fingerprint: { in: fingerprints },
        scanResult: { pullRequest: { repositoryId: { in: repoIds } } },
      },
      select: {
        type: true,
        severity: true,
        fileLocation: true,
        codeSnippet: true,
        explanation: true,
        cwe: true,
        complianceTags: true,
        fingerprint: true,
        scanResult: { select: { pullRequest: { select: { repositoryId: true } } } },
      },
      orderBy: { createdAt: "desc" },
      take: 1000,
    }),
    typeof db.suppressionRule?.findMany === "function"
      ? db.suppressionRule.findMany({
          where: { OR: [{ expiresAt: null }, { expiresAt: { gt: now } }] },
        })
      : Promise.resolve([]),
    typeof db.auditLog?.findMany === "function"
      ? db.auditLog.findMany({
          where: { action: PATTERN_SUGGESTION_REJECT_ACTION },
          select: { resource: true, metadata: true },
          take: 500,
        })
      : Promise.resolve([]),
  ]);

  const decrypted = decryptFindings(rawFindings);
  const findingByKey = new Map<string, any>();
  for (const f of decrypted) {
    const repoId = f.scanResult?.pullRequest?.repositoryId;
    if (!repoId || !f.fingerprint) continue;
    const key = `${repoId}:${f.fingerprint}`;
    if (!findingByKey.has(key)) {
      findingByKey.set(key, f);
    }
  }

  const samples: DismissedFindingSample[] = [];
  for (const t of triageRows) {
    const f = findingByKey.get(`${t.repositoryId}:${t.fingerprint}`);
    if (!f) continue;
    samples.push({
      repositoryId: t.repositoryId,
      repositoryFullName: t.repository?.fullName,
      fingerprint: t.fingerprint,
      status: t.status,
      dismissalReason: t.dismissalReason,
      dismissedAt: t.dismissedAt,
      dismissedById: t.dismissedById,
      type: f.type,
      severity: f.severity,
      fileLocation: f.fileLocation,
      codeSnippet: f.codeSnippet ? maskFindingText(f.codeSnippet) : null,
      explanation: f.explanation ? maskFindingText(f.explanation) : null,
      cwe: f.cwe,
      complianceTags: f.complianceTags,
    });
  }

  const rejectedSignatures = new Set<string>();
  for (const row of rejectLogs ?? []) {
    if (typeof row.resource === "string" && row.resource.startsWith("dpsig_")) {
      rejectedSignatures.add(row.resource);
    }
    const metaSig = (row.metadata as { signature?: unknown } | null)?.signature;
    if (typeof metaSig === "string" && metaSig.startsWith("dpsig_")) {
      rejectedSignatures.add(metaSig);
    }
  }

  return suggestDismissalPatternRules({
    dismissals: samples,
    threshold,
    rejectedSignatures,
    existingRules: existingRules ?? [],
    now,
  });
}

export async function confirmDismissalPatternSuggestion(
  input: ConfirmSuggestionInput & {
    maintainerId: string;
    prismaClient?: PatternSuggestionsPrismaClient;
  },
): Promise<
  | { ok: true; rule: any; mode: "SUPPRESS" | "DOWNGRADE" }
  | { ok: false; error: string; status: number }
> {
  const db = (input.prismaClient ?? prisma) as PatternSuggestionsPrismaClient;
  const plan = buildConfirmedRulePlan(input);
  if (!plan.ok || !plan.ruleData) {
    return {
      ok: false,
      error: plan.error ?? "Invalid suggestion confirmation scope or expiry.",
      status: 400,
    };
  }

  if (typeof db.suppressionRule?.create !== "function") {
    return { ok: false, error: "Suppression rule storage is unavailable.", status: 500 };
  }

  const { ruleData } = plan;
  const createdRule = await db.suppressionRule.create({
    data: {
      name: ruleData.name,
      description: ruleData.description,
      scope: ruleData.scope,
      repositoryIds: ruleData.repositoryIds,
      matchPolicy: ruleData.matchPolicy,
      matchCategory: ruleData.matchCategory,
      pathGlob: ruleData.pathGlob,
      reason: ruleData.reason,
      expiresAt: ruleData.expiresAt,
      createdById: input.maintainerId,
    },
  });

  if (typeof db.auditLog?.create === "function") {
    await db.auditLog.create({
      data: sanitizeAuditLogInput({
        userId: input.maintainerId,
        action: PATTERN_SUGGESTION_APPROVE_ACTION,
        resource: input.signature,
        decision: ruleData.mode,
        metadata: {
          signature: input.signature,
          ruleId: createdRule.id,
          mode: ruleData.mode,
          targetSeverity: ruleData.targetSeverity,
          scope: ruleData.scope,
          repositoryIds: ruleData.repositoryIds,
          matchCategory: ruleData.matchCategory,
          matchPolicy: ruleData.matchPolicy,
          pathGlob: ruleData.pathGlob,
          expiresAt: ruleData.expiresAt.toISOString(),
        },
      }),
    });
  }

  return { ok: true, rule: createdRule, mode: ruleData.mode };
}

export async function rejectDismissalPatternSuggestion(input: {
  signature: string;
  maintainerId: string;
  reason?: string | null;
  ruleKey?: string | null;
  pathPattern?: string | null;
  repositoryIds?: readonly string[];
  prismaClient?: PatternSuggestionsPrismaClient;
}): Promise<{ ok: true; signature: string } | { ok: false; error: string }> {
  const signature = input.signature.trim();
  if (!/^dpsig_[a-f0-9]+$/i.test(signature)) {
    return { ok: false, error: "Invalid similarity signature." };
  }

  const db = (input.prismaClient ?? prisma) as PatternSuggestionsPrismaClient;
  if (typeof db.auditLog?.create !== "function") {
    return { ok: false, error: "Audit storage is unavailable." };
  }

  await db.auditLog.create({
    data: sanitizeAuditLogInput({
      userId: input.maintainerId,
      action: PATTERN_SUGGESTION_REJECT_ACTION,
      resource: signature,
      decision: "REJECT",
      metadata: {
        signature,
        reason: input.reason?.trim() || "Rejected by maintainer",
        ruleKey: input.ruleKey ?? null,
        pathPattern: input.pathPattern ?? null,
        repositoryIds: input.repositoryIds ?? [],
      },
    }),
  });

  return { ok: true, signature };
}
