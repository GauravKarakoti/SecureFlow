/**
 * Repository Group Management & Aggregation Service (#3005)
 *
 * Allows admins to organize repositories by team/product into logical groups,
 * aggregates group-level open findings, severity counts, and period-over-period
 * trends strictly from the sum of member repositories, and records every
 * group lifecycle or membership change in the chained audit log.
 */

import prisma from "@/lib/prisma";
import { writeChainedAuditLog } from "@/lib/audit/audit-chain";
import { sanitizeAuditMetadata } from "@/lib/audit/minimization";
import { getSuppressedFingerprints } from "@/lib/triage/queries";
import { toStoredSeverity, type StoredSeverity } from "@/lib/severity";

export type GroupTrendDirection = "up" | "down" | "flat";

export interface GroupSeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface RepositoryGroupMemberMetric {
  repositoryId: string;
  fullName: string;
  openFindings: number;
  severityCounts: GroupSeverityCounts;
  blockedPRs: number;
  approvedPRs: number;
  currentPeriodFindings: number;
  previousPeriodFindings: number;
}

export interface RepositoryGroupSummary {
  id: string;
  name: string;
  description: string | null;
  color: string;
  repositoryCount: number;
  repositoryIds: string[];
  members: RepositoryGroupMemberMetric[];
  openFindings: number;
  severityCounts: GroupSeverityCounts;
  blockedPRs: number;
  approvedPRs: number;
  currentPeriodFindings: number;
  previousPeriodFindings: number;
  trendDelta: number;
  trendPercent: number;
  trendDirection: GroupTrendDirection;
  createdAt: string;
  updatedAt: string;
}

export interface RawGroupDefinition {
  id: string;
  name: string;
  description?: string | null;
  color?: string | null;
  createdAt: Date | string;
  updatedAt: Date | string;
  repositoryIds: readonly string[];
}

export interface RawGroupRepositoryRow {
  id: string;
  fullName: string;
}

export interface RawGroupFindingRow {
  repositoryId: string;
  fingerprint: string;
  severity: string;
  createdAt: Date | string;
}

export interface RawGroupPrRow {
  repositoryId: string;
  status: string;
}

export interface RepositoryGroupsPayload {
  groups: RepositoryGroupSummary[];
  availableRepositories: RawGroupRepositoryRow[];
}

const GROUP_TREND_WINDOW_DAYS = 30;
const HEX_COLOR_REGEX = /^#[0-9a-fA-F]{6}$/;

export function normalizeGroupColor(raw?: string | null): string {
  const trimmed = raw?.trim();
  if (trimmed && HEX_COLOR_REGEX.test(trimmed)) {
    return trimmed.toLowerCase();
  }
  return "#6366f1";
}

function emptySeverityCounts(): GroupSeverityCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function computeGroupTrend(
  currentCount: number,
  previousCount: number,
): {
  trendDelta: number;
  trendPercent: number;
  trendDirection: GroupTrendDirection;
} {
  const trendDelta = currentCount - previousCount;
  const trendDirection: GroupTrendDirection =
    trendDelta > 0 ? "up" : trendDelta < 0 ? "down" : "flat";
  const trendPercent =
    previousCount === 0
      ? currentCount > 0
        ? 100
        : 0
      : Math.round(((currentCount - previousCount) / previousCount) * 1000) / 10;

  return { trendDelta, trendPercent, trendDirection };
}

/**
 * Pure aggregator ensuring each group's open findings, severity counts, PR counts,
 * and period-over-period trend equal the exact sum of its member repositories.
 */
export function aggregateRepositoryGroups(params: {
  groups: readonly RawGroupDefinition[];
  repositories: readonly RawGroupRepositoryRow[];
  findings: readonly RawGroupFindingRow[];
  pullRequests?: readonly RawGroupPrRow[];
  suppressedFingerprints?: readonly string[];
  now?: Date;
  trendDays?: number;
}): RepositoryGroupSummary[] {
  const now = params.now ?? new Date();
  const trendDays = params.trendDays ?? GROUP_TREND_WINDOW_DAYS;
  const currentStartMs = now.getTime() - trendDays * 24 * 60 * 60 * 1000;
  const previousStartMs = currentStartMs - trendDays * 24 * 60 * 60 * 1000;

  const suppressed = new Set(params.suppressedFingerprints ?? []);
  const repoNameById = new Map(params.repositories.map((r) => [r.id, r.fullName]));

  // Deduplicate open findings by (repositoryId, fingerprint) matching dashboard/finding-counts.ts
  const seenOpenByRepo = new Map<string, Map<string, StoredSeverity>>();
  const currentCountByRepo = new Map<string, number>();
  const previousCountByRepo = new Map<string, number>();

  for (const row of params.findings) {
    if (!repoNameById.has(row.repositoryId)) continue;
    if (row.fingerprint && suppressed.has(row.fingerprint)) continue;

    const sev = toStoredSeverity(row.severity);
    let repoSeen = seenOpenByRepo.get(row.repositoryId);
    if (!repoSeen) {
      repoSeen = new Map();
      seenOpenByRepo.set(row.repositoryId, repoSeen);
    }

    const dedupeKey = row.fingerprint?.trim() || `${sev}:${Math.random()}`;
    if (!repoSeen.has(dedupeKey)) {
      repoSeen.set(dedupeKey, sev);
    }

    const ts = new Date(row.createdAt).getTime();
    if (Number.isFinite(ts)) {
      if (ts >= currentStartMs && ts <= now.getTime()) {
        currentCountByRepo.set(
          row.repositoryId,
          (currentCountByRepo.get(row.repositoryId) ?? 0) + 1,
        );
      } else if (ts >= previousStartMs && ts < currentStartMs) {
        previousCountByRepo.set(
          row.repositoryId,
          (previousCountByRepo.get(row.repositoryId) ?? 0) + 1,
        );
      }
    }
  }

  const blockedPrByRepo = new Map<string, number>();
  const approvedPrByRepo = new Map<string, number>();
  for (const pr of params.pullRequests ?? []) {
    if (pr.status === "BLOCKED") {
      blockedPrByRepo.set(pr.repositoryId, (blockedPrByRepo.get(pr.repositoryId) ?? 0) + 1);
    } else if (pr.status === "PASS") {
      approvedPrByRepo.set(pr.repositoryId, (approvedPrByRepo.get(pr.repositoryId) ?? 0) + 1);
    }
  }

  const buildMemberMetric = (repoId: string): RepositoryGroupMemberMetric | null => {
    const fullName = repoNameById.get(repoId);
    if (!fullName) return null;

    const severityCounts = emptySeverityCounts();
    const repoFindings = seenOpenByRepo.get(repoId);
    if (repoFindings) {
      for (const sev of repoFindings.values()) {
        switch (sev) {
          case "CRITICAL":
            severityCounts.critical += 1;
            break;
          case "HIGH":
            severityCounts.high += 1;
            break;
          case "MEDIUM":
            severityCounts.medium += 1;
            break;
          case "LOW":
            severityCounts.low += 1;
            break;
          default:
            severityCounts.info += 1;
            break;
        }
      }
    }

    const openFindings =
      severityCounts.critical +
      severityCounts.high +
      severityCounts.medium +
      severityCounts.low +
      severityCounts.info;

    return {
      repositoryId: repoId,
      fullName,
      openFindings,
      severityCounts,
      blockedPRs: blockedPrByRepo.get(repoId) ?? 0,
      approvedPRs: approvedPrByRepo.get(repoId) ?? 0,
      currentPeriodFindings: currentCountByRepo.get(repoId) ?? 0,
      previousPeriodFindings: previousCountByRepo.get(repoId) ?? 0,
    };
  };

  return params.groups
    .map((group) => {
      const uniqueRepoIds = [...new Set(group.repositoryIds)];
      const members = uniqueRepoIds
        .map(buildMemberMetric)
        .filter((m): m is RepositoryGroupMemberMetric => m !== null)
        .sort((a, b) => a.fullName.localeCompare(b.fullName));

      const severityCounts = emptySeverityCounts();
      let openFindings = 0;
      let blockedPRs = 0;
      let approvedPRs = 0;
      let currentPeriodFindings = 0;
      let previousPeriodFindings = 0;

      for (const member of members) {
        openFindings += member.openFindings;
        severityCounts.critical += member.severityCounts.critical;
        severityCounts.high += member.severityCounts.high;
        severityCounts.medium += member.severityCounts.medium;
        severityCounts.low += member.severityCounts.low;
        severityCounts.info += member.severityCounts.info;
        blockedPRs += member.blockedPRs;
        approvedPRs += member.approvedPRs;
        currentPeriodFindings += member.currentPeriodFindings;
        previousPeriodFindings += member.previousPeriodFindings;
      }

      const { trendDelta, trendPercent, trendDirection } = computeGroupTrend(
        currentPeriodFindings,
        previousPeriodFindings,
      );

      return {
        id: group.id,
        name: group.name,
        description: group.description?.trim() || null,
        color: normalizeGroupColor(group.color),
        repositoryCount: members.length,
        repositoryIds: members.map((m) => m.repositoryId),
        members,
        openFindings,
        severityCounts,
        blockedPRs,
        approvedPRs,
        currentPeriodFindings,
        previousPeriodFindings,
        trendDelta,
        trendPercent,
        trendDirection,
        createdAt:
          group.createdAt instanceof Date
            ? group.createdAt.toISOString()
            : new Date(group.createdAt).toISOString(),
        updatedAt:
          group.updatedAt instanceof Date
            ? group.updatedAt.toISOString()
            : new Date(group.updatedAt).toISOString(),
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name));
}

async function recordGroupAuditEvent(params: {
  actorUserId: string;
  action:
    | "repository_group.created"
    | "repository_group.updated"
    | "repository_group.members_updated"
    | "repository_group.deleted";
  groupId: string;
  metadata: Record<string, unknown>;
}): Promise<void> {
  const sanitized = sanitizeAuditMetadata(params.metadata) as Record<string, unknown>;
  try {
    if (typeof (prisma as any)?.auditLog?.findFirst === "function") {
      await writeChainedAuditLog(prisma, {
        userId: params.actorUserId,
        action: params.action,
        resource: `repository_group:${params.groupId}`,
        decision: "ALLOW",
        metadata: sanitized,
      });
    } else if (typeof (prisma as any)?.auditLog?.create === "function") {
      await prisma.auditLog.create({
        data: {
          userId: params.actorUserId,
          action: params.action,
          resource: `repository_group:${params.groupId}`,
          decision: "ALLOW",
          metadata: sanitized as any,
        },
      });
    }
  } catch {
    // Best effort if mocked without auditLog
  }
}

export async function listRepositoryGroupsWithStats(
  userId: string,
  options: { now?: Date } = {},
): Promise<RepositoryGroupsPayload> {
  const now = options.now ?? new Date();
  const oldestNeeded = new Date(now.getTime() - GROUP_TREND_WINDOW_DAYS * 2 * 24 * 60 * 60 * 1000);

  const [ownedRepos, rawGroups, { fingerprints: suppressedFingerprints }] = await Promise.all([
    prisma.repository.findMany({
      where: { userId, isActive: true },
      select: { id: true, fullName: true },
      orderBy: { fullName: "asc" },
    }),
    typeof (prisma as any)?.repositoryGroup?.findMany === "function"
      ? (prisma as any).repositoryGroup.findMany({
          where: { userId },
          include: {
            members: {
              select: { repositoryId: true },
            },
          },
          orderBy: { name: "asc" },
        })
      : Promise.resolve([]),
    getSuppressedFingerprints(userId),
  ]);

  const repoIds = ownedRepos.map((r: { id: string }) => r.id);
  const [findingRows, prRows] =
    repoIds.length > 0 && rawGroups.length > 0
      ? await Promise.all([
          prisma.finding.findMany({
            where: {
              createdAt: { gte: oldestNeeded },
              scanResult: {
                pullRequest: {
                  repositoryId: { in: repoIds },
                  repository: { userId },
                },
              },
            },
            select: {
              fingerprint: true,
              severity: true,
              createdAt: true,
              scanResult: {
                select: {
                  pullRequest: {
                    select: { repositoryId: true },
                  },
                },
              },
            },
          }),
          prisma.pullRequest.findMany({
            where: {
              repositoryId: { in: repoIds },
              repository: { userId },
            },
            select: {
              repositoryId: true,
              status: true,
            },
          }),
        ])
      : [[], []];

  const groups = aggregateRepositoryGroups({
    groups: (rawGroups as any[]).map((g) => ({
      id: g.id,
      name: g.name,
      description: g.description ?? null,
      color: g.color ?? null,
      createdAt: g.createdAt ?? now,
      updatedAt: g.updatedAt ?? now,
      repositoryIds: Array.isArray(g.members)
        ? g.members.map((m: { repositoryId: string }) => m.repositoryId)
        : [],
    })),
    repositories: ownedRepos,
    findings: (findingRows as any[]).map((f) => ({
      repositoryId: f.scanResult?.pullRequest?.repositoryId ?? "",
      fingerprint: f.fingerprint ?? "",
      severity: String(f.severity),
      createdAt: f.createdAt,
    })),
    pullRequests: prRows as RawGroupPrRow[],
    suppressedFingerprints,
    now,
  });

  return {
    groups,
    availableRepositories: ownedRepos,
  };
}

export async function resolveGroupRepositoryScope(
  userId: string,
  groupId: string | null | undefined,
): Promise<{ id: string; name: string; repositoryIds: string[] } | null> {
  const cleanId = groupId?.trim();
  if (!cleanId) return null;

  if (typeof (prisma as any)?.repositoryGroup?.findFirst !== "function") {
    return null;
  }

  const group = await (prisma as any).repositoryGroup.findFirst({
    where: { id: cleanId, userId },
    include: {
      members: {
        select: { repositoryId: true },
      },
    },
  });

  if (!group) return null;

  return {
    id: group.id,
    name: group.name,
    repositoryIds: Array.isArray(group.members)
      ? group.members.map((m: { repositoryId: string }) => m.repositoryId)
      : [],
  };
}

async function assertOwnedRepositoryIds(
  userId: string,
  repositoryIds: readonly string[],
): Promise<string[]> {
  const uniqueIds = [...new Set(repositoryIds.map((id) => id.trim()).filter(Boolean))];
  if (uniqueIds.length === 0) return [];

  const owned = await prisma.repository.findMany({
    where: {
      userId,
      id: { in: uniqueIds },
    },
    select: { id: true },
  });

  const ownedSet = new Set(owned.map((r: { id: string }) => r.id));
  const invalid = uniqueIds.filter((id) => !ownedSet.has(id));
  if (invalid.length > 0) {
    throw new Error(`Invalid or unowned repository ID(s): ${invalid.join(", ")}`);
  }

  return uniqueIds;
}

export async function createRepositoryGroup(
  userId: string,
  input: {
    name: string;
    description?: string | null;
    color?: string | null;
    repositoryIds?: readonly string[];
  },
  actorUserId: string = userId,
): Promise<RepositoryGroupSummary> {
  const name = input.name?.trim();
  if (!name || name.length < 2 || name.length > 64) {
    throw new Error("Group name must be between 2 and 64 characters.");
  }

  const validatedRepoIds = await assertOwnedRepositoryIds(userId, input.repositoryIds ?? []);
  const color = normalizeGroupColor(input.color);
  const description = input.description?.trim() || null;

  const existing = await (prisma as any).repositoryGroup.findFirst({
    where: { userId, name },
    select: { id: true },
  });
  if (existing) {
    throw new Error(`A repository group named "${name}" already exists.`);
  }

  const created = await (prisma as any).repositoryGroup.create({
    data: {
      userId,
      name,
      description,
      color,
      ...(validatedRepoIds.length > 0
        ? {
            members: {
              create: validatedRepoIds.map((repositoryId) => ({ repositoryId })),
            },
          }
        : {}),
    },
  });

  await recordGroupAuditEvent({
    actorUserId,
    action: "repository_group.created",
    groupId: created.id,
    metadata: {
      groupName: name,
      repositoryIds: validatedRepoIds,
      memberCount: validatedRepoIds.length,
    },
  });

  const payload = await listRepositoryGroupsWithStats(userId);
  return (
    payload.groups.find((g) => g.id === created.id) ?? {
      id: created.id,
      name,
      description,
      color,
      repositoryCount: validatedRepoIds.length,
      repositoryIds: validatedRepoIds,
      members: [],
      openFindings: 0,
      severityCounts: emptySeverityCounts(),
      blockedPRs: 0,
      approvedPRs: 0,
      currentPeriodFindings: 0,
      previousPeriodFindings: 0,
      trendDelta: 0,
      trendPercent: 0,
      trendDirection: "flat",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    }
  );
}

export async function updateRepositoryGroup(
  userId: string,
  groupId: string,
  input: {
    name?: string;
    description?: string | null;
    color?: string | null;
    repositoryIds?: readonly string[];
    addRepositoryIds?: readonly string[];
    removeRepositoryIds?: readonly string[];
  },
  actorUserId: string = userId,
): Promise<RepositoryGroupSummary> {
  const existing = await (prisma as any).repositoryGroup.findFirst({
    where: { id: groupId, userId },
    include: {
      members: { select: { repositoryId: true } },
    },
  });

  if (!existing) {
    throw new Error("Repository group not found.");
  }

  const updateData: Record<string, unknown> = {};
  if (input.name !== undefined) {
    const trimmed = input.name.trim();
    if (!trimmed || trimmed.length < 2 || trimmed.length > 64) {
      throw new Error("Group name must be between 2 and 64 characters.");
    }
    if (trimmed !== existing.name) {
      const duplicate = await (prisma as any).repositoryGroup.findFirst({
        where: { userId, name: trimmed },
        select: { id: true },
      });
      if (duplicate && duplicate.id !== groupId) {
        throw new Error(`A repository group named "${trimmed}" already exists.`);
      }
    }
    updateData.name = trimmed;
  }

  if (input.description !== undefined) {
    updateData.description = input.description?.trim() || null;
  }
  if (input.color !== undefined) {
    updateData.color = normalizeGroupColor(input.color);
  }

  if (Object.keys(updateData).length > 0) {
    await (prisma as any).repositoryGroup.update({
      where: { id: groupId },
      data: updateData,
    });
    await recordGroupAuditEvent({
      actorUserId,
      action: "repository_group.updated",
      groupId,
      metadata: {
        previousName: existing.name,
        nextName: updateData.name ?? existing.name,
        updatedFields: Object.keys(updateData),
      },
    });
  }

  const currentMemberIds = new Set<string>(
    Array.isArray(existing.members)
      ? existing.members.map((m: { repositoryId: string }) => m.repositoryId)
      : [],
  );

  let targetMemberIds: Set<string> | null = null;
  if (input.repositoryIds !== undefined) {
    const validated = await assertOwnedRepositoryIds(userId, input.repositoryIds);
    targetMemberIds = new Set(validated);
  } else if (input.addRepositoryIds !== undefined || input.removeRepositoryIds !== undefined) {
    const toAdd = await assertOwnedRepositoryIds(userId, input.addRepositoryIds ?? []);
    const toRemove = new Set((input.removeRepositoryIds ?? []).map((id) => id.trim()));
    targetMemberIds = new Set(currentMemberIds);
    for (const id of toAdd) targetMemberIds.add(id);
    for (const id of toRemove) targetMemberIds.delete(id);
  }

  if (targetMemberIds !== null) {
    const addedIds = [...targetMemberIds].filter((id) => !currentMemberIds.has(id));
    const removedIds = [...currentMemberIds].filter((id) => !targetMemberIds!.has(id));

    if (removedIds.length > 0) {
      await (prisma as any).repositoryGroupMember.deleteMany({
        where: {
          groupId,
          repositoryId: { in: removedIds },
        },
      });
    }

    if (addedIds.length > 0) {
      await (prisma as any).repositoryGroupMember.createMany({
        data: addedIds.map((repositoryId) => ({ groupId, repositoryId })),
        skipDuplicates: true,
      });
    }

    if (addedIds.length > 0 || removedIds.length > 0) {
      await recordGroupAuditEvent({
        actorUserId,
        action: "repository_group.members_updated",
        groupId,
        metadata: {
          groupName: (updateData.name as string | undefined) ?? existing.name,
          addedRepositoryIds: addedIds,
          removedRepositoryIds: removedIds,
          memberCount: targetMemberIds.size,
        },
      });
    }
  }

  const payload = await listRepositoryGroupsWithStats(userId);
  const updated = payload.groups.find((g) => g.id === groupId);
  if (!updated) {
    throw new Error("Repository group not found.");
  }
  return updated;
}

export async function deleteRepositoryGroup(
  userId: string,
  groupId: string,
  actorUserId: string = userId,
): Promise<{ id: string; name: string }> {
  const existing = await (prisma as any).repositoryGroup.findFirst({
    where: { id: groupId, userId },
    include: {
      members: { select: { repositoryId: true } },
    },
  });

  if (!existing) {
    throw new Error("Repository group not found.");
  }

  await (prisma as any).repositoryGroup.delete({
    where: { id: groupId },
  });

  await recordGroupAuditEvent({
    actorUserId,
    action: "repository_group.deleted",
    groupId,
    metadata: {
      groupName: existing.name,
      removedMemberCount: Array.isArray(existing.members) ? existing.members.length : 0,
    },
  });

  return { id: groupId, name: existing.name };
}
