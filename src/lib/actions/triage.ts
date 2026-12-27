"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { invalidateCachedUserFilters } from "@/lib/audit/user-filter-cache";
import {
  MAX_BULK_TRIAGE,
  isTriageStatus,
  isDismissalReason,
  type TriageStatus as SharedTriageStatus,
  type DismissalReason,
} from "@/lib/triage/statuses";
import { validateExpiryDate } from "@/lib/triage/expiry";
import { evaluateBulkDismissalBlastRadius } from "@/lib/suppression-rules/scope-guard";
import { reconcileTriageVerdicts } from "@/lib/triage/reconcile";
import {
  dispatchOutboundWebhooksForUser,
  buildFindingDismissedPayload,
} from "@/lib/webhooks/outbound-dispatcher";
import { can } from "@/lib/auth/permissions";
import { rotationFieldsForStatus } from "@/lib/findings/secret-rotation";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { resolveIncidentAlerts } from "@/lib/integrations/incident-alerts";
import {
  evaluateTriageApprovalQuorum,
  validateAndEnforceBulkQuorum,
  type TriageApprovalQuorumInput,
  type TriageApprovalQuorumResult,
} from "./filter-quorum-guard";
import type { BulkActionItem, BulkBatchRejectionCode } from "./bulk-quorum-guard";
import {
  cancelPendingDismissalRequests,
  createOrUpdatePendingDismissalRequest,
  getDismissalApprovalPolicy,
  requiresDismissalApproval,
} from "@/lib/triage/approval-workflow";

export type TriageStatus = SharedTriageStatus;
export type { DismissalReason };

interface TriageTransactionClient {
  findingTriage: { upsert: (args: unknown) => Promise<unknown> };
  auditLog: { create: (args: unknown) => Promise<unknown> };
}

export interface SetFindingStatusInput {
  repositoryId: string;
  fingerprint: string;
  status: TriageStatus;
  reason?: DismissalReason | string | null;
  note?: string | null;
  expiresAt?: Date | string | null;
}

export interface SetFindingStatusResult {
  ok: boolean;
  error?: string;
  warning?: string;
  updatedCount?: number;
  skippedCount?: number;
  pendingApproval?: boolean;
  pendingApprovalCount?: number;
  approvalRequestId?: string;
}

export interface FindingTriageTarget {
  repositoryId: string;
  fingerprint: string;
}

export interface SetFindingStatusesInput {
  items: FindingTriageTarget[];
  status: TriageStatus;
  reason?: DismissalReason | string | null;
  note?: string | null;
  expiresAt?: Date | string | null;
}

/**
 * Set the triage status (+ optional reason + required/optional note + optional expiry) for a finding,
 * keyed by its stable fingerprint so the decision survives the re-scans that recreate Finding rows.
 */
export async function setFindingStatus(
  input: SetFindingStatusInput,
): Promise<SetFindingStatusResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return { ok: false, error: "Not authenticated" };
  }
  const userId = session.user.id;

  const { repositoryId, fingerprint, status } = input;
  const note = input.note?.trim() ? input.note.trim() : null;

  if (!repositoryId || !fingerprint) {
    return { ok: false, error: "Missing finding reference" };
  }
  if (!isTriageStatus(status)) {
    return { ok: false, error: "Invalid status" };
  }

  const isDismissing =
    status === "DISMISSED" || status === "FALSE_POSITIVE" || status === "IGNORED";
  const requiredAction = isDismissing ? "findings:dismiss" : "findings:restore";
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, repositoryId, requiredAction)) {
    return { ok: false, error: "Permission denied: your role does not allow triaging findings" };
  }

  // A category is required; the explanatory note is optional.
  let dismissalReason: DismissalReason | null = null;
  let dismissedAt: Date | null = null;
  let dismissedById: string | null = null;

  if (status === "DISMISSED" || status === "FALSE_POSITIVE" || status === "IGNORED") {
    if (status === "DISMISSED") {
      if (typeof input.reason === "string" && input.reason.trim().length < 5) {
        return { ok: false, error: "Reason must be at least 5 characters" };
      }
      if (!input.reason || !isDismissalReason(input.reason)) {
        return { ok: false, error: "Invalid dismissal reason category" };
      }
      dismissalReason = input.reason;
      dismissedAt = new Date();
      dismissedById = userId;
    }
  }

  // Handle optional dismissal expiry: ignore for OPEN and RESOLVED.
  let expiresAt: Date | null = null;
  if (status === "FALSE_POSITIVE" || status === "IGNORED" || status === "DISMISSED") {
    const validated = validateExpiryDate(input.expiresAt, new Date());
    if (!validated.ok) {
      return { ok: false, error: validated.error };
    }
    expiresAt = validated.expiresAt;
  }

  // Only let a user triage findings in a repository they own.
  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId },
    select: { id: true, fullName: true },
  });
  if (!repo) {
    return { ok: false, error: "Repository not found" };
  }

  if (isDismissing) {
    const approvalPolicy = await getDismissalApprovalPolicy();
    if (approvalPolicy.enabled) {
      const latestFinding =
        typeof (prisma as any)?.finding?.findFirst === "function"
          ? await prisma.finding.findFirst({
              where: {
                fingerprint,
                scanResult: { pullRequest: { repositoryId } },
              },
              orderBy: { createdAt: "desc" },
              select: { id: true, severity: true },
            })
          : null;

      if (latestFinding && requiresDismissalApproval(approvalPolicy, latestFinding.severity)) {
        const request = await createOrUpdatePendingDismissalRequest({
          repositoryId,
          repoFullName: repo.fullName,
          fingerprint,
          findingId: latestFinding.id,
          findingSeverity: latestFinding.severity,
          requestedStatus: status as "DISMISSED" | "FALSE_POSITIVE" | "IGNORED",
          dismissalReason,
          requestNote: note,
          expiresAt,
          requestedById: userId,
        });

        invalidateCachedUserFilters(userId);
        revalidatePath("/dashboard/findings");
        revalidatePath("/dashboard");

        let warning = `Dismissal of ${latestFinding.severity} finding submitted for approval. It remains blocking until approved.`;
        try {
          const result = await reconcileTriageVerdicts(repositoryId, [fingerprint]);
          if (result.pending > 0) {
            warning = `Dismissal of ${latestFinding.severity} finding is pending approval and still blocks the gate.`;
          }
        } catch {
          // Non-fatal
        }

        return {
          ok: true,
          pendingApproval: true,
          pendingApprovalCount: 1,
          approvalRequestId: request.id,
          warning,
        };
      }
    }
  } else {
    await cancelPendingDismissalRequests({
      repositoryId,
      fingerprint,
      actorUserId: userId,
      nextStatus: status,
    });
  }

  await prisma.findingTriage.upsert({
    where: { repositoryId_fingerprint: { repositoryId, fingerprint } },
    update: {
      status,
      note,
      resolvedById: userId,
      expiresAt,
      dismissalReason,
      dismissedAt,
      dismissedById,
      ...rotationFieldsForStatus(status),
    },
    create: {
      repositoryId,
      fingerprint,
      status,
      note,
      resolvedById: userId,
      expiresAt,
      dismissalReason,
      dismissedAt,
      dismissedById,
    },
  });

  await prisma.auditLog.create({
    data: sanitizeAuditLogInput({
      userId,
      action: "Finding Triage",
      resource: `${repo.fullName}:${fingerprint.slice(0, 12)}`,
      decision: status,
      metadata: {
        repositoryId,
        fingerprint,
        status,
        dismissalReason,
        hasNote: note !== null,
        note,
        dismissedAt: dismissedAt?.toISOString() ?? null,
        expiresAt: expiresAt?.toISOString() ?? null,
      },
    }),
  });

  invalidateCachedUserFilters(userId);
  revalidatePath("/dashboard/findings");
  revalidatePath("/dashboard");

  if (status === "DISMISSED") {
    try {
      await dispatchOutboundWebhooksForUser(userId, "finding.dismissed", () =>
        buildFindingDismissedPayload({
          repository: repo.fullName,
          fingerprint,
          status,
          reason: dismissalReason,
          dismissedAt: dismissedAt?.toISOString() ?? new Date().toISOString(),
        }),
      );
    } catch (whErr) {
      console.error("[Triage] Failed to dispatch outbound webhook for finding.dismissed:", whErr);
    }
  }

  if (
    status === "RESOLVED" ||
    status === "DISMISSED" ||
    status === "FALSE_POSITIVE" ||
    status === "IGNORED"
  ) {
    await resolveIncidentAlerts({
      userId,
      repositoryId,
      repositoryFullName: repo.fullName,
      fingerprints: [fingerprint],
      note: `Finding marked ${status}${dismissalReason ? ` (${dismissalReason})` : ""} in SecureFlow.`,
    }).catch((err) => {
      console.warn("[Triage] Failed to resolve incident alerts:", err);
    });
  }

  let warning: string | undefined;
  try {
    const result = await reconcileTriageVerdicts(repositoryId, [fingerprint]);
    if (result.pending > 0)
      warning = "Saved. The affected PR needs a new scan before its verdict updates.";
  } catch {
    warning = "Saved. The affected PR verdict will update after the next scan.";
  }

  return { ok: true, ...(warning ? { warning } : {}) };
}

function normalizeTriageTargets(items: FindingTriageTarget[] | undefined): FindingTriageTarget[] {
  const seen = new Set<string>();
  const normalized: FindingTriageTarget[] = [];

  for (const item of items ?? []) {
    if (!item?.repositoryId || !item?.fingerprint) continue;
    const key = `${item.repositoryId}:${item.fingerprint}`;
    if (seen.has(key)) continue;
    seen.add(key);
    normalized.push({ repositoryId: item.repositoryId, fingerprint: item.fingerprint });
  }

  return normalized;
}

/**
 * Apply one triage status to many findings on the current page.
 */
export async function setFindingStatuses(
  input: SetFindingStatusesInput,
): Promise<SetFindingStatusResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return { ok: false, error: "Not authenticated" };
  }
  const userId = session.user.id;

  if (!isTriageStatus(input.status)) {
    return { ok: false, error: "Invalid status" };
  }

  const isDismissing =
    input.status === "DISMISSED" || input.status === "FALSE_POSITIVE" || input.status === "IGNORED";
  const requiredAction = isDismissing ? "findings:dismiss" : "findings:restore";
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, requiredAction)) {
    return {
      ok: false,
      error: "Permission denied: your role does not allow triaging findings",
    };
  }

  const items = normalizeTriageTargets(input.items);
  if (items.length === 0) {
    return { ok: false, error: "No findings selected" };
  }
  if (items.length > MAX_BULK_TRIAGE) {
    return { ok: false, error: "Too many findings" };
  }

  const bulkScopeCheck = evaluateBulkDismissalBlastRadius({
    itemCount: items.length,
    status: input.status,
    reason: input.reason,
    expiresAt: input.expiresAt,
  });
  if (!bulkScopeCheck.allowed) {
    return { ok: false, error: bulkScopeCheck.violations.join("; ") };
  }

  const note = input.note?.trim() ? input.note.trim() : null;

  let dismissalReason: DismissalReason | null = null;
  let dismissedAt: Date | null = null;
  let dismissedById: string | null = null;

  if (input.status === "DISMISSED") {
    if (!input.reason || (typeof input.reason === "string" && input.reason.trim().length < 5)) {
      return { ok: false, error: "Reason must be at least 5 characters" };
    }
    if (!isDismissalReason(input.reason)) {
      return { ok: false, error: "Invalid dismissal reason category" };
    }
    dismissalReason = input.reason;
    dismissedAt = new Date();
    dismissedById = userId;
  }

  let expiresAt: Date | null = null;
  if (
    input.status === "FALSE_POSITIVE" ||
    input.status === "IGNORED" ||
    input.status === "DISMISSED"
  ) {
    const validated = validateExpiryDate(input.expiresAt, new Date());
    if (!validated.ok) {
      return { ok: false, error: validated.error };
    }
    expiresAt = validated.expiresAt;
  }

  const { status } = input;
  const repoIds = [...new Set(items.map((item) => item.repositoryId))];

  const repos = await prisma.repository.findMany({
    where: { id: { in: repoIds }, userId },
    select: { id: true, fullName: true },
  });

  const permittedRepos = repos.filter((repo: { id: string; fullName: string }) =>
    can(effectiveUser, repo.id, requiredAction),
  );

  if (repos.length > 0 && permittedRepos.length === 0) {
    return {
      ok: false,
      error: "Permission denied: your role does not allow triaging findings",
    };
  }

  const accessibleRepoIds = new Set<string>(
    permittedRepos.map((repo: { id: string; fullName: string }) => repo.id),
  );
  const accessibleItems = items.filter((item) => accessibleRepoIds.has(item.repositoryId));
  const skippedCount = items.length - accessibleItems.length;

  if (accessibleItems.length === 0) {
    return {
      ok: false,
      error: "Repository not found",
      skippedCount: items.length,
      updatedCount: 0,
    };
  }

  const repoName = new Map<string, string>(
    permittedRepos.map((repo: { id: string; fullName: string }) => [repo.id, repo.fullName]),
  );

  let approvalItems: FindingTriageTarget[] = [];
  let directItems: FindingTriageTarget[] = accessibleItems;
  const severityByKey = new Map<string, { id: string; severity: string }>();

  if (isDismissing) {
    const approvalPolicy = await getDismissalApprovalPolicy();
    if (approvalPolicy.enabled && typeof (prisma as any)?.finding?.findMany === "function") {
      const findingRows = await prisma.finding.findMany({
        where: {
          fingerprint: { in: accessibleItems.map((item) => item.fingerprint) },
          scanResult: {
            pullRequest: {
              repositoryId: { in: [...accessibleRepoIds] },
            },
          },
        },
        orderBy: { createdAt: "desc" },
        select: {
          id: true,
          fingerprint: true,
          severity: true,
          scanResult: {
            select: {
              pullRequest: {
                select: { repositoryId: true },
              },
            },
          },
        },
      });

      for (const row of findingRows ?? []) {
        const repoId = row?.scanResult?.pullRequest?.repositoryId;
        if (!repoId || !row.fingerprint) continue;
        const key = `${repoId}:${row.fingerprint}`;
        if (!severityByKey.has(key)) {
          severityByKey.set(key, { id: row.id, severity: String(row.severity) });
        }
      }

      const nextApproval: FindingTriageTarget[] = [];
      const nextDirect: FindingTriageTarget[] = [];
      for (const item of accessibleItems) {
        const meta = severityByKey.get(`${item.repositoryId}:${item.fingerprint}`);
        if (meta && requiresDismissalApproval(approvalPolicy, meta.severity)) {
          nextApproval.push(item);
        } else {
          nextDirect.push(item);
        }
      }
      approvalItems = nextApproval;
      directItems = nextDirect;
    }
  } else {
    for (const item of accessibleItems) {
      await cancelPendingDismissalRequests({
        repositoryId: item.repositoryId,
        fingerprint: item.fingerprint,
        actorUserId: userId,
        nextStatus: status,
      });
    }
  }

  for (const item of approvalItems) {
    const meta = severityByKey.get(`${item.repositoryId}:${item.fingerprint}`)!;
    await createOrUpdatePendingDismissalRequest({
      repositoryId: item.repositoryId,
      repoFullName: repoName.get(item.repositoryId),
      fingerprint: item.fingerprint,
      findingId: meta.id,
      findingSeverity: meta.severity,
      requestedStatus: status as "DISMISSED" | "FALSE_POSITIVE" | "IGNORED",
      dismissalReason,
      requestNote: note,
      expiresAt,
      requestedById: userId,
    });
  }

  if (directItems.length > 0) {
    await prisma.$transaction(async (tx: TriageTransactionClient) => {
      for (const item of directItems) {
        await tx.findingTriage.upsert({
          where: {
            repositoryId_fingerprint: {
              repositoryId: item.repositoryId,
              fingerprint: item.fingerprint,
            },
          },
          update: {
            status,
            note,
            resolvedById: userId,
            expiresAt,
            dismissalReason,
            dismissedAt,
            dismissedById,
            ...rotationFieldsForStatus(status),
          },
          create: {
            repositoryId: item.repositoryId,
            fingerprint: item.fingerprint,
            status,
            note,
            resolvedById: userId,
            expiresAt,
            dismissalReason,
            dismissedAt,
            dismissedById,
          },
        });

        await tx.auditLog.create({
          data: sanitizeAuditLogInput({
            userId,
            action: "Finding Triage",
            resource: `${repoName.get(item.repositoryId)}:${item.fingerprint.slice(0, 12)}`,
            decision: status,
            metadata: {
              repositoryId: item.repositoryId,
              fingerprint: item.fingerprint,
              status,
              dismissalReason,
              hasNote: note !== null,
              note,
              dismissedAt: dismissedAt?.toISOString() ?? null,
              expiresAt: expiresAt?.toISOString() ?? null,
              bulk: true,
              affectedCount: directItems.length,
              skippedCount,
            },
          }),
        });
      }
    });
  }

  invalidateCachedUserFilters(userId);
  revalidatePath("/dashboard/findings");
  revalidatePath("/dashboard");

  if (status === "DISMISSED" && directItems.length > 0) {
    const repoMap = new Map<string, string>(
      (repos as any[]).map((r: any) => [String(r.id), String(r.fullName)]),
    );
    for (const item of directItems) {
      const repoFullName = repoMap.get(item.repositoryId) || "unknown";
      try {
        await dispatchOutboundWebhooksForUser(userId, "finding.dismissed", () =>
          buildFindingDismissedPayload({
            repository: repoFullName,
            fingerprint: String(item.fingerprint),
            status: String(status),
            reason: dismissalReason,
            dismissedAt: dismissedAt?.toISOString() ?? new Date().toISOString(),
          }),
        );
      } catch (whErr) {
        console.error("[Triage] Failed to dispatch outbound webhook for finding.dismissed:", whErr);
      }
    }
  }

  if (
    directItems.length > 0 &&
    (status === "RESOLVED" ||
      status === "DISMISSED" ||
      status === "FALSE_POSITIVE" ||
      status === "IGNORED")
  ) {
    const repoMap = new Map<string, string>(
      (repos as any[]).map((r: any) => [String(r.id), String(r.fullName)]),
    );
    const fpsByRepo = new Map<string, string[]>();
    for (const item of directItems) {
      const list = fpsByRepo.get(item.repositoryId) ?? [];
      list.push(String(item.fingerprint));
      fpsByRepo.set(item.repositoryId, list);
    }
    for (const [repoId, fps] of fpsByRepo.entries()) {
      await resolveIncidentAlerts({
        userId,
        repositoryId: repoId,
        repositoryFullName: repoMap.get(repoId),
        fingerprints: fps,
        note: `Finding marked ${status}${dismissalReason ? ` (${dismissalReason})` : ""} in SecureFlow.`,
      }).catch((err) => {
        console.warn("[Triage] Failed to resolve incident alerts in bulk triage:", err);
      });
    }
  }

  let warning: string | undefined;
  if (approvalItems.length > 0) {
    warning = `${approvalItems.length} finding dismissal(s) require approval and stay blocking until approved.`;
  }
  if (skippedCount > 0) {
    warning = `Updated ${accessibleItems.length} finding(s). Skipped ${skippedCount} finding(s) in repositories you cannot access.`;
  }

  const accessibleRepoIdsList = [...accessibleRepoIds];
  for (const repositoryId of accessibleRepoIdsList) {
    try {
      const changed = accessibleItems.filter((item) => item.repositoryId === repositoryId);
      const result = await reconcileTriageVerdicts(
        repositoryId,
        changed.map((item) => item.fingerprint),
      );
      if (result.pending > 0 && !warning) {
        warning = "Saved. Some PRs need a new scan before their verdict updates.";
      }
    } catch {
      if (!warning) {
        warning = "Saved. Some PR verdicts will update after the next scan.";
      }
    }
  }

  return {
    ok: true,
    updatedCount: accessibleItems.length,
    skippedCount,
    ...(approvalItems.length > 0
      ? { pendingApproval: true, pendingApprovalCount: approvalItems.length }
      : {}),
    ...(warning ? { warning } : {}),
  };
}

/**
 * Validates two-person quorum and approver role eligibility for sensitive
 * CRITICAL/HIGH triage dismissals.
 */
export async function checkBulkTriageQuorum(
  input: TriageApprovalQuorumInput,
): Promise<TriageApprovalQuorumResult> {
  return evaluateTriageApprovalQuorum(input);
}

export async function validateBulkTriageWithTenantQuorum<T extends BulkActionItem>(input: {
  actorTenantId: string;
  requesterId: string;
  approverIds: readonly string[];
  reason?: string | null;
  items: readonly T[];
  maxBatchSize?: number;
  requiredQuorum?: number;
}): Promise<{
  allowed: boolean;
  code?: BulkBatchRejectionCode;
  dedupedCount: number;
  distinctApprovers: string[];
}> {
  return validateAndEnforceBulkQuorum(input);
}
