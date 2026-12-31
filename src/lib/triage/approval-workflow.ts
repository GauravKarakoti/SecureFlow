/**
 * Multi-Party Dismissal Approval Workflow (#3004)
 *
 * When enabled, dismissals of configured severities (e.g. CRITICAL, HIGH)
 * transition the finding to PENDING_APPROVAL instead of immediately suppressing
 * it. Because PENDING_APPROVAL is intentionally NOT part of SUPPRESSED_STATUSES,
 * the finding keeps blocking PR gates until a designated approver (who cannot
 * be the requester) approves the request.
 *
 * Off by default (`enabled: false`).
 */

import "server-only";

import prisma from "@/lib/prisma";
import { writeChainedAuditLog } from "@/lib/audit/audit-chain";
import { sanitizeAuditMetadata } from "@/lib/audit/minimization";
import { invalidateCachedUserFilters } from "@/lib/audit/user-filter-cache";
import { can, getUserRole, type UserRoleLike } from "@/lib/auth/permissions";
import { rotationFieldsForStatus } from "@/lib/findings/secret-rotation";
import { resolveIncidentAlerts } from "@/lib/integrations/incident-alerts";
import { reconcileTriageVerdicts } from "@/lib/triage/reconcile";
import {
  evaluateTriageTransitionWithSoD,
  type DualApprovalDecision,
  type DualApprovalPolicy,
  type TriageTransitionInput,
} from "./dual-approval-reopener";
import {
  buildFindingDismissedPayload,
  dispatchOutboundWebhooksForUser,
} from "@/lib/webhooks/outbound-dispatcher";

async function tryRevalidatePaths(paths: string[]): Promise<void> {
  try {
    const { revalidatePath } = await import("next/cache");
    for (const p of paths) {
      revalidatePath(p);
    }
  } catch {
    // Ignore outside Next.js request context
  }
}

export const APPROVAL_SEVERITY_OPTIONS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
export type ApprovalSeverity = (typeof APPROVAL_SEVERITY_OPTIONS)[number];

export const APPROVER_ROLE_OPTIONS = ["OWNER", "ADMIN", "TRIAGER"] as const;
export type ApproverRole = (typeof APPROVER_ROLE_OPTIONS)[number];

export type DismissalApprovalStateValue = "PENDING" | "APPROVED" | "REJECTED";
export type DismissalDecisionValue = "APPROVE" | "REJECT";

const VALID_SEVERITY_SET = new Set<string>(APPROVAL_SEVERITY_OPTIONS);
const VALID_ROLE_SET = new Set<string>(APPROVER_ROLE_OPTIONS);
const VALID_SUPPRESS_TARGET_SET = new Set(["DISMISSED", "FALSE_POSITIVE", "IGNORED"]);
const MAX_REVIEW_COMMENT_LENGTH = 2000;

export interface DismissalApprovalPolicyDto {
  id: string;
  scopeKey: string;
  enabled: boolean;
  requiredSeverities: ApprovalSeverity[];
  approverRoles: ApproverRole[];
  approverUserIds: string[];
  updatedById: string | null;
  createdAt: string | null;
  updatedAt: string | null;
}

export const DEFAULT_DISMISSAL_APPROVAL_POLICY: DismissalApprovalPolicyDto = {
  id: "default",
  scopeKey: "default",
  enabled: false,
  requiredSeverities: ["CRITICAL", "HIGH"],
  approverRoles: ["OWNER", "ADMIN"],
  approverUserIds: [],
  updatedById: null,
  createdAt: null,
  updatedAt: null,
};

export interface ApproverCandidateDto {
  id: string;
  name: string | null;
  email: string | null;
  codename: string | null;
  role: string;
}

export interface DismissalApprovalRequestDto {
  id: string;
  repositoryId: string;
  repositoryFullName: string;
  fingerprint: string;
  findingId: string | null;
  findingSeverity: string;
  requestedStatus: string;
  dismissalReason: string | null;
  requestNote: string | null;
  expiresAt: string | null;
  state: DismissalApprovalStateValue;
  requestedById: string;
  requestedBy: {
    id: string;
    name: string | null;
    email: string | null;
    codename: string | null;
  } | null;
  reviewedById: string | null;
  reviewedBy: {
    id: string;
    name: string | null;
    email: string | null;
    codename: string | null;
  } | null;
  reviewComment: string | null;
  reviewedAt: string | null;
  createdAt: string;
  updatedAt: string;
  canReview: boolean;
  cannotReviewReason: string | null;
}

export function normalizeApprovalSeverity(value: unknown): ApprovalSeverity {
  if (typeof value !== "string") return "MEDIUM";
  const upper = value.trim().toUpperCase();
  if (VALID_SEVERITY_SET.has(upper)) return upper as ApprovalSeverity;
  if (upper === "ERROR") return "HIGH";
  if (upper === "WARNING" || upper === "WARN") return "MEDIUM";
  return "MEDIUM";
}

export function normalizeRequiredSeverities(values: unknown): ApprovalSeverity[] {
  if (!Array.isArray(values)) return [...DEFAULT_DISMISSAL_APPROVAL_POLICY.requiredSeverities];
  const seen = new Set<ApprovalSeverity>();
  for (const raw of values) {
    if (typeof raw !== "string") continue;
    const upper = raw.trim().toUpperCase();
    if (VALID_SEVERITY_SET.has(upper)) {
      seen.add(upper as ApprovalSeverity);
    }
  }
  return [...seen];
}

export function normalizeApproverRoles(values: unknown): ApproverRole[] {
  if (!Array.isArray(values)) return [...DEFAULT_DISMISSAL_APPROVAL_POLICY.approverRoles];
  const seen = new Set<ApproverRole>();
  for (const raw of values) {
    if (typeof raw !== "string") continue;
    const upper = raw.trim().toUpperCase();
    if (VALID_ROLE_SET.has(upper)) {
      seen.add(upper as ApproverRole);
    }
  }
  return [...seen];
}

export function normalizeApproverUserIds(values: unknown): string[] {
  if (!Array.isArray(values)) return [];
  const seen = new Set<string>();
  for (const raw of values) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (trimmed.length > 0) seen.add(trimmed);
  }
  return [...seen];
}

function serializeIsoDate(value: Date | string | null | undefined): string | null {
  if (!value) return null;
  if (value instanceof Date) return value.toISOString();
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
}

function toPolicyDto(row: any): DismissalApprovalPolicyDto {
  if (!row) {
    return {
      ...DEFAULT_DISMISSAL_APPROVAL_POLICY,
      requiredSeverities: [...DEFAULT_DISMISSAL_APPROVAL_POLICY.requiredSeverities],
      approverRoles: [...DEFAULT_DISMISSAL_APPROVAL_POLICY.approverRoles],
      approverUserIds: [],
    };
  }

  return {
    id: String(row.id ?? "default"),
    scopeKey: String(row.scopeKey ?? "default"),
    enabled: Boolean(row.enabled),
    requiredSeverities: normalizeRequiredSeverities(row.requiredSeverities),
    approverRoles: normalizeApproverRoles(row.approverRoles),
    approverUserIds: normalizeApproverUserIds(row.approverUserIds),
    updatedById: row.updatedById ? String(row.updatedById) : null,
    createdAt: serializeIsoDate(row.createdAt),
    updatedAt: serializeIsoDate(row.updatedAt),
  };
}

/**
 * Loads the active dismissal approval policy (defaults to disabled).
 */
export async function getDismissalApprovalPolicy(
  db: any = prisma,
): Promise<DismissalApprovalPolicyDto> {
  const findUnique = db?.dismissalApprovalPolicy?.findUnique;
  if (typeof findUnique !== "function") {
    return toPolicyDto(null);
  }

  try {
    const row = await findUnique({ where: { scopeKey: "default" } });
    return toPolicyDto(row);
  } catch {
    return toPolicyDto(null);
  }
}

export interface UpdateDismissalApprovalPolicyInput {
  enabled?: boolean;
  requiredSeverities?: readonly string[];
  approverRoles?: readonly string[];
  approverUserIds?: readonly string[];
}

export async function updateDismissalApprovalPolicy(
  actorUser: (UserRoleLike & { id: string }) | null | undefined,
  input: UpdateDismissalApprovalPolicyInput,
  db: any = prisma,
): Promise<{
  ok: boolean;
  status?: number;
  error?: string;
  policy?: DismissalApprovalPolicyDto;
}> {
  if (!actorUser?.id) {
    return { ok: false, status: 401, error: "Unauthorized" };
  }
  if (!can(actorUser, null, "settings:edit")) {
    return {
      ok: false,
      status: 403,
      error: "Forbidden: admin permissions are required to update dismissal approval policy",
    };
  }

  const current = await getDismissalApprovalPolicy(db);
  const enabled = input.enabled !== undefined ? Boolean(input.enabled) : current.enabled;
  const requiredSeverities =
    input.requiredSeverities !== undefined
      ? normalizeRequiredSeverities(input.requiredSeverities)
      : current.requiredSeverities;
  const approverRoles =
    input.approverRoles !== undefined
      ? normalizeApproverRoles(input.approverRoles)
      : current.approverRoles;
  const approverUserIds =
    input.approverUserIds !== undefined
      ? normalizeApproverUserIds(input.approverUserIds)
      : current.approverUserIds;

  if (enabled && requiredSeverities.length === 0) {
    return {
      ok: false,
      status: 400,
      error: "Select at least one severity level when dismissal approval policy is enabled.",
    };
  }

  if (enabled && approverRoles.length === 0 && approverUserIds.length === 0) {
    return {
      ok: false,
      status: 400,
      error: "Designate at least one approver role or specific approver user.",
    };
  }

  const execute = async (tx: any) => {
    const saved = await tx.dismissalApprovalPolicy.upsert({
      where: { scopeKey: "default" },
      update: {
        enabled,
        requiredSeverities,
        approverRoles,
        approverUserIds,
        updatedById: actorUser.id,
      },
      create: {
        scopeKey: "default",
        enabled,
        requiredSeverities,
        approverRoles,
        approverUserIds,
        updatedById: actorUser.id,
      },
    });

    await writeChainedAuditLog(tx, {
      userId: actorUser.id,
      action: "DISMISSAL_APPROVAL_POLICY_UPDATED",
      resource: "policy:dismissal-approval",
      decision: enabled ? "ENABLED" : "DISABLED",
      metadata: sanitizeAuditMetadata({
        scopeKey: "default",
        enabled,
        requiredSeverities,
        approverRoles,
        approverUserCount: approverUserIds.length,
        updatedById: actorUser.id,
      }),
    });

    return saved;
  };

  const savedRow =
    typeof db?.$transaction === "function"
      ? await db.$transaction(async (tx: any) => execute(tx))
      : await execute(db);

  try {
    void tryRevalidatePaths(["/dashboard/settings", "/dashboard/findings"]);
  } catch {
    // Ignore outside Next.js request context
  }

  return { ok: true, policy: toPolicyDto(savedRow) };
}

/**
 * Pure check: returns true if dismissing a finding of `severity` requires approval.
 */
export function requiresDismissalApproval(
  policy: Pick<DismissalApprovalPolicyDto, "enabled" | "requiredSeverities"> | null | undefined,
  severity: string | null | undefined,
): boolean {
  if (!policy?.enabled) return false;
  if (!severity) return false;
  const normalized = normalizeApprovalSeverity(severity);
  return policy.requiredSeverities.includes(normalized);
}

/**
 * Pure authorization check for whether `actorUser` may approve or reject `request`.
 * Always blocks self-approval/self-review regardless of role or explicit designation.
 */
export function canUserApproveDismissal(
  actorUser: UserRoleLike | null | undefined,
  policy: Pick<DismissalApprovalPolicyDto, "approverRoles" | "approverUserIds">,
  request?: { requestedById: string } | null,
): { allowed: boolean; reason: string | null } {
  if (!actorUser?.id) {
    return { allowed: false, reason: "Authentication required" };
  }

  if (request && request.requestedById === actorUser.id) {
    return {
      allowed: false,
      reason: "Users cannot approve or reject their own dismissal request",
    };
  }

  if (policy.approverUserIds.includes(actorUser.id)) {
    return { allowed: true, reason: null };
  }

  const role = getUserRole(actorUser);
  if (policy.approverRoles.length > 0) {
    if (policy.approverRoles.includes(role as ApproverRole)) {
      return { allowed: true, reason: null };
    }
    return {
      allowed: false,
      reason: "Only designated approvers can review dismissal requests",
    };
  }

  if (policy.approverUserIds.length === 0 && (role === "OWNER" || role === "ADMIN")) {
    return { allowed: true, reason: null };
  }

  return {
    allowed: false,
    reason: "Only designated approvers can review dismissal requests",
  };
}

export interface CreatePendingDismissalParams {
  repositoryId: string;
  repoFullName?: string;
  fingerprint: string;
  findingId?: string | null;
  findingSeverity: string;
  requestedStatus: "DISMISSED" | "FALSE_POSITIVE" | "IGNORED";
  dismissalReason?: "FALSE_POSITIVE" | "ACCEPTED_RISK" | "WONT_FIX" | null;
  requestNote?: string | null;
  expiresAt?: Date | null;
  requestedById: string;
}

/**
 * Transitions a finding's triage state to PENDING_APPROVAL (which does NOT suppress
 * the finding in PR gates) and creates/updates a PENDING DismissalApprovalRequest.
 */
export async function createOrUpdatePendingDismissalRequest(
  params: CreatePendingDismissalParams,
  db: any = prisma,
) {
  const {
    repositoryId,
    repoFullName,
    fingerprint,
    findingId = null,
    findingSeverity,
    requestedStatus,
    dismissalReason = null,
    requestNote = null,
    expiresAt = null,
    requestedById,
  } = params;

  const normalizedSeverity = normalizeApprovalSeverity(findingSeverity);
  const safeTargetStatus = VALID_SUPPRESS_TARGET_SET.has(requestedStatus)
    ? requestedStatus
    : "DISMISSED";

  const execute = async (tx: any) => {
    const existingPending =
      typeof tx.dismissalApprovalRequest?.findFirst === "function"
        ? await tx.dismissalApprovalRequest.findFirst({
            where: { repositoryId, fingerprint, state: "PENDING" },
            orderBy: { createdAt: "desc" },
          })
        : null;

    const requestRecord = existingPending
      ? await tx.dismissalApprovalRequest.update({
          where: { id: existingPending.id },
          data: {
            findingId,
            findingSeverity: normalizedSeverity,
            requestedStatus: safeTargetStatus,
            dismissalReason,
            requestNote,
            expiresAt,
            requestedById,
            reviewedById: null,
            reviewComment: null,
            reviewedAt: null,
          },
        })
      : await tx.dismissalApprovalRequest.create({
          data: {
            repositoryId,
            fingerprint,
            findingId,
            findingSeverity: normalizedSeverity,
            requestedStatus: safeTargetStatus,
            dismissalReason,
            requestNote,
            expiresAt,
            state: "PENDING",
            requestedById,
          },
        });

    await tx.findingTriage.upsert({
      where: { repositoryId_fingerprint: { repositoryId, fingerprint } },
      update: {
        status: "PENDING_APPROVAL",
        note: requestNote,
        resolvedById: requestedById,
        expiresAt,
        dismissalReason,
        dismissedAt: null,
        dismissedById: requestedById,
        ...rotationFieldsForStatus("PENDING_APPROVAL"),
      },
      create: {
        repositoryId,
        fingerprint,
        status: "PENDING_APPROVAL",
        note: requestNote,
        resolvedById: requestedById,
        expiresAt,
        dismissalReason,
        dismissedAt: null,
        dismissedById: requestedById,
      },
    });

    await writeChainedAuditLog(tx, {
      userId: requestedById,
      action: "DISMISSAL_APPROVAL_REQUESTED",
      resource: `${repoFullName ?? repositoryId}:${fingerprint.slice(0, 12)}`,
      decision: "PENDING_APPROVAL",
      metadata: sanitizeAuditMetadata({
        requestId: requestRecord.id,
        repositoryId,
        fingerprint,
        findingId,
        findingSeverity: normalizedSeverity,
        requestedStatus: safeTargetStatus,
        dismissalReason,
        hasNote: Boolean(requestNote),
        requestNote,
        expiresAt: expiresAt?.toISOString() ?? null,
        requestedById,
      }),
    });

    return requestRecord;
  };

  return typeof db?.$transaction === "function"
    ? await db.$transaction(async (tx: any) => execute(tx))
    : await execute(db);
}

/**
 * Resolves any open PENDING dismissal request when a finding is directly moved
 * back to OPEN or RESOLVED before approval.
 */
export async function cancelPendingDismissalRequests(
  params: {
    repositoryId: string;
    fingerprint: string;
    actorUserId: string;
    nextStatus: string;
  },
  db: any = prisma,
): Promise<void> {
  if (typeof db?.dismissalApprovalRequest?.updateMany !== "function") return;
  try {
    await db.dismissalApprovalRequest.updateMany({
      where: {
        repositoryId: params.repositoryId,
        fingerprint: params.fingerprint,
        state: "PENDING",
      },
      data: {
        state: "REJECTED",
        reviewedById: params.actorUserId,
        reviewedAt: new Date(),
        reviewComment: `Superseded when triage status changed to ${params.nextStatus}`,
      },
    });
  } catch {
    // Best effort cleanup for callers running against partial test mocks
  }
}

async function resolveAccessibleOrgSlugs(userId: string, db: any): Promise<Set<string>> {
  const slugs = new Set<string>();
  const findMany = db?.organizationMember?.findMany;
  if (typeof findMany === "function") {
    const memberships = await findMany({
      where: { userId },
      select: { organizationSlug: true },
    });
    for (const m of memberships ?? []) {
      if (m?.organizationSlug) slugs.add(String(m.organizationSlug));
    }
    return slugs;
  }

  const findUnique = db?.organizationMember?.findUnique;
  if (typeof findUnique === "function") {
    const member = await findUnique({
      where: { userId },
      select: { organizationSlug: true },
    });
    if (member?.organizationSlug) slugs.add(String(member.organizationSlug));
  }
  return slugs;
}

async function canAccessRepositoryForApproval(
  actorUser: UserRoleLike & { id: string },
  repoUserId: string,
  policy: DismissalApprovalPolicyDto,
  db: any,
): Promise<boolean> {
  if (repoUserId === actorUser.id) return true;

  const actorSlugs = await resolveAccessibleOrgSlugs(actorUser.id, db);
  if (actorSlugs.size > 0) {
    const ownerSlugs = await resolveAccessibleOrgSlugs(repoUserId, db);
    for (const slug of actorSlugs) {
      if (ownerSlugs.has(slug)) return true;
    }
    if (actorSlugs.has("default")) return true;
  }

  if (policy.approverUserIds.includes(actorUser.id)) {
    return true;
  }

  const role = getUserRole(actorUser);
  if (role === "OWNER" || role === "ADMIN") {
    return true;
  }

  return false;
}

export interface ReviewDismissalRequestInput {
  requestId: string;
  decision: DismissalDecisionValue;
  comment?: string | null;
}

export async function reviewDismissalApprovalRequest(
  actorUser: (UserRoleLike & { id: string }) | null | undefined,
  input: ReviewDismissalRequestInput,
  db: any = prisma,
): Promise<{
  ok: boolean;
  status?: number;
  error?: string;
  request?: DismissalApprovalRequestDto;
}> {
  if (!actorUser?.id) {
    return { ok: false, status: 401, error: "Unauthorized" };
  }

  const decision = input.decision;
  if (decision !== "APPROVE" && decision !== "REJECT") {
    return { ok: false, status: 400, error: "Invalid decision: must be APPROVE or REJECT" };
  }

  const rawComment = typeof input.comment === "string" ? input.comment.trim() : "";
  const reviewComment =
    rawComment.length > 0 ? rawComment.slice(0, MAX_REVIEW_COMMENT_LENGTH) : null;

  const requestRow = await db.dismissalApprovalRequest.findUnique({
    where: { id: input.requestId },
    include: {
      repository: { select: { id: true, fullName: true, userId: true } },
      requestedBy: { select: { id: true, name: true, email: true, codename: true } },
      reviewedBy: { select: { id: true, name: true, email: true, codename: true } },
    },
  });

  if (!requestRow) {
    return { ok: false, status: 404, error: "Dismissal approval request not found" };
  }

  const policy = await getDismissalApprovalPolicy(db);
  const repoUserId = requestRow.repository?.userId ? String(requestRow.repository.userId) : "";
  const hasRepoAccess = await canAccessRepositoryForApproval(actorUser, repoUserId, policy, db);
  if (!hasRepoAccess) {
    return { ok: false, status: 404, error: "Dismissal approval request not found" };
  }

  if (requestRow.state !== "PENDING") {
    return {
      ok: false,
      status: 409,
      error: `Dismissal request has already been ${String(requestRow.state).toLowerCase()}`,
    };
  }

  const authCheck = canUserApproveDismissal(actorUser, policy, {
    requestedById: String(requestRow.requestedById),
  });
  if (!authCheck.allowed) {
    return {
      ok: false,
      status: 403,
      error: authCheck.reason ?? "Forbidden",
    };
  }

  const now = new Date();
  const nextState: DismissalApprovalStateValue = decision === "APPROVE" ? "APPROVED" : "REJECTED";
  const repoFullName = requestRow.repository?.fullName ?? requestRow.repositoryId;
  const resource = `${repoFullName}:${String(requestRow.fingerprint).slice(0, 12)}`;

  const execute = async (tx: any) => {
    const updatedRequest = await tx.dismissalApprovalRequest.update({
      where: { id: requestRow.id },
      data: {
        state: nextState,
        reviewedById: actorUser.id,
        reviewComment,
        reviewedAt: now,
      },
      include: {
        repository: { select: { id: true, fullName: true, userId: true } },
        requestedBy: { select: { id: true, name: true, email: true, codename: true } },
        reviewedBy: { select: { id: true, name: true, email: true, codename: true } },
      },
    });

    if (decision === "APPROVE") {
      const targetStatus = VALID_SUPPRESS_TARGET_SET.has(String(requestRow.requestedStatus))
        ? String(requestRow.requestedStatus)
        : "DISMISSED";

      await tx.findingTriage.upsert({
        where: {
          repositoryId_fingerprint: {
            repositoryId: requestRow.repositoryId,
            fingerprint: requestRow.fingerprint,
          },
        },
        update: {
          status: targetStatus,
          note: requestRow.requestNote ?? reviewComment,
          dismissalReason: requestRow.dismissalReason ?? null,
          expiresAt: requestRow.expiresAt ?? null,
          dismissedById: requestRow.requestedById,
          resolvedById: actorUser.id,
          dismissedAt: now,
          ...rotationFieldsForStatus(targetStatus),
        },
        create: {
          repositoryId: requestRow.repositoryId,
          fingerprint: requestRow.fingerprint,
          status: targetStatus,
          note: requestRow.requestNote ?? reviewComment,
          dismissalReason: requestRow.dismissalReason ?? null,
          expiresAt: requestRow.expiresAt ?? null,
          dismissedById: requestRow.requestedById,
          resolvedById: actorUser.id,
          dismissedAt: now,
        },
      });

      await writeChainedAuditLog(tx, {
        userId: actorUser.id,
        action: "DISMISSAL_APPROVAL_APPROVED",
        resource,
        decision: "APPROVED",
        metadata: sanitizeAuditMetadata({
          requestId: requestRow.id,
          repositoryId: requestRow.repositoryId,
          fingerprint: requestRow.fingerprint,
          findingSeverity: requestRow.findingSeverity,
          requestedStatus: targetStatus,
          dismissalReason: requestRow.dismissalReason ?? null,
          requestedById: requestRow.requestedById,
          reviewedById: actorUser.id,
          reviewComment,
          reviewedAt: now.toISOString(),
        }),
      });
    } else {
      const rejectionNote = reviewComment
        ? `Dismissal rejected: ${reviewComment}`
        : (requestRow.requestNote ?? null);

      await tx.findingTriage.upsert({
        where: {
          repositoryId_fingerprint: {
            repositoryId: requestRow.repositoryId,
            fingerprint: requestRow.fingerprint,
          },
        },
        update: {
          status: "OPEN",
          note: rejectionNote,
          dismissalReason: null,
          dismissedAt: null,
          expiresAt: null,
          resolvedById: actorUser.id,
          ...rotationFieldsForStatus("OPEN"),
        },
        create: {
          repositoryId: requestRow.repositoryId,
          fingerprint: requestRow.fingerprint,
          status: "OPEN",
          note: rejectionNote,
          dismissalReason: null,
          dismissedAt: null,
          expiresAt: null,
          resolvedById: actorUser.id,
        },
      });

      await writeChainedAuditLog(tx, {
        userId: actorUser.id,
        action: "DISMISSAL_APPROVAL_REJECTED",
        resource,
        decision: "REJECTED",
        metadata: sanitizeAuditMetadata({
          requestId: requestRow.id,
          repositoryId: requestRow.repositoryId,
          fingerprint: requestRow.fingerprint,
          findingSeverity: requestRow.findingSeverity,
          requestedStatus: requestRow.requestedStatus,
          requestedById: requestRow.requestedById,
          reviewedById: actorUser.id,
          reviewComment,
          reviewedAt: now.toISOString(),
        }),
      });
    }

    return updatedRequest;
  };

  const savedRequest =
    typeof db?.$transaction === "function"
      ? await db.$transaction(async (tx: any) => execute(tx))
      : await execute(db);

  // Side effects when using default runtime Prisma (isolated from injected unit-test DB mocks)
  if (db === prisma) {
    invalidateCachedUserFilters(requestRow.requestedById);
    if (repoUserId && repoUserId !== requestRow.requestedById) {
      invalidateCachedUserFilters(repoUserId);
    }

    if (decision === "APPROVE") {
      try {
        await reconcileTriageVerdicts(requestRow.repositoryId, [requestRow.fingerprint]);
      } catch {
        // Non-fatal
      }

      if (repoUserId) {
        try {
          await dispatchOutboundWebhooksForUser(repoUserId, "finding.dismissed", () =>
            buildFindingDismissedPayload({
              repository: repoFullName,
              fingerprint: requestRow.fingerprint,
              status: String(requestRow.requestedStatus),
              reason: requestRow.dismissalReason ?? null,
              dismissedAt: now.toISOString(),
            }),
          );
        } catch {
          // Non-fatal
        }

        await resolveIncidentAlerts({
          userId: repoUserId,
          repositoryId: requestRow.repositoryId,
          repositoryFullName: repoFullName,
          fingerprints: [requestRow.fingerprint],
          note: `Dismissal approved by reviewer${reviewComment ? `: ${reviewComment}` : "."}`,
        }).catch(() => {});
      }
    }

    try {
      void tryRevalidatePaths(["/dashboard/findings", "/dashboard"]);
    } catch {
      // Ignore outside request context
    }
  }

  return {
    ok: true,
    request: toApprovalRequestDto(savedRequest, actorUser, policy),
  };
}

function toApprovalRequestDto(
  row: any,
  actorUser: UserRoleLike | null | undefined,
  policy: DismissalApprovalPolicyDto,
): DismissalApprovalRequestDto {
  const state = (row.state ?? "PENDING") as DismissalApprovalStateValue;
  const authCheck =
    state === "PENDING"
      ? canUserApproveDismissal(actorUser, policy, {
          requestedById: String(row.requestedById),
        })
      : { allowed: false, reason: `Request already ${state.toLowerCase()}` };

  return {
    id: String(row.id),
    repositoryId: String(row.repositoryId),
    repositoryFullName: String(row.repository?.fullName ?? row.repositoryId),
    fingerprint: String(row.fingerprint),
    findingId: row.findingId ? String(row.findingId) : null,
    findingSeverity: String(row.findingSeverity ?? "MEDIUM"),
    requestedStatus: String(row.requestedStatus ?? "DISMISSED"),
    dismissalReason: row.dismissalReason ? String(row.dismissalReason) : null,
    requestNote: row.requestNote ? String(row.requestNote) : null,
    expiresAt: serializeIsoDate(row.expiresAt),
    state,
    requestedById: String(row.requestedById),
    requestedBy: row.requestedBy
      ? {
          id: String(row.requestedBy.id),
          name: row.requestedBy.name ?? null,
          email: row.requestedBy.email ?? null,
          codename: row.requestedBy.codename ?? null,
        }
      : null,
    reviewedById: row.reviewedById ? String(row.reviewedById) : null,
    reviewedBy: row.reviewedBy
      ? {
          id: String(row.reviewedBy.id),
          name: row.reviewedBy.name ?? null,
          email: row.reviewedBy.email ?? null,
          codename: row.reviewedBy.codename ?? null,
        }
      : null,
    reviewComment: row.reviewComment ? String(row.reviewComment) : null,
    reviewedAt: serializeIsoDate(row.reviewedAt),
    createdAt: serializeIsoDate(row.createdAt) ?? new Date().toISOString(),
    updatedAt: serializeIsoDate(row.updatedAt) ?? new Date().toISOString(),
    canReview: authCheck.allowed,
    cannotReviewReason: authCheck.reason,
  };
}

export async function listDismissalApprovalRequests(
  actorUser: (UserRoleLike & { id: string }) | null | undefined,
  options: { state?: "PENDING" | "APPROVED" | "REJECTED" | "ALL"; limit?: number } = {},
  db: any = prisma,
): Promise<{
  requests: DismissalApprovalRequestDto[];
  policy: DismissalApprovalPolicyDto;
}> {
  const policy = await getDismissalApprovalPolicy(db);
  if (!actorUser?.id || typeof db?.dismissalApprovalRequest?.findMany !== "function") {
    return { requests: [], policy };
  }

  const stateFilter = options.state && options.state !== "ALL" ? options.state : undefined;
  const take = Math.min(Math.max(options.limit ?? 50, 1), 100);

  const actorSlugs = await resolveAccessibleOrgSlugs(actorUser.id, db);
  const role = getUserRole(actorUser);
  const isOrgWide =
    actorSlugs.has("default") ||
    policy.approverUserIds.includes(actorUser.id) ||
    role === "OWNER" ||
    role === "ADMIN";

  const where: Record<string, unknown> = {
    ...(stateFilter ? { state: stateFilter } : {}),
    ...(isOrgWide
      ? {}
      : {
          OR: [{ requestedById: actorUser.id }, { repository: { userId: actorUser.id } }],
        }),
  };

  const rows = await db.dismissalApprovalRequest.findMany({
    where,
    include: {
      repository: { select: { id: true, fullName: true, userId: true } },
      requestedBy: { select: { id: true, name: true, email: true, codename: true } },
      reviewedBy: { select: { id: true, name: true, email: true, codename: true } },
    },
    orderBy: [{ createdAt: "desc" }],
    take,
  });

  return {
    requests: (rows ?? []).map((row: any) => toApprovalRequestDto(row, actorUser, policy)),
    policy,
  };
}

export async function listEligibleApproverCandidates(
  actorUser: (UserRoleLike & { id: string }) | null | undefined,
  db: any = prisma,
): Promise<ApproverCandidateDto[]> {
  if (!actorUser?.id) return [];
  const findMany = db?.organizationMember?.findMany;
  if (typeof findMany !== "function") {
    return [];
  }

  try {
    const members = await findMany({
      where: { organizationSlug: "default" },
      include: {
        user: {
          select: {
            id: true,
            name: true,
            email: true,
            codename: true,
          },
        },
      },
      orderBy: { createdAt: "asc" },
      take: 50,
    });

    return (members ?? [])
      .filter((m: any) => Boolean(m?.user?.id))
      .map((m: any) => ({
        id: String(m.user.id),
        name: m.user.name ?? null,
        email: m.user.email ?? null,
        codename: m.user.codename ?? null,
        role: String(m.role ?? "VIEWER"),
      }));
  } catch {
    return [];
  }
}

export function evaluateDualApprovalTransition(
  transition: TriageTransitionInput,
  policy: DualApprovalPolicy = {},
): DualApprovalDecision {
  return evaluateTriageTransitionWithSoD(transition, policy);
}

import {
  resolveTriageVoteQuorum,
  type TriageQuorumResolutionResult,
  type TriageQuorumVoteInput,
} from "./quorum-drift-guard";

/**
 * Evaluates weighted multi-reviewer votes on a pending dismissal request,
 * failing safe to PENDING_APPSEC_TIEBREAK whenever conflicting verdicts arise (#3390).
 */
export function resolveFindingTriageVoteQuorum(
  votes: readonly TriageQuorumVoteInput[],
  options: { requiredWeight?: number; severity?: string } = {},
): TriageQuorumResolutionResult {
  return resolveTriageVoteQuorum(votes, options);
}
