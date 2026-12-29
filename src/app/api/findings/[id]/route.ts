/**
 * GET /api/findings/[id]     — Fetch single finding with full detail
 * PATCH /api/findings/[id]   — Update triage status and/or severity
 * DELETE /api/findings/[id]  — Delete a finding (owner only)
 *
 * All operations scope to the authenticated session user via the relation chain:
 * Finding → ScanResult → PullRequest → Repository → userId.
 * A finding the caller does not own is indistinguishable from one that does
 * not exist (404), preventing IDOR enumeration attacks.
 *
 * Implements Issue #1465.
 */

import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { validateRequest } from "@/lib/middleware/validate";
import { findingsPatchBodySchema, idParamsSchema } from "@/lib/validation/schemas";
import {
  withRateLimit,
  TIERS,
  buildRateLimitHeaders,
  secondsUntilReset,
} from "@/lib/middleware/rate-limit";
import { checkRateLimitDetailed } from "@/lib/redis";
import type { TriageStatus } from "@/lib/triage/statuses";
import type { FindingSeverity } from "@prisma/client";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { decryptFinding } from "@/lib/security/finding-encryption";
import { resolveIncidentAlerts } from "@/lib/integrations/incident-alerts";
import { DEFAULT_CONFIDENCE, normalizeConfidence } from "@/lib/confidence";
import { rotationFieldsForStatus } from "@/lib/findings/secret-rotation";
import { resolveFindingCategories } from "@/lib/owasp";
import { resolveFindingRiskAssessment } from "@/lib/scanner/finding-risk-score";
import {
  cancelPendingDismissalRequests,
  createOrUpdatePendingDismissalRequest,
  getDismissalApprovalPolicy,
  requiresDismissalApproval,
} from "@/lib/triage/approval-workflow";

export const dynamic = "force-dynamic";

/** Fields selected for every GET response. */
const FINDING_SELECT = {
  id: true,
  type: true,
  severity: true,
  cwe: true,
  owaspCategory: true,
  confidence: true,
  confidenceReason: true,
  fileLocation: true,
  lineStart: true,
  lineEnd: true,
  codeSnippet: true,
  explanation: true,
  remediation: true,
  promptInjectionSuspected: true,
  fingerprint: true,
  complianceTags: true,
  encryptionKeyId: true,
  issueUrl: true,
  createdAt: true,
  remediationPatch: {
    select: {
      id: true,
      patchDiff: true,
      status: true,
      createdAt: true,
    },
  },
  scanResult: {
    select: {
      id: true,
      riskScore: true,
      policyDecision: true,
      createdAt: true,
      pullRequest: {
        select: {
          id: true,
          prNumber: true,
          title: true,
          state: true,
          repositoryId: true,
        },
      },
    },
  },
} as const;

/**
 * Resolve the authenticated user's ID, throwing AppError 401 if unauthenticated.
 */
async function requireUserId(): Promise<string> {
  const session = await auth();
  if (!session?.user?.id) {
    throw new AppError("Unauthorized", 401);
  }
  return session.user.id;
}

/**
 * Fetch a finding scoped to the session user.
 * Returns null when not found or not owned — both map to 404.
 */
async function findOwnedFinding(id: string, userId: string) {
  return prisma.finding.findFirst({
    where: {
      id,
      scanResult: {
        pullRequest: {
          repository: { userId },
        },
      },
    },
    select: FINDING_SELECT,
  });
}

// ─── GET ──────────────────────────────────────────────────────────────────────

const getHandler = withErrorHandler(async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const userId = await requireUserId();
  const validation = await validateRequest(req, { params: idParamsSchema }, context);
  if (!validation.ok) {
    return validation.response;
  }
  const { id } = validation.data.params;

  const finding = await findOwnedFinding(id, userId);
  if (!finding) {
    throw new AppError("Finding not found", 404);
  }

  const session = await auth();
  const effectiveUser = await resolveUserWithOrgRole(session?.user);
  if (!can(effectiveUser, null, "findings:delete")) {
    throw new AppError("Forbidden: Your role does not allow deleting findings", 403);
  }

  const decrypted = decryptFinding(finding) as any;
  const { cwe: resolvedCwe, owaspCategory: resolvedOwasp } = resolveFindingCategories({
    cwe: decrypted.cwe,
    owaspCategory: decrypted.owaspCategory,
    type: decrypted.type,
    explanation: decrypted.explanation,
    codeSnippet: decrypted.codeSnippet,
    fileLocation: decrypted.fileLocation,
    complianceTags: decrypted.complianceTags,
  });

  const risk = resolveFindingRiskAssessment({
    type: decrypted.type,
    severity: decrypted.severity,
    fileLocation: decrypted.fileLocation,
    lineStart: decrypted.lineStart,
    codeSnippet: decrypted.codeSnippet,
    explanation: decrypted.explanation,
    complianceTags: decrypted.complianceTags,
    isShadow: (decrypted as { isShadow?: boolean }).isShadow,
  });

  return NextResponse.json(
    {
      ...decrypted,
      cwe: resolvedCwe,
      owaspCategory: resolvedOwasp,
      riskScore: risk.score,
      riskSignals: risk.signals,
      confidence: normalizeConfidence(
        (decrypted as { confidence?: unknown }).confidence,
        DEFAULT_CONFIDENCE,
      ),
      confidenceReason:
        (decrypted as { confidenceReason?: string | null }).confidenceReason ?? null,
    },
    {
      status: 200,
      headers: { "Cache-Control": "private, no-store" },
    },
  );
});

// ─── PATCH ────────────────────────────────────────────────────────────────────

const patchHandler = withErrorHandler(async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const userId = await requireUserId();

  // Per-user rate limit to prevent rapid automated triage bursts
  const userLimit = await checkRateLimitDetailed(
    `rate-limit:findings:patch:user:${userId}`,
    TIERS.STANDARD.limit,
    TIERS.STANDARD.windowSeconds,
    { fallbackStrategy: TIERS.STANDARD.fallbackStrategy },
  );
  if (!userLimit.allowed) {
    return NextResponse.json(
      { error: "Too Many Requests", message: "Rate limit exceeded. Please slow down." },
      {
        status: 429,
        headers: {
          ...buildRateLimitHeaders(userLimit),
          "Retry-After": String(secondsUntilReset(userLimit.resetAt)),
        },
      },
    );
  }

  const validation = await validateRequest(
    req,
    { params: idParamsSchema, body: findingsPatchBodySchema },
    context,
  );
  if (!validation.ok) {
    return validation.response;
  }
  const { id } = validation.data.params;
  const { triageStatus, severity, note } = validation.data.body;

  // Verify ownership before any mutation
  const existing = await prisma.finding.findFirst({
    where: {
      id,
      scanResult: { pullRequest: { repository: { userId } } },
    },
    select: {
      id: true,
      fingerprint: true,
      severity: true,
      scanResult: {
        select: {
          pullRequest: {
            select: {
              repositoryId: true,
              repository: { select: { fullName: true } },
            },
          },
        },
      },
    },
  });
  if (!existing) {
    throw new AppError("Finding not found", 404);
  }

  // Apply severity update directly on the Finding row
  if (severity !== undefined) {
    await prisma.finding.update({
      where: { id },
      data: { severity: severity as FindingSeverity },
      select: { id: true },
    });
  }

  // Apply triage status via the FindingTriage upsert pattern (or send to pending approval if policy requires)
  let pendingApprovalRequestId: string | null = null;
  if (triageStatus !== undefined) {
    const repositoryId = existing.scanResult.pullRequest.repositoryId;
    const repoFullName = existing.scanResult.pullRequest.repository?.fullName;
    const isDismissing = triageStatus === "FALSE_POSITIVE" || triageStatus === "IGNORED";
    const requiredAction = isDismissing ? "findings:dismiss" : "findings:restore";
    const session = await auth();
    const effectiveUser = await resolveUserWithOrgRole(session?.user);
    if (!can(effectiveUser, repositoryId, requiredAction)) {
      throw new AppError("Forbidden: Your role does not allow triaging findings", 403);
    }
    const fingerprint = existing.fingerprint;
    const cleanNote = note?.trim() ? note.trim() : null;
    const effectiveSeverity = String(severity ?? existing.severity ?? "MEDIUM");

    let routedToApproval = false;
    if (isDismissing) {
      const approvalPolicy = await getDismissalApprovalPolicy();
      if (approvalPolicy.enabled && requiresDismissalApproval(approvalPolicy, effectiveSeverity)) {
        const reqRecord = await createOrUpdatePendingDismissalRequest({
          repositoryId,
          repoFullName,
          fingerprint,
          findingId: existing.id,
          findingSeverity: effectiveSeverity,
          requestedStatus: triageStatus as "FALSE_POSITIVE" | "IGNORED",
          dismissalReason: triageStatus === "FALSE_POSITIVE" ? "FALSE_POSITIVE" : null,
          requestNote: cleanNote,
          requestedById: userId,
        });
        pendingApprovalRequestId = reqRecord?.id ?? null;
        routedToApproval = true;
      }
    } else {
      await cancelPendingDismissalRequests({
        repositoryId,
        fingerprint,
        actorUserId: userId,
        nextStatus: triageStatus,
      });
    }

    if (!routedToApproval) {
      await prisma.findingTriage.upsert({
        where: { repositoryId_fingerprint: { repositoryId, fingerprint } },
        update: {
          status: triageStatus as TriageStatus,
          note: cleanNote,
          resolvedById: userId,
          ...rotationFieldsForStatus(triageStatus),
        },
        create: {
          repositoryId,
          fingerprint,
          status: triageStatus as TriageStatus,
          note: cleanNote,
          resolvedById: userId,
        },
      });

      if (
        triageStatus === "RESOLVED" ||
        triageStatus === "FALSE_POSITIVE" ||
        triageStatus === "IGNORED"
      ) {
        await resolveIncidentAlerts({
          userId,
          repositoryId,
          fingerprints: [fingerprint],
          note: `Finding marked ${triageStatus} in SecureFlow.`,
        }).catch(() => {});
      }
    }
  }

  await prisma.auditLog.create({
    data: {
      userId,
      action: "finding.patch",
      resource: `finding:${id}`,
      decision: pendingApprovalRequestId ? "PENDING_APPROVAL" : "ALLOW",
      metadata: {
        triageStatus: pendingApprovalRequestId ? "PENDING_APPROVAL" : triageStatus,
        severity,
        note,
        ...(pendingApprovalRequestId ? { approvalRequestId: pendingApprovalRequestId } : {}),
      },
    },
  });

  const updated = await findOwnedFinding(id, userId);
  return NextResponse.json(
    pendingApprovalRequestId
      ? { ...updated, pendingApproval: true, approvalRequestId: pendingApprovalRequestId }
      : updated,
    { status: 200 },
  );
});

// ─── DELETE ───────────────────────────────────────────────────────────────────

const deleteHandler = withErrorHandler(async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const userId = await requireUserId();

  // Per-user rate limit for deletions
  const userLimit = await checkRateLimitDetailed(
    `rate-limit:findings:delete:user:${userId}`,
    TIERS.ADMIN.limit,
    TIERS.ADMIN.windowSeconds,
    { fallbackStrategy: TIERS.ADMIN.fallbackStrategy, timeoutMs: TIERS.ADMIN.timeoutMs },
  );
  if (!userLimit.allowed) {
    return NextResponse.json(
      { error: "Too Many Requests", message: "Rate limit exceeded." },
      {
        status: 429,
        headers: {
          ...buildRateLimitHeaders(userLimit),
          "Retry-After": String(secondsUntilReset(userLimit.resetAt)),
        },
      },
    );
  }

  const validation = await validateRequest(req, { params: idParamsSchema }, context);
  if (!validation.ok) {
    return validation.response;
  }
  const { id } = validation.data.params;

  const finding = await prisma.finding.findFirst({
    where: {
      id,
      scanResult: { pullRequest: { repository: { userId } } },
    },
    select: { id: true },
  });
  if (!finding) {
    throw new AppError("Finding not found", 404);
  }

  const session = await auth();
  const effectiveUser = await resolveUserWithOrgRole(session?.user);
  if (!can(effectiveUser, null, "findings:delete")) {
    throw new AppError("Forbidden: Your role does not allow deleting findings", 403);
  }

  await prisma.finding.delete({ where: { id } });

  await prisma.auditLog.create({
    data: {
      userId,
      action: "finding.delete",
      resource: `finding:${id}`,
      decision: "ALLOW",
      metadata: { findingId: id },
    },
  });

  return new NextResponse(null, { status: 204 });
});

// ─── Exports ──────────────────────────────────────────────────────────────────

export const GET = withRateLimit(getHandler, {
  ...TIERS.STANDARD,
  keyPrefix: "findings:get",
}) as typeof getHandler;

export const PATCH = withRateLimit(patchHandler, {
  ...TIERS.STANDARD,
  keyPrefix: "findings:patch",
}) as typeof patchHandler;

export const DELETE = withRateLimit(deleteHandler, {
  ...TIERS.ADMIN,
  keyPrefix: "findings:delete",
}) as typeof deleteHandler;
