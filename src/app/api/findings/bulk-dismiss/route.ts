/**
 * POST /api/findings/bulk-dismiss - Bulk triage/dismiss findings (supports Idempotency-Key #2138).
 */

import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { withErrorHandler } from "@/lib/middleware/error-handler";
import {
  setFindingStatuses,
  type FindingTriageTarget,
  type TriageStatus,
} from "@/lib/actions/triage";
import { withIdempotencyResponse } from "@/lib/idempotency/idempotency-store";
import { evaluateBulkDismissalBlastRadius } from "@/lib/suppression-rules/scope-guard";

export const dynamic = "force-dynamic";

interface BulkDismissRequestBody {
  items: FindingTriageTarget[];
  status?: TriageStatus;
  reason?: string | null;
  note?: string | null;
  expiresAt?: string | null;
}

export const POST = withErrorHandler(async (req: NextRequest) => {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
  }

  let body: BulkDismissRequestBody;
  try {
    body = (await req.json()) as BulkDismissRequestBody;
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }

  const status: TriageStatus = body.status ?? "DISMISSED";
  const scopeCheck = evaluateBulkDismissalBlastRadius({
    itemCount: Array.isArray(body.items) ? body.items.length : 0,
    status,
    reason: body.reason,
    expiresAt: body.expiresAt,
  });
  if (!scopeCheck.allowed) {
    return NextResponse.json(
      { ok: false, error: scopeCheck.violations.join("; "), blastRadius: scopeCheck.blastRadius },
      { status: 400 },
    );
  }

  return withIdempotencyResponse(
    req,
    {
      userId,
      scope: "POST:/api/findings/bulk-dismiss",
      body: { ...body, status },
    },
    async () => {
      const result = await setFindingStatuses({
        items: body.items,
        status,
        reason: body.reason,
        note: body.note,
        expiresAt: body.expiresAt,
      });

      if (!result.ok) {
        const errLower = (result.error || "").toLowerCase();
        const statusCode = errLower.includes("permission denied")
          ? 403
          : errLower.includes("not authenticated")
            ? 401
            : errLower.includes("not found")
              ? 404
              : 400;
        return { status: statusCode, body: result };
      }

      const affectedCount = result.updatedCount ?? 0;
      if (affectedCount > 0 && typeof prisma?.auditLog?.create === "function") {
        const repositoryIds = [
          ...new Set((body.items ?? []).map((item) => item.repositoryId).filter(Boolean)),
        ];
        await prisma.auditLog
          .create({
            data: sanitizeAuditLogInput({
              userId,
              action: "BULK_FINDING_TRIAGE",
              resource: `findings:${affectedCount}`,
              decision: status,
              metadata: {
                bulk: true,
                affectedCount,
                skippedCount: result.skippedCount ?? 0,
                status,
                reason: body.reason ?? null,
                repositoryIds,
              },
            }),
          })
          .catch(() => {});
      }

      return { status: 200, body: result };
    },
  );
});
