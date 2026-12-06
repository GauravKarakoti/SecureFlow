/**
 * POST /api/findings/bulk-dismiss - Bulk triage/dismiss findings (supports Idempotency-Key #2138).
 */

import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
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

      return { status: 200, body: result };
    },
  );
});
