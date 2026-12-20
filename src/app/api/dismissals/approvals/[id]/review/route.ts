/**
 * POST /api/dismissals/approvals/[id]/review
 * Approve or reject a pending dismissal request with an optional comment (#3004).
 */

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { withErrorHandler } from "@/lib/middleware/error-handler";
import { validateRequest } from "@/lib/middleware/validate";
import { idParamsSchema } from "@/lib/validation/schemas";
import { reviewDismissalApprovalRequest } from "@/lib/triage/approval-workflow";

export const dynamic = "force-dynamic";

const reviewBodySchema = z
  .object({
    decision: z.enum(["APPROVE", "REJECT"]),
    comment: z.string().max(2000).nullable().optional(),
  })
  .strict();

export const POST = withErrorHandler(
  async (req: NextRequest, context: { params: Promise<{ id: string }> }) => {
    const session = await auth();
    if (!session?.user?.id) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }

    const validation = await validateRequest(
      req,
      { params: idParamsSchema, body: reviewBodySchema },
      context,
    );
    if (!validation.ok) {
      return validation.response;
    }

    const effectiveUser = await resolveUserWithOrgRole(session.user);
    const result = await reviewDismissalApprovalRequest(
      { id: session.user.id, ...effectiveUser },
      {
        requestId: validation.data.params.id,
        decision: validation.data.body.decision,
        comment: validation.data.body.comment ?? null,
      },
    );

    if (!result.ok) {
      return NextResponse.json({ error: result.error }, { status: result.status ?? 400 });
    }

    return NextResponse.json({ ok: true, request: result.request }, { status: 200 });
  },
);
