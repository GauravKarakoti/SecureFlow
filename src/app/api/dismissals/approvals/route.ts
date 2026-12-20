/**
 * GET /api/dismissals/approvals
 * List pending or reviewed finding dismissal approval requests (#3004).
 */

import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { can } from "@/lib/auth/permissions";
import { withErrorHandler } from "@/lib/middleware/error-handler";
import {
  canUserApproveDismissal,
  listDismissalApprovalRequests,
} from "@/lib/triage/approval-workflow";

export const dynamic = "force-dynamic";

const ALLOWED_STATES = new Set(["PENDING", "APPROVED", "REJECTED", "ALL"]);

export const GET = withErrorHandler(async (req: NextRequest) => {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "findings:read")) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const rawState = req.nextUrl.searchParams.get("state")?.trim().toUpperCase() ?? "PENDING";
  const state = (ALLOWED_STATES.has(rawState) ? rawState : "PENDING") as
    "PENDING" | "APPROVED" | "REJECTED" | "ALL";

  const { requests, policy } = await listDismissalApprovalRequests(
    { id: session.user.id, ...effectiveUser },
    { state },
  );

  const roleCheck = canUserApproveDismissal(
    { id: session.user.id, ...effectiveUser },
    policy,
    null,
  );

  return NextResponse.json(
    {
      requests,
      policy,
      isDesignatedApprover: roleCheck.allowed,
    },
    { status: 200 },
  );
});
