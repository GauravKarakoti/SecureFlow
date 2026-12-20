/**
 * GET / PUT /api/settings/dismissal-policy
 * Manage the optional multi-party dismissal approval policy (#3004).
 */

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { can } from "@/lib/auth/permissions";
import { withErrorHandler } from "@/lib/middleware/error-handler";
import { validateRequest } from "@/lib/middleware/validate";
import {
  APPROVAL_SEVERITY_OPTIONS,
  APPROVER_ROLE_OPTIONS,
  getDismissalApprovalPolicy,
  listEligibleApproverCandidates,
  updateDismissalApprovalPolicy,
} from "@/lib/triage/approval-workflow";

export const dynamic = "force-dynamic";

const updateDismissalPolicyBodySchema = z
  .object({
    enabled: z.boolean().optional(),
    requiredSeverities: z.array(z.enum(APPROVAL_SEVERITY_OPTIONS)).optional(),
    approverRoles: z.array(z.enum(APPROVER_ROLE_OPTIONS)).optional(),
    approverUserIds: z.array(z.string().trim().min(1).max(128)).max(100).optional(),
  })
  .strict();

export const GET = withErrorHandler(async () => {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "findings:read")) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const [policy, candidates] = await Promise.all([
    getDismissalApprovalPolicy(),
    listEligibleApproverCandidates({ id: session.user.id, ...effectiveUser }),
  ]);

  return NextResponse.json({ policy, candidates }, { status: 200 });
});

export const PUT = withErrorHandler(async (req: NextRequest) => {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "settings:edit")) {
    return NextResponse.json(
      { error: "Forbidden: admin permissions are required to update dismissal approval policy" },
      { status: 403 },
    );
  }

  const validation = await validateRequest(req, { body: updateDismissalPolicyBodySchema });
  if (!validation.ok) {
    return validation.response;
  }

  const result = await updateDismissalApprovalPolicy(
    { id: session.user.id, ...effectiveUser },
    validation.data.body,
  );

  if (!result.ok) {
    return NextResponse.json({ error: result.error }, { status: result.status ?? 400 });
  }

  return NextResponse.json({ policy: result.policy }, { status: 200 });
});
