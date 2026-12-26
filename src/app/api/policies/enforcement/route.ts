import { NextRequest, NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { authenticateUserOrToken } from "@/lib/auth/api-token";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { invalidatePolicyCache } from "@/lib/policies/policy-cache";
import {
  POLICY_ENFORCEMENT_MODE_ACTION,
  resolveEffectiveEnforcementMode,
  setPolicyEnforcementModeSchema,
  type PolicyEnforcementMode,
} from "@/lib/policies/enforcement-mode";

/**
 * POST /api/policies/enforcement (#3201)
 * Switches a policy's enforcement mode (`ENFORCE` | `SHADOW`) in a single
 * action and records the transition in Vault Logs (`AuditLog`).
 */
async function postHandler(req: NextRequest) {
  const authRes = await authenticateUserOrToken(req, { requiredScopes: ["policies:write"] });
  if (!authRes.ok) {
    throw new AppError(authRes.message, authRes.status);
  }

  const effectiveUser = await resolveUserWithOrgRole({
    id: authRes.userId,
    ...(authRes.user ?? {}),
  });
  if (!can(effectiveUser, null, "policies:toggle")) {
    throw new AppError(
      "Permission denied: You do not have permission to change policy enforcement mode.",
      403,
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    throw new AppError("Invalid JSON request body.", 400);
  }

  const parsed = setPolicyEnforcementModeSchema.safeParse(body);
  if (!parsed.success) {
    throw new AppError(
      parsed.error.issues[0]?.message || "Invalid policy enforcement mode request.",
      400,
    );
  }

  const { templateId, enforcementMode: nextMode } = parsed.data;
  const userId = authRes.userId;

  const template = await prisma.policyTemplate.findUnique({
    where: { id: templateId },
    select: {
      id: true,
      name: true,
      description: true,
      severity: true,
      action: true,
      enforcementMode: true,
      rules: true,
      isDefault: true,
      helpUrl: true,
      guidance: true,
    },
  });

  if (!template) {
    throw new AppError("Policy template not found.", 404);
  }

  let previousMode: PolicyEnforcementMode = resolveEffectiveEnforcementMode(
    template.enforcementMode,
  );

  await prisma.$transaction(async (tx: any) => {
    const existingToggle =
      typeof tx.userPolicyToggle?.findUnique === "function"
        ? await tx.userPolicyToggle.findUnique({
            where: {
              userId_policyTemplateId: { userId, policyTemplateId: templateId },
            },
            select: { isActive: true, enforcementMode: true },
          })
        : null;

    previousMode = resolveEffectiveEnforcementMode(
      template.enforcementMode,
      existingToggle?.enforcementMode,
    );

    await tx.userPolicyToggle.upsert({
      where: {
        userId_policyTemplateId: { userId, policyTemplateId: templateId },
      },
      update: { enforcementMode: nextMode as any },
      create: {
        userId,
        policyTemplateId: templateId,
        isActive: Boolean(existingToggle?.isActive ?? template.isDefault),
        enforcementMode: nextMode as any,
      },
    });

    await tx.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: POLICY_ENFORCEMENT_MODE_ACTION,
        resource: `policy:${template.name}`,
        decision: nextMode === "ENFORCE" ? "ENFORCED" : "SHADOW",
        metadata: {
          policyTemplateId: template.id,
          policyName: template.name,
          previousMode,
          newMode: nextMode,
          switchedToEnforce: previousMode === "SHADOW" && nextMode === "ENFORCE",
        },
      }),
    });
  });

  await invalidatePolicyCache(userId);

  return NextResponse.json(
    {
      ok: true,
      templateId,
      enforcementMode: nextMode,
      previousMode,
    },
    { status: 200 },
  );
}

export const POST = withRateLimit(
  withErrorHandler(postHandler) as (req: NextRequest) => Promise<NextResponse>,
  { ...TIERS.STANDARD, keyPrefix: "policies:enforcement" },
);
