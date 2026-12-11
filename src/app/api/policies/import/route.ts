import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import prisma from "@/lib/prisma";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import {
  MAX_POLICY_FILE_BYTES,
  parseConflictStrategy,
  validatePolicyImportPayload,
} from "@/lib/policies/export-import";
import { invalidatePolicyCache } from "@/lib/policies/policy-cache";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { withIdempotencyResponse } from "@/lib/idempotency/idempotency-store";

/**
 * POST /api/policies/import
 * Applies the validated policy import set to the database within a transaction.
 */
async function postHandler(req: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    throw new AppError("Unauthorized", 401);
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:edit")) {
    throw new AppError("Forbidden: Insufficient role permissions to import policies", 403);
  }

  const userId = session.user.id;
  const conflictStrategyParam = req.nextUrl?.searchParams?.get("conflictStrategy");
  const conflictStrategy = parseConflictStrategy(conflictStrategyParam);
  if (!conflictStrategy) {
    throw new AppError(
      `Invalid conflictStrategy "${conflictStrategyParam}". Expected overwrite, skip, or rename.`,
      400,
    );
  }

  const text = await req.text();
  if (Buffer.byteLength(text, "utf8") > MAX_POLICY_FILE_BYTES) {
    throw new AppError("Policy file exceeds maximum allowed size (1 MB)", 413);
  }

  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new AppError("Malformed JSON file", 400);
  }

  const validation = validatePolicyImportPayload(body);
  if (!validation.success || !validation.data) {
    throw new AppError(validation.error || "Invalid policy file", 400);
  }

  const incomingPolicies = validation.data.policies;

  return withIdempotencyResponse(
    req,
    {
      userId,
      scope: "POST:/api/policies/import",
      body: { conflictStrategy, payload: body },
    },
    async () => {
      const results = await prisma.$transaction(async (tx: any) => {
        const existingTemplates: Array<{
          id: string;
          name: string;
          description: string;
          severity: string;
          action: string;
          rules: any;
          complianceTags: string[];
          isDefault: boolean;
        }> = await tx.policyTemplate.findMany();
        const existingMap = new Map(existingTemplates.map((t) => [t.name.trim().toLowerCase(), t]));

        let createdCount = 0;
        let updatedCount = 0;
        let skippedCount = 0;

        const recordImportVersion = async (
          templateId: string,
          policyName: string,
          policy: (typeof incomingPolicies)[number],
        ) => {
          if (!tx.policyVersion || typeof tx.policyVersion.create !== "function") return;
          const latestVersion =
            typeof tx.policyVersion.findFirst === "function"
              ? await tx.policyVersion.findFirst({
                  where: { policyTemplateId: templateId },
                  orderBy: { versionNumber: "desc" },
                  select: { versionNumber: true },
                })
              : null;
          const nextVersionNumber = (latestVersion?.versionNumber ?? 0) + 1;
          await tx.policyVersion.create({
            data: {
              policyTemplateId: templateId,
              userId,
              versionNumber: nextVersionNumber,
              name: policyName,
              description: policy.description,
              severity: policy.severity as any,
              action: policy.action ?? "REVIEW REQUIRED",
              rules: (policy.rules as any) ?? [],
              ...(policy.helpUrl !== undefined ? { helpUrl: policy.helpUrl } : {}),
              ...(policy.guidance !== undefined ? { guidance: policy.guidance } : {}),
              isActive: policy.enabled,
              changeType: "IMPORT",
            },
          });
        };

        for (const policy of incomingPolicies) {
          const existing = existingMap.get(policy.name.trim().toLowerCase());

          let templateId: string;
          let targetName = policy.name;

          if (existing) {
            if (conflictStrategy === "skip") {
              skippedCount++;
              continue;
            }
            if (conflictStrategy === "rename") {
              let copyIdx = 1;
              let candidate = `${policy.name} (Imported)`;
              while (existingMap.has(candidate.trim().toLowerCase())) {
                copyIdx += 1;
                candidate = `${policy.name} (Imported #${copyIdx})`;
              }
              targetName = candidate;
              const created = await tx.policyTemplate.create({
                data: {
                  name: targetName,
                  description: policy.description,
                  severity: policy.severity,
                  action: policy.action ?? "REVIEW REQUIRED",
                  rules: (policy.rules as any) ?? [],
                  complianceTags: policy.complianceTags ?? [],
                  isDefault: policy.enabled,
                  helpUrl: policy.helpUrl ?? null,
                  guidance: policy.guidance ?? null,
                },
              });
              existingMap.set(targetName.trim().toLowerCase(), created);
              templateId = created.id;
              createdCount++;
            } else {
              // Update existing template details (overwrite)
              await tx.policyTemplate.update({
                where: { id: existing.id },
                data: {
                  description: policy.description,
                  severity: policy.severity,
                  action: policy.action ?? existing.action,
                  rules: (policy.rules as any) ?? existing.rules,
                  complianceTags: policy.complianceTags ?? existing.complianceTags,
                  ...(policy.helpUrl !== undefined ? { helpUrl: policy.helpUrl } : {}),
                  ...(policy.guidance !== undefined ? { guidance: policy.guidance } : {}),
                },
              });
              templateId = existing.id;
              updatedCount++;
            }
          } else {
            // Create new policy template
            const created = await tx.policyTemplate.create({
              data: {
                name: policy.name,
                description: policy.description,
                severity: policy.severity,
                action: policy.action ?? "REVIEW REQUIRED",
                rules: (policy.rules as any) ?? [],
                complianceTags: policy.complianceTags ?? [],
                isDefault: policy.enabled,
                helpUrl: policy.helpUrl ?? null,
                guidance: policy.guidance ?? null,
              },
            });
            existingMap.set(policy.name.trim().toLowerCase(), created);
            templateId = created.id;
            createdCount++;
          }

          await recordImportVersion(templateId, targetName, policy);

          // Upsert the user's specific policy toggle
          await tx.userPolicyToggle.upsert({
            where: {
              userId_policyTemplateId: {
                userId,
                policyTemplateId: templateId,
              },
            },
            update: { isActive: policy.enabled },
            create: {
              userId,
              policyTemplateId: templateId,
              isActive: policy.enabled,
            },
          });
        }

        // Record audit log entry
        if (tx.auditLog && typeof tx.auditLog.create === "function") {
          await tx.auditLog.create({
            data: sanitizeAuditLogInput({
              userId,
              action: "POLICY_IMPORT",
              resource: `policies:${incomingPolicies.length}`,
              decision: "SUCCESS",
              metadata: {
                totalPolicies: incomingPolicies.length,
                createdCount,
                updatedCount,
                skippedCount,
                conflictStrategy,
              },
            }),
          });
        }

        return {
          createdCount,
          updatedCount,
          skippedCount,
          conflictStrategy,
          total: incomingPolicies.length,
        };
      });

      // Invalidate Redis policy cache for user
      await invalidatePolicyCache(userId);

      return {
        status: 200,
        body: {
          success: true,
          ...results,
        },
      };
    },
  );
}

export const POST = withRateLimit(
  withErrorHandler(postHandler) as (req: NextRequest) => Promise<NextResponse>,
  { ...TIERS.STANDARD, keyPrefix: "policies:import" },
);
