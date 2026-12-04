"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import { assertCan } from "@/lib/auth/permissions";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import {
  getInstallationTokenBudgetStatus,
  getUtcMonthWindow,
  normalizeInstallationId,
  parseBudgetExhaustedAction,
  parseMonthlyTokenBudget,
  type BudgetExhaustedAction,
  type InstallationTokenBudgetStatus,
} from "@/lib/limits/token-budget";

export interface AdminTokenBudgetOverview {
  monthKey: string;
  resetsAt: string;
  installations: InstallationTokenBudgetStatus[];
}

async function requireAdminSession() {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId || !session.user.roles?.includes("ADMIN")) {
    throw new Error("Unauthorized: Admin role required to manage token budgets");
  }
  assertCan(session.user, null, "settings:edit");
  return session;
}

/**
 * Fetches current-month token consumption and budget status for all configured installations.
 */
export async function getAdminTokenBudgetOverview(): Promise<AdminTokenBudgetOverview> {
  await requireAdminSession();
  const window = getUtcMonthWindow(new Date());

  const ids = new Set<string>(["default"]);
  try {
    const rows = await prisma.installationSettings.findMany({
      select: { installationId: true },
      orderBy: { installationId: "asc" },
    });
    for (const row of rows) {
      if (row.installationId) ids.add(row.installationId);
    }
  } catch {
    // Fallback cleanly to default installation if listing is unavailable
  }

  const installations = await Promise.all(
    Array.from(ids).map((id) => getInstallationTokenBudgetStatus(id)),
  );

  return {
    monthKey: window.monthKey,
    resetsAt: window.resetsAt,
    installations,
  };
}

/**
 * Updates monthly LLM token budget & exhausted fallback policy for an installation
 * and records the limit change in the audit log.
 */
export async function updateInstallationTokenBudget(input: {
  installationId?: string;
  monthlyTokenBudget: number | string | null;
  budgetExhaustedAction: BudgetExhaustedAction;
}): Promise<{ ok: boolean; status?: InstallationTokenBudgetStatus; error?: string }> {
  const session = await requireAdminSession();
  const userId = session.user!.id!;
  const installationId = normalizeInstallationId(input.installationId);

  let parsedBudget: number | null;
  try {
    parsedBudget = parseMonthlyTokenBudget(input.monthlyTokenBudget);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Invalid monthly token budget.",
    };
  }

  const action = parseBudgetExhaustedAction(input.budgetExhaustedAction);

  const previous = await prisma.installationSettings.findUnique({
    where: { installationId },
  });

  const budgetIncreasedOrCleared =
    previous !== null &&
    (parsedBudget === null ||
      (previous.monthlyTokenBudget !== null && parsedBudget > previous.monthlyTokenBudget));

  await prisma.installationSettings.upsert({
    where: { installationId },
    update: {
      monthlyTokenBudget: parsedBudget,
      budgetExhaustedAction: action,
      ...(budgetIncreasedOrCleared ? { budgetAlert80Month: null, budgetAlert100Month: null } : {}),
      updatedBy: userId,
    },
    create: {
      installationId,
      monthlyTokenBudget: parsedBudget,
      budgetExhaustedAction: action,
      updatedBy: userId,
    },
  });

  try {
    await prisma.auditLog.create({
      data: sanitizeAuditLogInput({
        userId,
        action: "INSTALLATION_TOKEN_BUDGET_UPDATE",
        resource: `installation:${installationId}`,
        metadata: {
          installationId,
          previous: previous
            ? {
                monthlyTokenBudget: previous.monthlyTokenBudget ?? null,
                budgetExhaustedAction: previous.budgetExhaustedAction ?? "DETERMINISTIC_ONLY",
              }
            : null,
          updated: {
            monthlyTokenBudget: parsedBudget,
            budgetExhaustedAction: action,
          },
        },
      }),
    });
  } catch (err) {
    console.warn("[TokenBudget] Non-blocking audit log failure:", err);
  }

  revalidatePath("/admin");
  revalidatePath("/admin/settings");

  const status = await getInstallationTokenBudgetStatus(installationId);
  return { ok: true, status };
}
