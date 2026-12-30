import prisma from "@/lib/prisma";
import { logger } from "@/lib/logger";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import {
  defaultTenantQuotaLedger,
  evaluateTenantQuota,
  type TenantQuotaEvaluation,
} from "./tenant-quota";
import {
  TenantQuotaReservationLedger,
  type CommitReservationResult,
  type ReserveQuotaResult,
} from "./quota-reservation-governor";
import {
  planRiskWeightedTokenAllocation,
  type CandidateDiffFile,
  type TokenAllocationPlan,
} from "./token-allocator";

export type BudgetExhaustedAction = "DETERMINISTIC_ONLY" | "PAUSE_SCANS";

export const DEFAULT_BUDGET_EXHAUSTED_ACTION: BudgetExhaustedAction = "DETERMINISTIC_ONLY";
export const WARNING_THRESHOLD_RATIO = 0.8;
export const DEFAULT_WARNING_THRESHOLD_PERCENT = 80;

export interface UtcMonthWindow {
  monthKey: string;
  start: Date;
  end: Date;
  resetsAt: string;
}

export interface InstallationTokenBudgetStatus {
  installationId: string;
  monthKey: string;
  resetsAt: string;
  budget: number | null;
  usedTokens: number;
  remainingTokens: number | null;
  percentUsed: number;
  warningThresholdReached: boolean;
  warningThresholdPercent?: number;
  exhausted: boolean;
  exhaustedAction: BudgetExhaustedAction;
  alert80SentThisMonth: boolean;
  alert100SentThisMonth: boolean;
  budgetScope?: "installation" | "default" | "global" | "unlimited";
  globalBudget?: number | null;
  globalUsedTokens?: number;
  globalRemainingTokens?: number | null;
  globalPercentUsed?: number;
  globalExhausted?: boolean;
}

export interface TokenBudgetDeps {
  prismaClient?: any;
  now?: () => Date;
  env?: Readonly<Record<string, string | undefined>>;
  warningThresholdPercent?: number;
}

export interface RecordTokenUsageInput {
  installationId?: string | number | null;
  repositoryId?: string | null;
  pullRequestId?: string | null;
  scanResultId?: string | null;
  userId?: string | null;
  promptTokens?: number;
  completionTokens?: number;
  totalTokens?: number;
  source?: string;
}

export interface RecordTokenUsageResult {
  recordedTokens: number;
  status: InstallationTokenBudgetStatus;
  notificationsSent: Array<"80_PERCENT" | "100_PERCENT">;
  auditLogsWritten?: Array<"80_PERCENT" | "100_PERCENT">;
}

export function normalizeInstallationId(id?: string | number | null): string {
  if (id === undefined || id === null) return "default";
  const trimmed = String(id).trim();
  return trimmed.length > 0 ? trimmed : "default";
}

export function parseBudgetExhaustedAction(value: unknown): BudgetExhaustedAction {
  if (typeof value === "string" && value.trim().toUpperCase() === "PAUSE_SCANS") {
    return "PAUSE_SCANS";
  }
  return DEFAULT_BUDGET_EXHAUSTED_ACTION;
}

export function parseMonthlyTokenBudget(value: unknown): number | null {
  if (value === undefined || value === null || value === "") return null;
  const num = typeof value === "number" ? value : Number(String(value).trim());
  if (!Number.isFinite(num) || !Number.isInteger(num) || num <= 0) {
    throw new Error("Monthly token budget must be a positive whole number or empty for unlimited.");
  }
  return num;
}

export function parseWarningThresholdPercent(
  value?: unknown,
  env: Readonly<Record<string, string | undefined>> = process.env,
): number {
  const raw =
    value !== undefined && value !== null && value !== ""
      ? value
      : env.TOKEN_BUDGET_WARNING_PERCENT;
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return DEFAULT_WARNING_THRESHOLD_PERCENT;
  }
  const num = typeof raw === "number" ? raw : Number(String(raw).trim());
  if (!Number.isFinite(num) || !Number.isInteger(num) || num < 1 || num > 99) {
    return DEFAULT_WARNING_THRESHOLD_PERCENT;
  }
  return num;
}

export function resolveGlobalDefaultTokenBudget(
  env: Readonly<Record<string, string | undefined>> = process.env,
): number | null {
  const raw = env.DEFAULT_MONTHLY_TOKEN_BUDGET?.trim();
  if (!raw) return null;
  const num = Number(raw);
  return Number.isInteger(num) && num > 0 ? num : null;
}

export function resolveGlobalAggregateTokenBudget(
  env: Readonly<Record<string, string | undefined>> = process.env,
): number | null {
  const raw = env.GLOBAL_MONTHLY_TOKEN_BUDGET?.trim();
  if (!raw) return null;
  const num = Number(raw);
  return Number.isInteger(num) && num > 0 ? num : null;
}

/**
 * Computes the UTC calendar month boundaries `[start, end)` for a given timestamp.
 * Using a calendar month window guarantees usage counters naturally reset at 00:00 UTC on the 1st.
 */
export function getUtcMonthWindow(now: Date = new Date()): UtcMonthWindow {
  const year = now.getUTCFullYear();
  const month = now.getUTCMonth();
  const start = new Date(Date.UTC(year, month, 1, 0, 0, 0, 0));
  const end = new Date(Date.UTC(year, month + 1, 1, 0, 0, 0, 0));
  const monthKey = `${year}-${String(month + 1).padStart(2, "0")}`;

  return {
    monthKey,
    start,
    end,
    resetsAt: end.toISOString(),
  };
}

async function resolveSettingsRecord(installationId: string, db: any): Promise<any | null> {
  const repo = db?.installationSettings;
  if (!repo || typeof repo.findUnique !== "function") return null;

  const exact = await repo.findUnique({ where: { installationId } });
  if (exact || installationId === "default") {
    return exact ?? null;
  }

  return await repo.findUnique({ where: { installationId: "default" } });
}

async function sumMonthlyUsageTokens(
  installationId: string | null,
  window: UtcMonthWindow,
  db: any,
): Promise<number> {
  let usageSum = 0;

  if (db?.installationTokenUsage) {
    const where: Record<string, unknown> = {
      createdAt: { gte: window.start, lt: window.end },
      ...(installationId ? { installationId } : {}),
    };
    if (typeof db.installationTokenUsage.aggregate === "function") {
      const agg = await db.installationTokenUsage.aggregate({
        where,
        _sum: { totalTokens: true },
      });
      usageSum = Number(agg?._sum?.totalTokens ?? 0) || 0;
    } else if (typeof db.installationTokenUsage.findMany === "function") {
      const rows = await db.installationTokenUsage.findMany({
        where,
      });
      for (const row of rows ?? []) {
        const createdAt = row.createdAt ? new Date(row.createdAt) : null;
        if (createdAt && (createdAt < window.start || createdAt >= window.end)) continue;
        usageSum += Number(row.totalTokens ?? 0) || 0;
      }
    }
  }

  // Fallback to legacy StoredScanInput.tokenEstimate when installationTokenUsage
  // has no entries for the current month on the default installation.
  if (
    usageSum === 0 &&
    (installationId === "default" || installationId === null) &&
    db?.storedScanInput?.aggregate
  ) {
    const legacyAgg = await db.storedScanInput.aggregate({
      where: {
        createdAt: { gte: window.start, lt: window.end },
      },
      _sum: { tokenEstimate: true },
    });
    usageSum = Number(legacyAgg?._sum?.tokenEstimate ?? 0) || 0;
  }

  return Math.max(0, Math.round(usageSum));
}

export async function getInstallationTokenBudgetStatus(
  installationIdInput?: string | number | null,
  deps: TokenBudgetDeps = {},
): Promise<InstallationTokenBudgetStatus> {
  const db = deps.prismaClient ?? prisma;
  const now = (deps.now ?? (() => new Date()))();
  const env = deps.env ?? process.env;
  const installationId = normalizeInstallationId(installationIdInput);
  const window = getUtcMonthWindow(now);
  const warningThresholdPercent = parseWarningThresholdPercent(deps.warningThresholdPercent, env);
  const warningRatio = warningThresholdPercent / 100;

  const settings = await resolveSettingsRecord(installationId, db);
  const dbRawBudget = settings?.monthlyTokenBudget;
  const dbBudget = typeof dbRawBudget === "number" && dbRawBudget > 0 ? dbRawBudget : null;
  const defaultEnvBudget = resolveGlobalDefaultTokenBudget(env);
  const installationBudget = dbBudget ?? defaultEnvBudget;
  const exhaustedAction = parseBudgetExhaustedAction(settings?.budgetExhaustedAction);

  const installationUsedTokens = await sumMonthlyUsageTokens(installationId, window, db);
  const globalBudget = resolveGlobalAggregateTokenBudget(env);
  const globalUsedTokens =
    globalBudget !== null ? await sumMonthlyUsageTokens(null, window, db) : undefined;
  const globalRemainingTokens =
    globalBudget !== null && globalUsedTokens !== undefined
      ? Math.max(0, globalBudget - globalUsedTokens)
      : null;
  const globalPercentUsed =
    globalBudget !== null && globalUsedTokens !== undefined
      ? Math.round((globalUsedTokens / globalBudget) * 1000) / 10
      : undefined;
  const globalWarningReached =
    globalBudget !== null &&
    globalUsedTokens !== undefined &&
    globalUsedTokens >= Math.ceil(globalBudget * warningRatio);
  const globalExhausted =
    globalBudget !== null && globalUsedTokens !== undefined && globalUsedTokens >= globalBudget;

  const useGlobalAsPrimary = installationBudget === null && globalBudget !== null;
  const budget = useGlobalAsPrimary ? globalBudget : installationBudget;
  const usedTokens = useGlobalAsPrimary ? (globalUsedTokens ?? 0) : installationUsedTokens;
  const remainingTokens = budget !== null ? Math.max(0, budget - usedTokens) : null;
  const percentUsed =
    budget !== null && budget > 0 ? Math.round((usedTokens / budget) * 1000) / 10 : 0;

  const installationWarningReached =
    installationBudget !== null &&
    installationUsedTokens >= Math.ceil(installationBudget * warningRatio);
  const installationExhausted =
    installationBudget !== null && installationUsedTokens >= installationBudget;

  const budgetScope: InstallationTokenBudgetStatus["budgetScope"] = useGlobalAsPrimary
    ? "global"
    : dbBudget !== null
      ? settings?.installationId === installationId
        ? "installation"
        : "default"
      : defaultEnvBudget !== null
        ? "default"
        : "unlimited";

  return {
    installationId,
    monthKey: window.monthKey,
    resetsAt: window.resetsAt,
    budget,
    usedTokens,
    remainingTokens,
    percentUsed,
    warningThresholdReached: Boolean(installationWarningReached || globalWarningReached),
    warningThresholdPercent,
    exhausted: Boolean(installationExhausted || globalExhausted),
    exhaustedAction,
    alert80SentThisMonth: settings?.budgetAlert80Month === window.monthKey,
    alert100SentThisMonth: settings?.budgetAlert100Month === window.monthKey,
    budgetScope,
    ...(globalBudget !== null
      ? {
          globalBudget,
          globalUsedTokens,
          globalRemainingTokens,
          globalPercentUsed,
          globalExhausted,
        }
      : {}),
  };
}

async function resolveAdminUserIds(settings: any, db: any): Promise<string[]> {
  const ids = new Set<string>();

  if (db?.user?.findMany) {
    try {
      const admins = await db.user.findMany({
        where: {
          roles: {
            some: {
              role: { name: "ADMIN" },
            },
          },
        },
        select: { id: true },
        take: 25,
      });
      for (const admin of admins ?? []) {
        if (admin?.id) ids.add(String(admin.id));
      }
    } catch {
      // Fall back to updatedBy if role relation query is unavailable in simplified test mocks
    }
  }

  if (ids.size === 0 && settings?.updatedBy) {
    ids.add(String(settings.updatedBy));
  }

  return Array.from(ids);
}

async function dispatchBudgetNotification(
  db: any,
  settings: any,
  level: "80_PERCENT" | "100_PERCENT",
  status: InstallationTokenBudgetStatus,
): Promise<boolean> {
  if (!db?.notification?.create) return false;

  const adminIds = await resolveAdminUserIds(settings, db);
  if (adminIds.length === 0) return false;

  const type = level === "100_PERCENT" ? "TOKEN_BUDGET_EXHAUSTED" : "TOKEN_BUDGET_WARNING";
  const thresholdPercent = status.warningThresholdPercent ?? DEFAULT_WARNING_THRESHOLD_PERCENT;
  const resetDate = status.resetsAt.slice(0, 10);
  const formattedUsed = status.usedTokens.toLocaleString("en-US");
  const formattedBudget = (status.budget ?? 0).toLocaleString("en-US");

  const title =
    level === "100_PERCENT"
      ? `Monthly LLM token budget exhausted (${status.installationId})`
      : `${thresholdPercent}% of monthly LLM token budget reached (${status.installationId})`;

  const behaviorText =
    status.exhaustedAction === "PAUSE_SCANS"
      ? "Automated PR scans are now paused until the monthly reset."
      : "Scans have switched to deterministic rules only until the monthly reset.";

  const message =
    level === "100_PERCENT"
      ? `Installation "${status.installationId}" used ${formattedUsed} of ${formattedBudget} tokens for ${status.monthKey} (${status.percentUsed}%). ${behaviorText} Resets on ${resetDate} UTC.`
      : `Installation "${status.installationId}" has consumed ${formattedUsed} of ${formattedBudget} tokens for ${status.monthKey} (${status.percentUsed}%). Resets on ${resetDate} UTC.`;

  for (const userId of adminIds) {
    await db.notification.create({
      data: {
        userId,
        type,
        title,
        message,
        link: "/admin/settings",
        readAt: null,
      },
    });
  }

  return true;
}

async function recordBudgetAuditLog(
  db: any,
  settings: any,
  explicitUserId: string | null | undefined,
  level: "80_PERCENT" | "100_PERCENT",
  status: InstallationTokenBudgetStatus,
): Promise<boolean> {
  if (!db?.auditLog?.create) return false;

  const adminIds = await resolveAdminUserIds(settings, db);
  const userId = explicitUserId || adminIds[0] || null;
  const thresholdPercent = level === "100_PERCENT" ? 100 : (status.warningThresholdPercent ?? 80);

  await db.auditLog.create({
    data: sanitizeAuditLogInput({
      userId,
      action: level === "100_PERCENT" ? "TOKEN_BUDGET_EXHAUSTED" : "TOKEN_BUDGET_WARNING",
      resource: `installation:${status.installationId}`,
      decision:
        level === "100_PERCENT"
          ? status.exhaustedAction === "PAUSE_SCANS"
            ? "PAUSED"
            : "DEGRADED_DETERMINISTIC_ONLY"
          : "WARNING",
      metadata: {
        actor: "system",
        installationId: status.installationId,
        budgetScope: status.budgetScope ?? "installation",
        monthKey: status.monthKey,
        usedTokens: status.usedTokens,
        budget: status.budget,
        percentUsed: status.percentUsed,
        thresholdPercent,
        exhaustedAction: status.exhaustedAction,
        resetsAt: status.resetsAt,
      },
    }),
  });

  return true;
}

/**
 * Records token consumption for an installation scan, evaluates budget thresholds
 * using the injected clock, and fires warning / exhaustion notifications and audit logs
 * at most once per month.
 */
export async function recordInstallationTokenUsage(
  input: RecordTokenUsageInput,
  deps: TokenBudgetDeps = {},
): Promise<RecordTokenUsageResult> {
  const db = deps.prismaClient ?? prisma;
  const nowFn = deps.now ?? (() => new Date());
  const now = nowFn();
  const installationId = normalizeInstallationId(input.installationId);

  const promptTokens = Math.max(0, Math.round(input.promptTokens ?? 0));
  const completionTokens = Math.max(0, Math.round(input.completionTokens ?? 0));
  const recordedTokens = Math.max(
    0,
    Math.round(input.totalTokens ?? promptTokens + completionTokens),
  );

  if (recordedTokens > 0 && db?.installationTokenUsage?.create) {
    await db.installationTokenUsage.create({
      data: {
        installationId,
        repositoryId: input.repositoryId ?? null,
        pullRequestId: input.pullRequestId ?? null,
        scanResultId: input.scanResultId ?? null,
        promptTokens,
        completionTokens,
        totalTokens: recordedTokens,
        source: input.source ?? "scan",
        createdAt: now,
      },
    });
  }

  const status = await getInstallationTokenBudgetStatus(installationId, deps);
  const notificationsSent: Array<"80_PERCENT" | "100_PERCENT"> = [];
  const auditLogsWritten: Array<"80_PERCENT" | "100_PERCENT"> = [];

  if (status.budget !== null) {
    const settings = await resolveSettingsRecord(installationId, db);
    const settingsKey = settings?.installationId ?? installationId;

    if (status.warningThresholdReached && !status.alert80SentThisMonth && !status.exhausted) {
      try {
        const sent = await dispatchBudgetNotification(db, settings, "80_PERCENT", status);
        if (sent) notificationsSent.push("80_PERCENT");
        const audited = await recordBudgetAuditLog(
          db,
          settings,
          input.userId,
          "80_PERCENT",
          status,
        );
        if (audited) auditLogsWritten.push("80_PERCENT");
        if (db?.installationSettings?.update && settings) {
          await db.installationSettings.update({
            where: { installationId: settingsKey },
            data: {
              budgetAlert80Month: status.monthKey,
            },
          });
          status.alert80SentThisMonth = true;
        }
      } catch (err) {
        logger.warn("[TokenBudget] Failed to record warning threshold budget alert", {
          installationId,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    } else if (status.exhausted && !status.alert100SentThisMonth) {
      try {
        if (!status.alert80SentThisMonth) {
          const warnAudited = await recordBudgetAuditLog(
            db,
            settings,
            input.userId,
            "80_PERCENT",
            status,
          );
          if (warnAudited) auditLogsWritten.push("80_PERCENT");
        }
        const sent = await dispatchBudgetNotification(db, settings, "100_PERCENT", status);
        if (sent) notificationsSent.push("100_PERCENT");
        const audited = await recordBudgetAuditLog(
          db,
          settings,
          input.userId,
          "100_PERCENT",
          status,
        );
        if (audited) auditLogsWritten.push("100_PERCENT");
        if (db?.installationSettings?.update && settings) {
          await db.installationSettings.update({
            where: { installationId: settingsKey },
            data: {
              budgetAlert80Month: status.monthKey,
              budgetAlert100Month: status.monthKey,
            },
          });
          status.alert80SentThisMonth = true;
          status.alert100SentThisMonth = true;
        }
      } catch (err) {
        logger.warn("[TokenBudget] Failed to record 100% budget alert", {
          installationId,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  return {
    recordedTokens,
    status,
    notificationsSent,
    auditLogsWritten,
  };
}

export function formatBudgetExhaustedNotice(params: {
  mode: BudgetExhaustedAction;
  usedTokens: number;
  budget: number;
  resetsAt: string;
}): string {
  const used = params.usedTokens.toLocaleString("en-US");
  const limit = params.budget.toLocaleString("en-US");
  const resetDate = params.resetsAt.slice(0, 10);

  if (params.mode === "PAUSE_SCANS") {
    return (
      `⏸️ **Monthly LLM Token Budget Exhausted — Scans Paused**\n\n` +
      `This installation has reached its monthly token budget (\`${used} / ${limit}\` tokens). ` +
      `Automated scans are paused until the counter resets on **${resetDate} UTC** or an administrator increases the limit.`
    );
  }

  return (
    `⚡ **Monthly LLM Token Budget Exhausted — Deterministic Rules Only**\n\n` +
    `This installation has reached its monthly token budget (\`${used} / ${limit}\` tokens). ` +
    `SecureFlow scanned this pull request using **deterministic security rules only** and skipped AI-powered inference and explanations. ` +
    `Full AI analysis resumes on **${resetDate} UTC** or when an administrator increases the budget.`
  );
}

/**
 * Evaluate installation token quota with optional time-bounded admin override (#2867).
 */
export function evaluateInstallationQuotaWithOverride(input: {
  usedTokens: number;
  budget: number;
  overrideLimit?: number | null;
  overrideExpiresAtMs?: number | null;
  nowMs?: number;
}): TenantQuotaEvaluation {
  return evaluateTenantQuota({
    used: input.usedTokens,
    limit: input.budget,
    softWarningRatio: WARNING_THRESHOLD_RATIO,
    overrideLimit: input.overrideLimit,
    overrideExpiresAtMs: input.overrideExpiresAtMs,
    nowMs: input.nowMs,
  });
}

/**
 * Allocates scan diff tokens across files weighted by path security risk
 * within the tighter of model context limit and remaining tenant quota.
 */
export function allocateScanTokenBudget(input: {
  files: readonly CandidateDiffFile[];
  modelContextLimit: number;
  remainingTenantBudget: number;
  warningRatio?: number;
}): TokenAllocationPlan {
  return planRiskWeightedTokenAllocation(input);
}

/**
 * Reserves the allocated scan token budget against the multi-dimensional tenant
 * reservation ledger prior to starting LLM evaluation (#3374).
 */
export function reserveScanTokenBudget(
  input: {
    installationId: string;
    allocationPlan: TokenAllocationPlan;
    maxConcurrency: number;
    dailyScanLimit: number;
    monthlyTokenLimit: number;
    committedDailyScans?: number;
    committedMonthlyTokens?: number;
    gracePct?: number;
    leaseTtlMs?: number;
    nowMs?: number;
  },
  ledger: TenantQuotaReservationLedger = defaultTenantQuotaLedger,
): ReserveQuotaResult {
  return ledger.reserve({
    tenantId: input.installationId,
    requestedScans: 1,
    estimatedTokens: input.allocationPlan.reservedTokens,
    maxConcurrency: input.maxConcurrency,
    dailyScanLimit: input.dailyScanLimit,
    monthlyTokenLimit: input.monthlyTokenLimit,
    committedDailyScans: input.committedDailyScans,
    committedMonthlyTokens: input.committedMonthlyTokens,
    gracePct: input.gracePct,
    leaseTtlMs: input.leaseTtlMs,
    nowMs: input.nowMs,
  });
}

/**
 * Reconciles actual tokens consumed by a scan back into the quota reservation ledger (#3374).
 */
export function reconcileScanTokenBudget(
  input: {
    reservationId: string;
    actualTokensUsed: number;
    nowMs?: number;
  },
  ledger: TenantQuotaReservationLedger = defaultTenantQuotaLedger,
): CommitReservationResult {
  return ledger.commit(input);
}
