import { describe, it, expect } from "vitest";
import {
  formatBudgetExhaustedNotice,
  getInstallationTokenBudgetStatus,
  getUtcMonthWindow,
  parseBudgetExhaustedAction,
  parseMonthlyTokenBudget,
  parseWarningThresholdPercent,
  recordInstallationTokenUsage,
} from "./token-budget";

interface UsageRow {
  installationId: string;
  totalTokens: number;
  createdAt: Date;
}

interface NotificationRow {
  userId: string;
  type: string;
  title: string;
  message: string;
  link: string;
}

interface AuditLogRow {
  userId?: string | null;
  actor?: string | null;
  action: string;
  resource: string;
  decision?: string | null;
  metadata?: Record<string, unknown>;
}

function createMockPrisma(initial?: {
  settings?: Record<string, any>;
  usageRows?: UsageRow[];
  adminIds?: string[];
  legacyScanTokenEstimate?: number;
}) {
  const settingsMap = new Map<string, any>(Object.entries(initial?.settings ?? {}));
  const usageRows: UsageRow[] = [...(initial?.usageRows ?? [])];
  const notifications: NotificationRow[] = [];
  const auditLogs: AuditLogRow[] = [];
  const adminIds = initial?.adminIds ?? ["admin-1"];

  const db = {
    installationSettings: {
      findUnique: async ({ where }: { where: { installationId: string } }) =>
        settingsMap.get(where.installationId) ?? null,
      update: async ({ where, data }: { where: { installationId: string }; data: any }) => {
        const cur = settingsMap.get(where.installationId) ?? {
          installationId: where.installationId,
        };
        const next = { ...cur, ...data };
        settingsMap.set(where.installationId, next);
        return next;
      },
    },
    installationTokenUsage: {
      create: async ({ data }: { data: UsageRow }) => {
        usageRows.push(data);
        return data;
      },
      aggregate: async ({
        where,
      }: {
        where: { installationId?: string; createdAt: { gte: Date; lt: Date } };
      }) => {
        let sum = 0;
        for (const r of usageRows) {
          if (
            (!where.installationId || r.installationId === where.installationId) &&
            r.createdAt >= where.createdAt.gte &&
            r.createdAt < where.createdAt.lt
          ) {
            sum += r.totalTokens;
          }
        }
        return { _sum: { totalTokens: sum } };
      },
    },
    storedScanInput: {
      aggregate: async () => ({
        _sum: { tokenEstimate: initial?.legacyScanTokenEstimate ?? 0 },
      }),
    },
    user: {
      findMany: async () => adminIds.map((id) => ({ id })),
    },
    notification: {
      create: async ({ data }: { data: NotificationRow }) => {
        notifications.push(data);
        return data;
      },
    },
    auditLog: {
      create: async ({ data }: { data: AuditLogRow }) => {
        auditLogs.push(data);
        return data;
      },
    },
  };

  return { db, usageRows, notifications, auditLogs, settingsMap };
}

describe("Monthly LLM Token Budget (#2135)", () => {
  it("validates limits and computes UTC calendar month boundaries deterministically", () => {
    expect(parseMonthlyTokenBudget(null)).toBeNull();
    expect(parseMonthlyTokenBudget("")).toBeNull();
    expect(parseMonthlyTokenBudget("500000")).toBe(500_000);
    expect(() => parseMonthlyTokenBudget("-10")).toThrow();
    expect(() => parseMonthlyTokenBudget("0")).toThrow();
    expect(parseBudgetExhaustedAction("PAUSE_SCANS")).toBe("PAUSE_SCANS");
    expect(parseBudgetExhaustedAction("anything_else")).toBe("DETERMINISTIC_ONLY");

    const win = getUtcMonthWindow(new Date("2026-11-30T23:59:59.000Z"));
    expect(win.monthKey).toBe("2026-11");
    expect(win.start.toISOString()).toBe("2026-11-01T00:00:00.000Z");
    expect(win.end.toISOString()).toBe("2026-12-01T00:00:00.000Z");
  });

  it("compares mocked monthly usage records against the installation limit using a fixed clock", async () => {
    const fixedNow = () => new Date("2026-11-18T12:00:00.000Z");
    const { db } = createMockPrisma({
      settings: {
        "inst-42": {
          installationId: "inst-42",
          monthlyTokenBudget: 100_000,
          budgetExhaustedAction: "DETERMINISTIC_ONLY",
        },
      },
      usageRows: [
        // Prior month record must NOT count toward November 2026
        {
          installationId: "inst-42",
          totalTokens: 95_000,
          createdAt: new Date("2026-10-31T23:59:59.000Z"),
        },
        {
          installationId: "inst-42",
          totalTokens: 30_000,
          createdAt: new Date("2026-11-02T09:00:00.000Z"),
        },
        {
          installationId: "inst-42",
          totalTokens: 25_000,
          createdAt: new Date("2026-11-15T14:30:00.000Z"),
        },
      ],
    });

    const status = await getInstallationTokenBudgetStatus("inst-42", {
      prismaClient: db,
      now: fixedNow,
    });

    expect(status.monthKey).toBe("2026-11");
    expect(status.budget).toBe(100_000);
    expect(status.usedTokens).toBe(55_000);
    expect(status.remainingTokens).toBe(45_000);
    expect(status.percentUsed).toBe(55);
    expect(status.warningThresholdReached).toBe(false);
    expect(status.exhausted).toBe(false);
  });

  it("dispatches notifications and audit logs at 80% and 100% without duplicates in the same month", async () => {
    let clock = new Date("2026-11-10T10:00:00.000Z");
    const fixedNow = () => clock;
    const { db, notifications, auditLogs } = createMockPrisma({
      settings: {
        "inst-1": {
          installationId: "inst-1",
          monthlyTokenBudget: 10_000,
          budgetExhaustedAction: "DETERMINISTIC_ONLY",
          budgetAlert80Month: null,
          budgetAlert100Month: null,
        },
      },
      adminIds: ["admin-a", "admin-b"],
    });

    // 7,500 tokens (75%) -> below 80%, no notification or audit log
    const under = await recordInstallationTokenUsage(
      { installationId: "inst-1", totalTokens: 7_500 },
      { prismaClient: db, now: fixedNow },
    );
    expect(under.notificationsSent).toEqual([]);
    expect(under.auditLogsWritten).toEqual([]);
    expect(notifications).toHaveLength(0);
    expect(auditLogs).toHaveLength(0);

    // +500 -> 8,000 tokens (80%) -> sends 80% warning to both admins + writes audit log
    const warn = await recordInstallationTokenUsage(
      { installationId: "inst-1", totalTokens: 500 },
      { prismaClient: db, now: fixedNow },
    );
    expect(warn.status.warningThresholdReached).toBe(true);
    expect(warn.status.exhausted).toBe(false);
    expect(warn.notificationsSent).toEqual(["80_PERCENT"]);
    expect(warn.auditLogsWritten).toEqual(["80_PERCENT"]);
    expect(notifications).toHaveLength(2);
    expect(notifications[0].type).toBe("TOKEN_BUDGET_WARNING");
    expect(auditLogs).toHaveLength(1);
    expect(auditLogs[0]).toMatchObject({
      action: "TOKEN_BUDGET_WARNING",
      decision: "WARNING",
      resource: "installation:inst-1",
      metadata: expect.objectContaining({
        percentUsed: 80,
        thresholdPercent: 80,
      }),
    });

    // +1,000 -> 9,000 tokens (90%) -> already notified at 80% this month
    const stillWarn = await recordInstallationTokenUsage(
      { installationId: "inst-1", totalTokens: 1_000 },
      { prismaClient: db, now: fixedNow },
    );
    expect(stillWarn.notificationsSent).toEqual([]);
    expect(stillWarn.auditLogsWritten).toEqual([]);
    expect(notifications).toHaveLength(2);
    expect(auditLogs).toHaveLength(1);

    // +1,500 -> 10,500 tokens (105%) -> sends 100% exhausted notification + audit log once
    const exhausted = await recordInstallationTokenUsage(
      { installationId: "inst-1", totalTokens: 1_500 },
      { prismaClient: db, now: fixedNow },
    );
    expect(exhausted.status.exhausted).toBe(true);
    expect(exhausted.notificationsSent).toEqual(["100_PERCENT"]);
    expect(exhausted.auditLogsWritten).toEqual(["100_PERCENT"]);
    expect(notifications).toHaveLength(4);
    expect(notifications[2].type).toBe("TOKEN_BUDGET_EXHAUSTED");
    expect(auditLogs).toHaveLength(2);
    expect(auditLogs[1]).toMatchObject({
      action: "TOKEN_BUDGET_EXHAUSTED",
      decision: "DEGRADED_DETERMINISTIC_ONLY",
      resource: "installation:inst-1",
    });

    // Next month rollover: 2026-12-01T00:00:00Z resets usage back to 0 and clears exhausted state
    clock = new Date("2026-12-01T00:00:00.000Z");
    const resetStatus = await getInstallationTokenBudgetStatus("inst-1", {
      prismaClient: db,
      now: fixedNow,
    });
    expect(resetStatus.monthKey).toBe("2026-12");
    expect(resetStatus.usedTokens).toBe(0);
    expect(resetStatus.remainingTokens).toBe(10_000);
    expect(resetStatus.exhausted).toBe(false);
    expect(resetStatus.alert80SentThisMonth).toBe(false);
    expect(resetStatus.alert100SentThisMonth).toBe(false);

    // Recording 8,000 tokens in December triggers 80% warning & audit entry again for the new month
    const decWarn = await recordInstallationTokenUsage(
      { installationId: "inst-1", totalTokens: 8_000 },
      { prismaClient: db, now: fixedNow },
    );
    expect(decWarn.notificationsSent).toEqual(["80_PERCENT"]);
    expect(decWarn.auditLogsWritten).toEqual(["80_PERCENT"]);
    expect(notifications).toHaveLength(6);
    expect(auditLogs).toHaveLength(3);
  });

  it("defaults to unlimited, supports global aggregate and configurable warning thresholds (#3203)", async () => {
    const fixedNow = () => new Date("2026-11-15T12:00:00.000Z");
    const { db } = createMockPrisma({
      usageRows: [
        {
          installationId: "inst-a",
          totalTokens: 12_000,
          createdAt: new Date("2026-11-05T10:00:00.000Z"),
        },
        {
          installationId: "inst-b",
          totalTokens: 8_000,
          createdAt: new Date("2026-11-06T10:00:00.000Z"),
        },
      ],
    });

    // Unset installation and global env defaults to unlimited
    const unlimited = await getInstallationTokenBudgetStatus("inst-a", {
      prismaClient: db,
      now: fixedNow,
      env: {},
    });
    expect(unlimited.budget).toBeNull();
    expect(unlimited.budgetScope).toBe("unlimited");
    expect(unlimited.usedTokens).toBe(12_000);
    expect(unlimited.exhausted).toBe(false);

    // Custom warning threshold (75%) + global aggregate cap across all installations (20,000)
    expect(parseWarningThresholdPercent(undefined, { TOKEN_BUDGET_WARNING_PERCENT: "75" })).toBe(
      75,
    );
    const globalExhausted = await getInstallationTokenBudgetStatus("inst-a", {
      prismaClient: db,
      now: fixedNow,
      env: {
        GLOBAL_MONTHLY_TOKEN_BUDGET: "20000",
        TOKEN_BUDGET_WARNING_PERCENT: "75",
      },
    });
    expect(globalExhausted.budget).toBe(20_000);
    expect(globalExhausted.budgetScope).toBe("global");
    expect(globalExhausted.globalUsedTokens).toBe(20_000);
    expect(globalExhausted.warningThresholdPercent).toBe(75);
    expect(globalExhausted.warningThresholdReached).toBe(true);
    expect(globalExhausted.exhausted).toBe(true);
  });

  it("falls back to StoredScanInput.tokenEstimate when installationTokenUsage is empty on default installation", async () => {
    const fixedNow = () => new Date("2026-11-20T08:00:00.000Z");
    const { db } = createMockPrisma({
      settings: {
        default: {
          installationId: "default",
          monthlyTokenBudget: 50_000,
          budgetExhaustedAction: "PAUSE_SCANS",
        },
      },
      legacyScanTokenEstimate: 42_000,
    });

    const status = await getInstallationTokenBudgetStatus("default", {
      prismaClient: db,
      now: fixedNow,
    });
    expect(status.usedTokens).toBe(42_000);
    expect(status.percentUsed).toBe(84);
    expect(status.warningThresholdReached).toBe(true);
    expect(status.exhaustedAction).toBe("PAUSE_SCANS");
  });

  it("formats clear PR notices for deterministic-only and pause-scans behaviors", () => {
    const detNotice = formatBudgetExhaustedNotice({
      mode: "DETERMINISTIC_ONLY",
      usedTokens: 500_000,
      budget: 500_000,
      resetsAt: "2026-12-01T00:00:00.000Z",
    });
    expect(detNotice).toContain("Deterministic Rules Only");
    expect(detNotice).toContain("500,000 / 500,000");
    expect(detNotice).toContain("2026-12-01 UTC");

    const pauseNotice = formatBudgetExhaustedNotice({
      mode: "PAUSE_SCANS",
      usedTokens: 510_000,
      budget: 500_000,
      resetsAt: "2026-12-01T00:00:00.000Z",
    });
    expect(pauseNotice).toContain("Scans Paused");
    expect(pauseNotice).toContain("510,000 / 500,000");
    expect(pauseNotice).toContain("2026-12-01 UTC");
  });
});
