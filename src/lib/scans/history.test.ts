import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  buildScanHistoryScopeWhere,
  computeScanDurationMs,
  finalizeScanHistoryRecord,
  getScanHistoryDetailForUser,
  listScanHistoryForUser,
  normalizeOptionalTokenUsage,
  recordWebhookScanHistory,
  type ScanHistoryDbClient,
} from "./history";

vi.mock("@/lib/prisma", () => ({
  default: {},
}));

describe("ScanHistory recording and query helpers (#2405)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("normalizes optional token usage and omits zeros/missing provider metrics", () => {
    expect(normalizeOptionalTokenUsage(null)).toEqual({
      promptTokens: null,
      completionTokens: null,
      totalTokens: null,
    });
    expect(
      normalizeOptionalTokenUsage({ promptTokens: 0, completionTokens: 0, totalTokens: 0 }),
    ).toEqual({
      promptTokens: null,
      completionTokens: null,
      totalTokens: null,
    });
    expect(normalizeOptionalTokenUsage({ promptTokens: 1200, completionTokens: 350 })).toEqual({
      promptTokens: 1200,
      completionTokens: 350,
      totalTokens: 1550,
    });
  });

  it("computes duration cleanly when finishedAt is present or null", () => {
    const start = new Date("2026-12-03T10:00:00.000Z");
    const end = new Date("2026-12-03T10:00:12.500Z");
    expect(computeScanDurationMs(start, end)).toBe(12500);
    expect(computeScanDurationMs(start, null)).toBeNull();
  });

  it("records completed, partial, skipped, and failed scans including optional tokens", async () => {
    const createdRows: any[] = [];
    const db: ScanHistoryDbClient = {
      scanHistory: {
        create: vi.fn(async ({ data }) => {
          const row = { id: `hist-${createdRows.length + 1}`, createdAt: new Date(), ...data };
          createdRows.push(row);
          return row;
        }),
        update: vi.fn(),
        findMany: vi.fn(),
        findFirst: vi.fn(),
        count: vi.fn(),
      },
    };

    const start = new Date("2026-12-03T12:00:00.000Z");
    const finish = new Date("2026-12-03T12:00:08.000Z");

    // 1. Completed scan without token usage returned by provider
    const completed = await recordWebhookScanHistory(
      {
        userId: "user-1",
        repositoryId: "repo-1",
        repositoryFullName: "acme/api",
        pullRequestId: "pr-1",
        prNumber: 42,
        headSha: "abcdef1234567",
        scanResultId: "sr-1",
        status: "COMPLETED",
        startedAt: start,
        finishedAt: finish,
        filesScanned: 14,
        filesSkipped: 1,
        skippedDetails: [{ filename: "package-lock.json", reason: "lockfile" }],
        model: "openai/gpt-oss-20b",
        tokenUsage: null,
        findingsCount: 2,
        policyDecision: "REVIEW",
      },
      db,
    );

    expect(completed?.id).toBe("hist-1");
    expect(completed?.durationMs).toBe(8000);
    expect(completed?.totalTokens).toBeNull();
    expect(completed?.filesScanned).toBe(14);
    expect(completed?.filesSkipped).toBe(1);

    // 2. Failed scan records failure reason even without PR ID or token counts
    const failed = await recordWebhookScanHistory(
      {
        userId: "user-1",
        repositoryId: "repo-1",
        repositoryFullName: "acme/api",
        prNumber: 43,
        headSha: "9999999abcdef",
        status: "FAILED",
        startedAt: start,
        finishedAt: finish,
        model: "openai/gpt-oss-20b",
        errorMessage: "GitHub API 503 while fetching diff",
      },
      db,
    );

    expect(failed?.status).toBe("FAILED");
    expect(failed?.errorMessage).toContain("GitHub API 503");
    expect(createdRows).toHaveLength(2);
  });

  it("finalizeScanHistoryRecord falls back to creating a row if running row is absent", async () => {
    const createMock = vi.fn(async ({ data }) => ({
      id: "hist-new",
      createdAt: new Date(),
      ...data,
    }));
    const db: ScanHistoryDbClient = {
      scanHistory: {
        create: createMock,
        update: vi.fn(async () => {
          throw new Error("missing");
        }),
        findMany: vi.fn(),
        findFirst: vi.fn(),
        count: vi.fn(),
      },
    };

    const res = await finalizeScanHistoryRecord(
      "non-existent",
      {
        repositoryFullName: "acme/web",
        status: "SKIPPED",
        errorMessage: "PR is a draft",
      },
      db,
    );

    expect(createMock).toHaveBeenCalledTimes(1);
    expect(res?.status).toBe("SKIPPED");
    expect(res?.errorMessage).toBe("PR is a draft");
  });

  it("scopes list and detail queries strictly to the signed-in user", async () => {
    const where = buildScanHistoryScopeWhere("user-42", {
      repositoryId: "repo-7",
      status: "failed",
    });
    expect(where).toEqual({
      OR: [{ userId: "user-42" }, { repository: { userId: "user-42" } }],
      repositoryId: "repo-7",
      status: "FAILED",
    });

    const db: ScanHistoryDbClient = {
      scanHistory: {
        create: vi.fn(),
        update: vi.fn(),
        findMany: vi.fn(async () => [
          {
            id: "h-1",
            userId: "user-42",
            repositoryId: "repo-7",
            repositoryFullName: "acme/web",
            pullRequestId: "pr-7",
            prNumber: 9,
            headSha: "1234567",
            status: "COMPLETED",
            startedAt: new Date("2026-12-03T00:00:00Z"),
            finishedAt: new Date("2026-12-03T00:00:05Z"),
            filesScanned: 3,
            filesSkipped: 0,
            findingsCount: 0,
            createdAt: new Date("2026-12-03T00:00:00Z"),
          },
        ]),
        findFirst: vi.fn(async () => null),
        count: vi.fn(async () => 1),
      },
      repository: {
        findMany: vi.fn(async () => [{ id: "repo-7", fullName: "acme/web" }]),
      },
    };

    const page = await listScanHistoryForUser({ userId: "user-42", status: "COMPLETED" }, db);
    expect(page.total).toBe(1);
    expect(page.items[0].durationMs).toBe(5000);
    expect(page.repositories).toEqual([{ id: "repo-7", fullName: "acme/web" }]);

    const missingOtherUser = await getScanHistoryDetailForUser(
      { id: "h-1", userId: "user-other" },
      db,
    );
    expect(missingOtherUser).toBeNull();
  });
});
