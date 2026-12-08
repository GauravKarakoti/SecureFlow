import { describe, it, expect, beforeEach, vi } from "vitest";
import {
  MERGED_WITH_CRITICAL_ACTION,
  MERGED_WITH_CRITICAL_DECISION,
  clearAllArchivedPullRequestsForTest,
  clearArchivedPullRequest,
  extractOpenCriticalFindings,
  handlePullRequestClosedEvent,
  isPullRequestArchived,
  isPullRequestArchivedSync,
  markPullRequestArchived,
} from "./pull-request-archive";
import { verifyAuditChain } from "@/lib/audit/verify-chain";

function makeInMemoryDb(opts: { storedPr?: any; triages?: Array<{ findingFingerprint: string }> }) {
  const auditLogs: any[] = [];
  const updateManyCalls: any[] = [];
  const scanArchiveCalls: any[] = [];

  const db = {
    pullRequest: {
      updateMany: vi.fn(async (args: any) => {
        updateManyCalls.push(args);
        return { count: opts.storedPr ? 1 : 0 };
      }),
      findUnique: vi.fn(async () => opts.storedPr ?? null),
    },
    scanResult: {
      updateMany: vi.fn(async (args: any) => {
        scanArchiveCalls.push(args);
        return { count: opts.storedPr?.scans?.length ?? 0 };
      }),
    },
    findingTriage: {
      findMany: vi.fn(async () => opts.triages ?? []),
    },
    auditLog: {
      findFirst: vi.fn(async () => auditLogs[auditLogs.length - 1] ?? null),
      findMany: vi.fn(async () => auditLogs),
      create: vi.fn(async ({ data }: any) => {
        const row = { id: `audit-${auditLogs.length + 1}`, ...data };
        auditLogs.push(row);
        return row;
      }),
    },
    $transaction: vi.fn(async (fn: (tx: any) => Promise<unknown>) => fn(db)),
  };

  return { db, auditLogs, updateManyCalls, scanArchiveCalls };
}

describe("pull-request-archive (#2605)", () => {
  beforeEach(() => {
    clearAllArchivedPullRequestsForTest();
    vi.clearAllMocks();
  });

  it("archives scans, marks PR MERGED, and creates a chained Vault Logs entry with commit SHA when merged with open CRITICAL findings", async () => {
    const { db, auditLogs, updateManyCalls, scanArchiveCalls } = makeInMemoryDb({
      storedPr: {
        id: "pr-db-1",
        prNumber: 42,
        title: "feat: risky auth flow",
        repository: { id: "repo-1", fullName: "acme/api", userId: "owner-1" },
        scans: [
          {
            id: "scan-latest",
            headSha: "headsha111",
            archivedAt: null,
            findings: [
              {
                id: "f-crit-1",
                title: "SQL Injection in login",
                severity: "CRITICAL",
                fileLocation: "src/auth/login.ts",
                lineStart: 48,
                fingerprint: "fp-crit-1",
                suppressionStatus: null,
              },
              {
                id: "f-crit-dismissed",
                title: "Suppressed critical",
                severity: "CRITICAL",
                fileLocation: "src/auth/legacy.ts",
                lineStart: 12,
                fingerprint: "fp-suppressed",
                suppressionStatus: "SUPPRESSED_BY_RULE",
              },
              {
                id: "f-med-1",
                title: "Missing header",
                severity: "MEDIUM",
                fileLocation: "src/middleware.ts",
                lineStart: 8,
                fingerprint: "fp-med-1",
                suppressionStatus: null,
              },
            ],
          },
        ],
      },
    });

    const fixedNow = new Date("2026-12-08T04:00:00.000Z");
    const result = await handlePullRequestClosedEvent({
      pullRequest: {
        id: 9001,
        number: 42,
        title: "feat: risky auth flow",
        state: "closed",
        merged: true,
        merged_at: "2026-12-08T03:59:58Z",
        merge_commit_sha: "mergecommit999",
        head: { sha: "headsha111" },
        merged_by: { login: "alice" },
        user: { login: "bob", avatar_url: "https://avatars.githubusercontent.com/u/2" },
      },
      repository: { full_name: "acme/api" },
      deliveryId: "del-merge-crit",
      correlationId: "corr-1",
      db,
      now: fixedNow,
    });

    expect(result).toEqual({
      prState: "MERGED",
      prUpdatedCount: 1,
      archivedScansCount: 1,
      auditLogCreated: true,
      openCriticalCount: 1,
      commitSha: "mergecommit999",
    });

    expect(updateManyCalls[0]).toEqual(
      expect.objectContaining({
        where: { githubId: BigInt(9001) },
        data: expect.objectContaining({ state: "MERGED" }),
      }),
    );
    expect(scanArchiveCalls[0]).toEqual({
      where: { pullRequestId: "pr-db-1", archivedAt: null },
      data: { archivedAt: fixedNow },
    });

    expect(auditLogs).toHaveLength(1);
    const entry = auditLogs[0];
    expect(entry.userId).toBe("owner-1");
    expect(entry.action).toBe(MERGED_WITH_CRITICAL_ACTION);
    expect(entry.decision).toBe(MERGED_WITH_CRITICAL_DECISION);
    expect(entry.resource).toBe("acme/api#42");
    expect(entry.metadata).toEqual(
      expect.objectContaining({
        pullRequestId: "pr-db-1",
        prNumber: 42,
        commitSha: "mergecommit999",
        mergeCommitSha: "mergecommit999",
        headSha: "headsha111",
        mergedBy: "alice",
        criticalCount: 1,
        findings: [
          {
            id: "f-crit-1",
            title: "SQL Injection in login",
            fileLocation: "src/auth/login.ts",
            lineStart: 48,
            severity: "CRITICAL",
          },
        ],
      }),
    );

    const chainCheck = await verifyAuditChain(db);
    expect(chainCheck.valid).toBe(true);
    expect(isPullRequestArchivedSync("acme/api", 42)).toBe(true);
  });

  it("archives scans when closed WITHOUT merge and never creates a critical-merge audit log", async () => {
    const { db, auditLogs, updateManyCalls, scanArchiveCalls } = makeInMemoryDb({
      storedPr: {
        id: "pr-db-2",
        prNumber: 77,
        title: "feat: abandoned PR",
        repository: { id: "repo-1", fullName: "acme/api", userId: "owner-1" },
        scans: [
          {
            id: "scan-1",
            headSha: "head77",
            archivedAt: null,
            findings: [
              {
                id: "f-crit-abandoned",
                title: "Hardcoded secret",
                severity: "CRITICAL",
                fileLocation: "src/config.ts",
                lineStart: 10,
                fingerprint: "fp-abandoned",
                suppressionStatus: null,
              },
            ],
          },
        ],
      },
    });

    const result = await handlePullRequestClosedEvent({
      pullRequest: {
        id: 9002,
        number: 77,
        title: "feat: abandoned PR",
        state: "closed",
        merged: false,
        merged_at: null,
        head: { sha: "head77" },
      },
      repository: { full_name: "acme/api" },
      db,
    });

    expect(result.prState).toBe("CLOSED");
    expect(result.archivedScansCount).toBe(1);
    expect(result.auditLogCreated).toBe(false);
    expect(updateManyCalls[0].data.state).toBe("CLOSED");
    expect(scanArchiveCalls).toHaveLength(1);
    expect(auditLogs).toHaveLength(0);
    expect(isPullRequestArchivedSync("acme/api", 77)).toBe(true);
  });

  it("archives scans on clean merged PRs (or PRs whose CRITICAL findings were dismissed) without creating critical-merge audit logs", async () => {
    const { db: cleanDb, auditLogs: cleanLogs } = makeInMemoryDb({
      storedPr: {
        id: "pr-db-clean",
        prNumber: 88,
        title: "chore: clean refactor",
        repository: { id: "repo-1", fullName: "acme/api", userId: "owner-1" },
        scans: [
          {
            id: "scan-clean",
            headSha: "clean88",
            archivedAt: null,
            findings: [
              {
                id: "f-low",
                title: "Minor style warning",
                severity: "LOW",
                fileLocation: "src/util.ts",
                lineStart: 3,
                fingerprint: "fp-low",
                suppressionStatus: null,
              },
            ],
          },
        ],
      },
    });

    const cleanRes = await handlePullRequestClosedEvent({
      pullRequest: {
        id: 9003,
        number: 88,
        state: "closed",
        merged: true,
        merge_commit_sha: "merge88",
        head: { sha: "clean88" },
      },
      repository: { full_name: "acme/api" },
      db: cleanDb,
    });

    expect(cleanRes.prState).toBe("MERGED");
    expect(cleanRes.archivedScansCount).toBe(1);
    expect(cleanRes.auditLogCreated).toBe(false);
    expect(cleanRes.openCriticalCount).toBe(0);
    expect(cleanLogs).toHaveLength(0);

    // Dismissed critical via FindingTriage also does not emit MERGED_WITH_CRITICAL_FINDINGS
    const { db: triagedDb, auditLogs: triagedLogs } = makeInMemoryDb({
      storedPr: {
        id: "pr-db-triaged",
        prNumber: 89,
        title: "fix: false positive critical",
        repository: { id: "repo-1", fullName: "acme/api", userId: "owner-1" },
        scans: [
          {
            id: "scan-triaged",
            headSha: "triaged89",
            archivedAt: null,
            findings: [
              {
                id: "f-crit-fp",
                title: "False positive token",
                severity: "CRITICAL",
                fileLocation: "src/test.ts",
                lineStart: 5,
                fingerprint: "fp-triaged-1",
                suppressionStatus: null,
              },
            ],
          },
        ],
      },
      triages: [{ findingFingerprint: "fp-triaged-1" }],
    });

    const triagedRes = await handlePullRequestClosedEvent({
      pullRequest: {
        id: 9004,
        number: 89,
        state: "closed",
        merged: true,
        merge_commit_sha: "merge89",
      },
      repository: { full_name: "acme/api" },
      db: triagedDb,
    });

    expect(triagedRes.auditLogCreated).toBe(false);
    expect(triagedRes.openCriticalCount).toBe(0);
    expect(triagedLogs).toHaveLength(0);
  });

  it("tracks archive state across Redis and DB and clears it cleanly when reopened", async () => {
    const store = new Map<string, string>();
    const mockRedis = {
      get: vi.fn(async (k: string) => store.get(k) ?? null),
      set: vi.fn(async (...args: unknown[]) => {
        const [k, v] = args as [string, string];
        store.set(k, v);
        return "OK";
      }),
      del: vi.fn(async (...args: string[]) => {
        for (const k of args) store.delete(k);
        return 1;
      }),
    };

    await markPullRequestArchived("Acme/App", 15, "MERGED", { redis: mockRedis });
    expect(isPullRequestArchivedSync("acme/app", 15)).toBe(true);

    // Clear in-memory cache via helper and verify Redis restores archived state
    clearAllArchivedPullRequestsForTest();
    expect(isPullRequestArchivedSync("acme/app", 15)).toBe(false);
    expect(
      await isPullRequestArchived({
        repositoryFullName: "acme/app",
        prNumber: 15,
        redis: mockRedis,
      }),
    ).toBe(true);

    await clearArchivedPullRequest("acme/app", 15, { redis: mockRedis });
    expect(
      await isPullRequestArchived({
        repositoryFullName: "acme/app",
        prNumber: 15,
        redis: mockRedis,
      }),
    ).toBe(false);

    // DB state lookup catches closed/merged PRs even on cold cache
    const { db } = makeInMemoryDb({ storedPr: { state: "CLOSED" } });
    expect(
      await isPullRequestArchived({
        repositoryFullName: "acme/cold",
        prNumber: 22,
        githubId: 123,
        db,
      }),
    ).toBe(true);
  });

  it("extractOpenCriticalFindings filters only unsuppressed non-dismissed CRITICAL findings", () => {
    const open = extractOpenCriticalFindings(
      [
        {
          id: "1",
          title: "A",
          severity: "CRITICAL",
          fileLocation: "a.ts",
          suppressionStatus: null,
          fingerprint: "fp-a",
        },
        {
          id: "2",
          title: "B",
          severity: "CRITICAL",
          fileLocation: "b.ts",
          suppressionStatus: "IGNORED",
          fingerprint: "fp-b",
        },
        {
          id: "3",
          title: "C",
          severity: "CRITICAL",
          fileLocation: "c.ts",
          suppressionStatus: null,
          fingerprint: "fp-c",
        },
        {
          id: "4",
          title: "D",
          severity: "HIGH",
          fileLocation: "d.ts",
          suppressionStatus: null,
          fingerprint: "fp-d",
        },
      ],
      new Set(["fp-c"]),
    );

    expect(open).toEqual([
      { id: "1", title: "A", fileLocation: "a.ts", lineStart: null, severity: "CRITICAL" },
    ]);
  });
});
