import { beforeEach, describe, expect, it, vi } from "vitest";
import { autoResolveFixedFindings, normalizeFilePath, syncFindingLifecycle } from "./auto-resolve";

describe("autoResolveFixedFindings (#1869)", () => {
  let mockDb: any;

  beforeEach(() => {
    mockDb = {
      scanResult: {
        findMany: vi.fn(),
      },
      findingTriage: {
        findMany: vi.fn(),
        upsert: vi.fn().mockResolvedValue({}),
      },
      auditLog: {
        create: vi.fn().mockResolvedValue({}),
      },
    };
  });

  describe("normalizeFilePath", () => {
    it("normalizes path with line numbers and backslashes", () => {
      expect(normalizeFilePath("src\\auth\\login.ts:42")).toBe("src/auth/login.ts");
      expect(normalizeFilePath("./components/Button.tsx")).toBe("components/button.tsx");
      expect(normalizeFilePath("terraform/main.tf")).toBe("terraform/main.tf");
    });
  });

  describe("acceptance criteria verification", () => {
    const repositoryId = "repo-1";
    const pullRequestId = "pr-1";
    const headSha = "abc1234def5678";

    it("marks finding that disappears in next successful scan as RESOLVED with commit SHA", async () => {
      mockDb.scanResult.findMany.mockResolvedValue([
        {
          id: "scan-prev",
          createdAt: new Date("2026-11-18T10:00:00Z"),
          findings: [
            {
              fingerprint: "fp-fixed",
              fileLocation: "src/file-1.ts",
              createdAt: new Date("2026-11-18T10:00:00Z"),
            },
            {
              fingerprint: "fp-staying",
              fileLocation: "src/file-2.ts",
              createdAt: new Date("2026-11-18T10:00:00Z"),
            },
          ],
        },
      ]);

      mockDb.findingTriage.findMany.mockResolvedValue([]);

      const result = await autoResolveFixedFindings({
        repositoryId,
        pullRequestId,
        headSha,
        currentFindings: [{ fingerprint: "fp-staying", fileLocation: "src/file-2.ts" }],
        fileChanges: [{ filename: "src/file-1.ts" }, { filename: "src/file-2.ts" }],
        userId: "user-1",
        db: mockDb,
      });

      expect(result.resolvedCount).toBe(1);
      expect(result.resolvedFingerprints).toEqual(["fp-fixed"]);
      expect(mockDb.findingTriage.upsert).toHaveBeenCalledTimes(1);
      expect(mockDb.findingTriage.upsert).toHaveBeenCalledWith({
        where: {
          repositoryId_fingerprint: {
            repositoryId,
            fingerprint: "fp-fixed",
          },
        },
        create: expect.objectContaining({
          status: "RESOLVED",
          resolvedCommitSha: headSha,
          note: "Resolved by commit abc1234",
        }),
        update: expect.objectContaining({
          status: "RESOLVED",
          resolvedCommitSha: headSha,
          note: "Resolved by commit abc1234",
        }),
      });

      expect(mockDb.auditLog.create).toHaveBeenCalledTimes(1);
      expect(mockDb.auditLog.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            action: "FINDING RESOLVED",
            decision: "RESOLVED",
            metadata: expect.objectContaining({
              resolvedCommitSha: headSha,
            }),
          }),
        }),
      );
    });

    it("never resolves findings when scan is failed or partial", async () => {
      const failedResult = await autoResolveFixedFindings({
        repositoryId,
        pullRequestId,
        headSha,
        isFailedScan: true,
        currentFindings: [],
        db: mockDb,
      });

      expect(failedResult.resolvedCount).toBe(0);
      expect(mockDb.scanResult.findMany).not.toHaveBeenCalled();
      expect(mockDb.findingTriage.upsert).not.toHaveBeenCalled();

      const partialResult = await autoResolveFixedFindings({
        repositoryId,
        pullRequestId,
        headSha,
        isPartialScan: true,
        currentFindings: [],
        db: mockDb,
      });

      expect(partialResult.resolvedCount).toBe(0);
      expect(mockDb.scanResult.findMany).not.toHaveBeenCalled();
      expect(mockDb.findingTriage.upsert).not.toHaveBeenCalled();
    });

    it("keeps dismissed findings in dismissed status and does not resolve them", async () => {
      mockDb.scanResult.findMany.mockResolvedValue([
        {
          id: "scan-prev",
          createdAt: new Date("2026-11-18T10:00:00Z"),
          findings: [
            {
              fingerprint: "fp-dismissed",
              fileLocation: "src/file-1.ts",
              createdAt: new Date("2026-11-18T10:00:00Z"),
            },
            {
              fingerprint: "fp-open",
              fileLocation: "src/file-2.ts",
              createdAt: new Date("2026-11-18T10:00:00Z"),
            },
          ],
        },
      ]);

      mockDb.findingTriage.findMany.mockResolvedValue([
        {
          fingerprint: "fp-dismissed",
          status: "DISMISSED",
          dismissalReason: "FALSE_POSITIVE",
        },
      ]);

      const result = await autoResolveFixedFindings({
        repositoryId,
        pullRequestId,
        headSha,
        currentFindings: [],
        fileChanges: [{ filename: "src/file-1.ts" }, { filename: "src/file-2.ts" }],
        db: mockDb,
      });

      expect(result.resolvedCount).toBe(1);
      expect(result.resolvedFingerprints).toEqual(["fp-open"]);
      expect(result.skippedDismissedCount).toBe(1);

      expect(mockDb.findingTriage.upsert).toHaveBeenCalledTimes(1);
      expect(mockDb.findingTriage.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          where: {
            repositoryId_fingerprint: {
              repositoryId,
              fingerprint: "fp-open",
            },
          },
        }),
      );
    });

    it("leaves still-present findings unchanged", async () => {
      mockDb.scanResult.findMany.mockResolvedValue([
        {
          id: "scan-prev",
          createdAt: new Date("2026-11-18T10:00:00Z"),
          findings: [
            {
              fingerprint: "fp-still-here",
              fileLocation: "src/file-1.ts",
              createdAt: new Date("2026-11-18T10:00:00Z"),
            },
          ],
        },
      ]);

      mockDb.findingTriage.findMany.mockResolvedValue([]);

      const result = await autoResolveFixedFindings({
        repositoryId,
        pullRequestId,
        headSha,
        currentFindings: [{ fingerprint: "fp-still-here", fileLocation: "src/file-1.ts" }],
        fileChanges: [{ filename: "src/file-1.ts" }],
        db: mockDb,
      });

      expect(result.resolvedCount).toBe(0);
      expect(result.skippedStillPresentCount).toBe(1);
      expect(mockDb.findingTriage.upsert).not.toHaveBeenCalled();
    });

    it("skips auto-resolution if file was not changed in the current PR diff", async () => {
      mockDb.scanResult.findMany.mockResolvedValue([
        {
          id: "scan-prev",
          createdAt: new Date("2026-11-18T10:00:00Z"),
          findings: [
            {
              fingerprint: "fp-other-file",
              fileLocation: "src/other.ts",
              createdAt: new Date("2026-11-18T10:00:00Z"),
            },
          ],
        },
      ]);

      mockDb.findingTriage.findMany.mockResolvedValue([]);

      const result = await autoResolveFixedFindings({
        repositoryId,
        pullRequestId,
        headSha,
        currentFindings: [],
        fileChanges: [{ filename: "src/touched.ts" }],
        db: mockDb,
      });

      expect(result.resolvedCount).toBe(0);
      expect(mockDb.findingTriage.upsert).not.toHaveBeenCalled();
    });

    it("auto-resolves findings when file is renamed and flaw is removed in new file (#2052)", async () => {
      mockDb.scanResult.findMany.mockResolvedValue([
        {
          id: "scan-prev",
          createdAt: new Date("2026-11-18T10:00:00Z"),
          findings: [
            {
              fingerprint: "fp-in-old-file",
              fileLocation: "src/old-auth.ts",
              createdAt: new Date("2026-11-18T10:00:00Z"),
            },
          ],
        },
      ]);

      mockDb.findingTriage.findMany.mockResolvedValue([]);

      const result = await autoResolveFixedFindings({
        repositoryId,
        pullRequestId,
        headSha,
        currentFindings: [],
        fileChanges: [
          {
            filename: "src/new-auth.ts",
            status: "renamed",
            previous_filename: "src/old-auth.ts",
          },
        ],
        userId: "user-1",
        db: mockDb,
      });

      expect(result.resolvedCount).toBe(1);
      expect(result.renamedResolvedCount).toBe(1);
      expect(result.resolvedFingerprints).toEqual(["fp-in-old-file"]);
      expect(mockDb.findingTriage.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          where: {
            repositoryId_fingerprint: {
              repositoryId,
              fingerprint: "fp-in-old-file",
            },
          },
          create: expect.objectContaining({
            status: "RESOLVED",
            note: expect.stringContaining("Resolved: file renamed to src/new-auth.ts"),
          }),
        }),
      );
    });

    it("auto-resolves findings when file is deleted (#2052)", async () => {
      mockDb.scanResult.findMany.mockResolvedValue([
        {
          id: "scan-prev",
          createdAt: new Date("2026-11-18T10:00:00Z"),
          findings: [
            {
              fingerprint: "fp-in-deleted-file",
              fileLocation: "src/legacy-module.ts",
              createdAt: new Date("2026-11-18T10:00:00Z"),
            },
          ],
        },
      ]);

      mockDb.findingTriage.findMany.mockResolvedValue([]);

      const result = await autoResolveFixedFindings({
        repositoryId,
        pullRequestId,
        headSha,
        currentFindings: [],
        fileChanges: [
          {
            filename: "src/legacy-module.ts",
            status: "removed",
          },
        ],
        userId: "user-1",
        db: mockDb,
      });

      expect(result.resolvedCount).toBe(1);
      expect(result.deletedResolvedCount).toBe(1);
      expect(result.resolvedFingerprints).toEqual(["fp-in-deleted-file"]);
      expect(mockDb.findingTriage.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          where: {
            repositoryId_fingerprint: {
              repositoryId,
              fingerprint: "fp-in-deleted-file",
            },
          },
          create: expect.objectContaining({
            status: "RESOLVED",
            note: expect.stringContaining("Resolved: file deleted by commit"),
          }),
        }),
      );
    });

    it("never auto-resolves findings when isPartialScan is true (#1981)", async () => {
      mockDb.scanResult.findMany.mockResolvedValue([
        {
          id: "scan-prev",
          createdAt: new Date("2026-11-18T10:00:00Z"),
          findings: [
            {
              fingerprint: "fp-fixed",
              fileLocation: "src/file-1.ts",
              createdAt: new Date("2026-11-18T10:00:00Z"),
            },
          ],
        },
      ]);

      mockDb.findingTriage.findMany.mockResolvedValue([]);

      const result = await autoResolveFixedFindings({
        repositoryId,
        pullRequestId,
        headSha,
        currentFindings: [],
        fileChanges: [{ filename: "src/file-1.ts" }],
        isPartialScan: true,
        db: mockDb,
      });

      expect(result.resolvedCount).toBe(0);
      expect(mockDb.findingTriage.upsert).not.toHaveBeenCalled();
    });
  });

  describe("syncFindingLifecycle — persisting, fixed, and reappearing findings (#2555)", () => {
    const repositoryId = "repo-1";
    const pullRequestId = "pr-1";

    it("records first-seen and last-seen commit on a single row across pushes for persisting findings", async () => {
      const store = new Map<string, any>();
      mockDb.findingTriage.findMany.mockImplementation(async ({ where }: any) => {
        const fps: string[] = where?.fingerprint?.in ?? [];
        return fps.map((fp) => store.get(fp)).filter(Boolean);
      });
      mockDb.findingTriage.upsert.mockImplementation(async ({ where, create, update }: any) => {
        const fp = where.repositoryId_fingerprint.fingerprint;
        const existing = store.get(fp);
        const next = existing ? { ...existing, ...update } : { ...create };
        store.set(fp, next);
        return next;
      });

      // Push 1: two occurrences of the same finding fingerprint -> tracked as one lifecycle row
      const firstPush = await syncFindingLifecycle({
        repositoryId,
        pullRequestId,
        headSha: "commit-1111111",
        currentFindings: [
          { fingerprint: "fp-persist", fileLocation: "src/app.ts" },
          { fingerprint: "fp-persist", fileLocation: "src/app.ts" },
        ],
        userId: "user-1",
        db: mockDb,
      });

      expect(firstPush).toMatchObject({
        trackedCount: 1,
        createdCount: 1,
        updatedCount: 0,
        reopenedCount: 0,
      });
      expect(store.get("fp-persist")).toMatchObject({
        status: "OPEN",
        firstSeenCommitSha: "commit-1111111",
        lastSeenCommitSha: "commit-1111111",
      });

      // Push 2: same issue persists -> preserves firstSeenCommitSha and updates lastSeenCommitSha
      const secondPush = await syncFindingLifecycle({
        repositoryId,
        pullRequestId,
        headSha: "commit-2222222",
        currentFindings: [{ fingerprint: "fp-persist", fileLocation: "src/app.ts" }],
        userId: "user-1",
        db: mockDb,
      });

      expect(secondPush).toMatchObject({
        trackedCount: 1,
        createdCount: 0,
        updatedCount: 1,
        reopenedCount: 0,
      });
      expect(store.get("fp-persist")).toMatchObject({
        status: "OPEN",
        firstSeenCommitSha: "commit-1111111",
        lastSeenCommitSha: "commit-2222222",
      });
    });

    it("marks fixed findings as RESOLVED (not deleted) and reopens them if they reappear in a later push", async () => {
      const store = new Map<string, any>();
      mockDb.findingTriage.findMany.mockImplementation(async ({ where }: any) => {
        const fps: string[] = where?.fingerprint?.in ?? [];
        return fps.map((fp) => store.get(fp)).filter(Boolean);
      });
      mockDb.findingTriage.upsert.mockImplementation(async ({ where, create, update }: any) => {
        const fp = where.repositoryId_fingerprint.fingerprint;
        const existing = store.get(fp);
        const next = existing ? { ...existing, ...update } : { ...create };
        store.set(fp, next);
        return next;
      });
      mockDb.scanResult.findMany.mockResolvedValue([
        {
          id: "scan-1",
          createdAt: new Date("2026-12-01T10:00:00Z"),
          findings: [
            {
              fingerprint: "fp-reappear",
              fileLocation: "src/auth.ts",
              createdAt: new Date("2026-12-01T10:00:00Z"),
            },
          ],
        },
      ]);

      // Push 1: initially detected
      await syncFindingLifecycle({
        repositoryId,
        pullRequestId,
        headSha: "commit-aaaaaaa",
        currentFindings: [{ fingerprint: "fp-reappear", fileLocation: "src/auth.ts" }],
        userId: "user-1",
        db: mockDb,
      });

      // Push 2: fixed -> autoResolveFixedFindings marks it RESOLVED (still in store)
      await syncFindingLifecycle({
        repositoryId,
        pullRequestId,
        headSha: "commit-bbbbbbb",
        currentFindings: [],
        userId: "user-1",
        db: mockDb,
      });
      const resolvedRes = await autoResolveFixedFindings({
        repositoryId,
        pullRequestId,
        headSha: "commit-bbbbbbb",
        currentFindings: [],
        fileChanges: [{ filename: "src/auth.ts" }],
        userId: "user-1",
        db: mockDb,
      });

      expect(resolvedRes.resolvedCount).toBe(1);
      expect(store.get("fp-reappear")).toMatchObject({
        status: "RESOLVED",
        resolvedCommitSha: "commit-bbbbbbb",
        firstSeenCommitSha: "commit-aaaaaaa",
        lastSeenCommitSha: "commit-aaaaaaa",
      });

      // Push 3: vulnerable snippet is reintroduced -> reopens the same row
      const reopenRes = await syncFindingLifecycle({
        repositoryId,
        pullRequestId,
        headSha: "commit-ccccccc",
        currentFindings: [{ fingerprint: "fp-reappear", fileLocation: "src/auth.ts" }],
        userId: "user-1",
        repoFullName: "acme/web",
        db: mockDb,
      });

      expect(reopenRes).toMatchObject({
        trackedCount: 1,
        reopenedCount: 1,
        reopenedFingerprints: ["fp-reappear"],
      });
      expect(store.get("fp-reappear")).toMatchObject({
        status: "OPEN",
        resolvedCommitSha: null,
        resolvedAt: null,
        firstSeenCommitSha: "commit-aaaaaaa",
        lastSeenCommitSha: "commit-ccccccc",
      });
      expect(mockDb.auditLog.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            action: "FINDING REOPENED",
            decision: "OPEN",
          }),
        }),
      );
    });

    it("keeps suppressed statuses intact when a suppressed finding is seen on a new push", async () => {
      mockDb.findingTriage.findMany.mockResolvedValue([
        {
          fingerprint: "fp-dismissed",
          status: "FALSE_POSITIVE",
          firstSeenCommitSha: "commit-1111111",
          firstSeenAt: new Date("2026-12-01T10:00:00Z"),
        },
      ]);

      const res = await syncFindingLifecycle({
        repositoryId,
        pullRequestId,
        headSha: "commit-9999999",
        currentFindings: [{ fingerprint: "fp-dismissed", fileLocation: "src/app.ts" }],
        db: mockDb,
      });

      expect(res.reopenedCount).toBe(0);
      expect(res.updatedCount).toBe(1);
      expect(mockDb.findingTriage.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          update: expect.objectContaining({
            firstSeenCommitSha: "commit-1111111",
            lastSeenCommitSha: "commit-9999999",
          }),
        }),
      );
      const callArg = mockDb.findingTriage.upsert.mock.calls[0][0];
      expect(callArg.update.status).toBeUndefined();
    });
  });
});
