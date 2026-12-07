import { describe, it, expect, vi, beforeEach } from "vitest";

const mocks = vi.hoisted(() => ({
  scanPullRequest: vi.fn(),
  pullsGet: vi.fn(),
  postScanCheckRun: vi.fn(),
  upsertSecureFlowComment: vi.fn(),
  auditLogCreate: vi.fn(),
  scanResultCreate: vi.fn(),
  scanResultFindMany: vi.fn(),
  findingUpdateMany: vi.fn(),
  getCachedScan: vi.fn(),
  setCachedScan: vi.fn(),
  getCachedHunk: vi.fn(),
  setCachedHunk: vi.fn(),
  getPolicyVersion: vi.fn(),
}));

vi.mock("@/lib/armor/scanner", () => ({
  scanner: {
    scanPullRequest: mocks.scanPullRequest,
    lastSkippedFiles: [],
  },
}));

vi.mock("./check-run", () => ({
  postScanCheckRun: mocks.postScanCheckRun,
}));

vi.mock("@/lib/github/sticky-comment", async () => {
  const actual = await vi.importActual<any>("@/lib/github/sticky-comment");
  return {
    ...actual,
    upsertSecureFlowComment: mocks.upsertSecureFlowComment,
    SECUREFLOW_COMMENT_MARKER: "<!-- secureflow -->",
  };
});

vi.mock("@/lib/github/app-auth", () => ({
  getGitHubAppCredentials: () => ({ appId: "1", privateKey: "k" }),
}));

vi.mock("octokit", () => ({
  App: class {
    getInstallationOctokit() {
      return Promise.resolve({
        rest: {
          repos: { getContent: vi.fn().mockRejectedValue(new Error("no ignore file")) },
          pulls: { get: mocks.pullsGet },
        },
      });
    }
  },
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    findingTriage: { findMany: vi.fn().mockResolvedValue([]) },
    pullRequest: {
      findFirst: vi.fn().mockResolvedValue({ id: "pr-1" }),
      upsert: vi.fn().mockResolvedValue({ id: "pr-1" }),
    },
    scanResult: {
      create: mocks.scanResultCreate,
      findMany: mocks.scanResultFindMany,
    },
    finding: {
      updateMany: mocks.findingUpdateMany,
    },
    auditLog: { create: mocks.auditLogCreate },
    user: { findUnique: vi.fn().mockResolvedValue(null) },
  },
}));

vi.mock("@/lib/queue/scanQueue", () => ({
  updateScanJobProgress: vi.fn().mockResolvedValue({}),
}));

vi.mock("@/lib/policies/policy-cache", () => ({
  getPolicyVersion: mocks.getPolicyVersion,
}));

vi.mock("./scan-cache", async () => {
  const actual = await vi.importActual<any>("./scan-cache");
  return {
    ...actual,
    getCachedScan: mocks.getCachedScan,
    setCachedScan: mocks.setCachedScan,
    getCachedHunk: mocks.getCachedHunk,
    setCachedHunk: mocks.setCachedHunk,
  };
});

import {
  SUPERSEDED_SUPPRESSION_STATUS,
  SupersededScanError,
  assertLatestPullRequestHead,
  clearTrackedPullRequestHeads,
  getLatestPullRequestHead,
  getLatestPullRequestHeadSync,
  markSupersededPullRequestFindings,
  recordLatestPullRequestHead,
} from "./pull-request-head";
import { processScanJob } from "./scanEngine";
import { buildFindingsWhere, normalizeFindingsQuery } from "@/lib/findings/query";
import type { ScanJobData } from "@/lib/queue/scanQueue";

describe("pull-request-head tracking & stale-scan fencing (#2507)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearTrackedPullRequestHeads();
    mocks.getPolicyVersion.mockResolvedValue("1");
    mocks.getCachedScan.mockResolvedValue(null);
    mocks.setCachedScan.mockResolvedValue(undefined);
    mocks.getCachedHunk.mockResolvedValue(null);
    mocks.setCachedHunk.mockResolvedValue(undefined);
    mocks.scanPullRequest.mockResolvedValue([]);
    mocks.scanResultCreate.mockResolvedValue({ id: "scan-latest" });
    mocks.scanResultFindMany.mockResolvedValue([]);
    mocks.findingUpdateMany.mockResolvedValue({ count: 0 });
    mocks.auditLogCreate.mockResolvedValue({ id: "audit-1" });
    mocks.postScanCheckRun.mockResolvedValue({ data: { id: 99 } });
    mocks.upsertSecureFlowComment.mockResolvedValue({ data: { id: 100 } });
  });

  it("tracks the latest head SHA per PR and rejects superseded commits via memory, Redis, ScanJob, and GitHub API", async () => {
    await recordLatestPullRequestHead("Acme/Repo", 42, "sha-2");
    expect(getLatestPullRequestHeadSync("acme/repo", 42)).toBe("sha-2");

    await expect(
      assertLatestPullRequestHead({
        repositoryFullName: "acme/repo",
        prNumber: 42,
        expectedSha: "sha-1",
      }),
    ).rejects.toMatchObject({ name: "SupersededScanError" });

    clearTrackedPullRequestHeads("acme/repo", 42);
    const redisMock = {
      get: vi.fn().mockResolvedValueOnce("sha-3"),
      set: vi.fn().mockResolvedValue("OK"),
    };
    expect(await getLatestPullRequestHead("acme/repo", 42, { redis: redisMock })).toBe("sha-3");
    await expect(
      assertLatestPullRequestHead({
        repositoryFullName: "acme/repo",
        prNumber: 42,
        expectedSha: "sha-2",
        redis: redisMock,
      }),
    ).rejects.toBeInstanceOf(SupersededScanError);

    clearTrackedPullRequestHeads();
    const dbMock = {
      scanJob: {
        findFirst: vi.fn().mockResolvedValueOnce({ headSha: "sha-4" }),
      },
    };
    await expect(
      assertLatestPullRequestHead({
        repositoryFullName: "acme/repo",
        prNumber: 42,
        expectedSha: "sha-3",
        db: dbMock,
      }),
    ).rejects.toMatchObject({ name: "SupersededScanError" });

    clearTrackedPullRequestHeads();
    await expect(
      assertLatestPullRequestHead({
        repositoryFullName: "acme/repo",
        prNumber: 42,
        expectedSha: "sha-4",
        fetchPullRequest: async () => ({ data: { state: "open", head: { sha: "sha-5" } } }),
      }),
    ).rejects.toMatchObject({ name: "SupersededScanError" });

    await expect(
      assertLatestPullRequestHead({
        repositoryFullName: "acme/repo",
        prNumber: 42,
        expectedSha: "sha-5",
        fetchPullRequest: async () => ({ data: { state: "open", head: { sha: "sha-5" } } }),
      }),
    ).resolves.toBeUndefined();
  });

  it("stops an already-stale scan before calling the LLM", async () => {
    await recordLatestPullRequestHead("acme/api", 7, "sha-2");

    const staleJob = {
      scanJobId: "job-sha-1",
      repositoryId: "repo-1",
      installationId: 42,
      repositoryFullName: "acme/api",
      prNumber: 7,
      headSha: "sha-1",
      fileChanges: [{ filename: "src/auth.ts", patch: "+const secret = 'sk_live_abc';" }],
      activePolicies: [],
      customIgnores: [],
      customPlaceholders: [],
    } as unknown as ScanJobData;

    await expect(processScanJob(staleJob, undefined, { enrich: false })).rejects.toMatchObject({
      name: "SupersededScanError",
    });

    expect(mocks.scanPullRequest).not.toHaveBeenCalled();
    expect(mocks.postScanCheckRun).not.toHaveBeenCalled();
    expect(mocks.upsertSecureFlowComment).not.toHaveBeenCalled();
    expect(mocks.scanResultCreate).not.toHaveBeenCalled();
  });

  it("handles two out-of-order scans for one PR: only the latest SHA publishes, and prior stale findings are marked SUPERSEDED", async () => {
    let releaseStaleLlm!: (findings: any[]) => void;
    const staleLlmGate = new Promise<any[]>((resolve) => {
      releaseStaleLlm = resolve;
    });

    await recordLatestPullRequestHead("acme/api", 7, "sha-1");

    const sha1Job = {
      scanJobId: "job-sha-1",
      repositoryId: "repo-1",
      installationId: 42,
      repositoryFullName: "acme/api",
      prNumber: 7,
      headSha: "sha-1",
      fileChanges: [{ filename: "src/app.ts", patch: "+eval(input);" }],
      activePolicies: [],
      customIgnores: [],
      customPlaceholders: [],
    } as unknown as ScanJobData;

    const sha2Job = {
      ...sha1Job,
      scanJobId: "job-sha-2",
      headSha: "sha-2",
      fileChanges: [{ filename: "src/clean.ts", patch: "+export const ok = true;" }],
    } as unknown as ScanJobData;

    // GitHub PR head changes to sha-2 once the newer push arrives
    let currentPrHead = "sha-1";
    mocks.pullsGet.mockImplementation(async () => ({
      data: { state: "open", head: { sha: currentPrHead } },
    }));

    // Scan 1 (sha-1) enters LLM detection first and stalls
    mocks.scanPullRequest.mockImplementationOnce(() => staleLlmGate);
    const scan1Promise = processScanJob(sha1Job, undefined, { enrich: false });

    // Wait until scan 1 is inside scanPullRequest
    await new Promise((r) => setTimeout(r, 20));
    expect(mocks.scanPullRequest).toHaveBeenCalledTimes(1);

    // Rapid push sha-2 arrives and runs to completion before sha-1 finishes
    currentPrHead = "sha-2";
    await recordLatestPullRequestHead("acme/api", 7, "sha-2");
    mocks.scanPullRequest.mockResolvedValueOnce([]);
    mocks.scanResultFindMany.mockResolvedValueOnce([{ id: "scan-sha-1", headSha: "sha-1" }]);
    mocks.findingUpdateMany.mockResolvedValueOnce({ count: 2 });

    const scan2Result = await processScanJob(sha2Job, undefined, { enrich: false });
    expect(scan2Result.policyDecision).toBe("PASS");

    // Scan 2 persisted and marked older sha-1 scan findings SUPERSEDED
    expect(mocks.scanResultCreate).toHaveBeenCalledTimes(1);
    expect(mocks.postScanCheckRun).toHaveBeenCalledTimes(1);
    expect(mocks.postScanCheckRun).toHaveBeenLastCalledWith(
      expect.anything(),
      expect.objectContaining({ headSha: "sha-2" }),
    );
    expect(mocks.findingUpdateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          scanResultId: { in: ["scan-sha-1"] },
        }),
        data: { suppressionStatus: SUPERSEDED_SUPPRESSION_STATUS },
      }),
    );

    // Now stale scan 1's slow LLM call finishes out of order with a finding
    releaseStaleLlm([
      {
        type: "Vulnerability",
        severity: "CRITICAL",
        description: "Stale finding from sha-1",
        fileLocation: "src/app.ts",
        codeSnippet: "eval(input);",
      },
    ]);

    await expect(scan1Promise).rejects.toMatchObject({ name: "SupersededScanError" });

    // Stale scan 1 must never publish a Check Run, PR comment, or extra ScanResult
    expect(mocks.postScanCheckRun).toHaveBeenCalledTimes(1);
    expect(mocks.upsertSecureFlowComment).not.toHaveBeenCalled();
    expect(mocks.scanResultCreate).toHaveBeenCalledTimes(1);
  });

  it("marks stale scan findings as SUPERSEDED while preserving rule/pragma suppressions", async () => {
    const db = {
      scanResult: {
        findMany: vi.fn().mockResolvedValueOnce([{ id: "scan-old-1", headSha: "sha-1" }]),
      },
      finding: {
        updateMany: vi.fn().mockResolvedValueOnce({ count: 3 }),
      },
    };

    const res = await markSupersededPullRequestFindings({
      db,
      pullRequestId: "pr-1",
      latestHeadSha: "sha-2",
      excludeScanResultId: "scan-new-2",
    });

    expect(res.updatedCount).toBe(3);
    expect(db.scanResult.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          pullRequestId: "pr-1",
          id: { not: "scan-new-2" },
        }),
      }),
    );
    expect(db.finding.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          scanResultId: { in: ["scan-old-1"] },
        }),
        data: { suppressionStatus: "SUPERSEDED" },
      }),
    );
  });

  it("excludes SUPERSEDED findings from active findings queries by default", () => {
    const where = buildFindingsWhere(
      { userId: "user-1", dismissedFingerprints: [] },
      normalizeFindingsQuery(),
    ) as any;
    expect(where.NOT).toEqual({ suppressionStatus: "SUPERSEDED" });

    const withSuperseded = buildFindingsWhere(
      { userId: "user-1", dismissedFingerprints: [] },
      normalizeFindingsQuery(),
      { includeSuperseded: true },
    ) as any;
    expect(withSuperseded.NOT).toBeUndefined();
  });
});
