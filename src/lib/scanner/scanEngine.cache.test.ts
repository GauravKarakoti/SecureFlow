import { describe, it, expect, vi, beforeEach } from "vitest";

const mocks = vi.hoisted(() => ({
  scanPullRequest: vi.fn(),
  pullsGet: vi.fn(),
  postScanCheckRun: vi.fn(),
  upsertSecureFlowComment: vi.fn(),
  auditLogCreate: vi.fn(),
  scanResultCreate: vi.fn(),
  getCachedScan: vi.fn(),
  setCachedScan: vi.fn(),
  getCachedHunk: vi.fn(),
  setCachedHunk: vi.fn(),
  getPolicyVersion: vi.fn(),
}));

vi.mock("@/lib/armor/scanner", () => ({
  ScannerTimeoutError: class ScannerTimeoutError extends Error {
    constructor(message = "Request timed out") {
      super(message);
      this.name = "ScannerTimeoutError";
    }
  },
  scanner: {
    scanPullRequest: mocks.scanPullRequest,
    lastSkippedFiles: [],
  },
}));

vi.mock("./check-run", () => ({
  postScanCheckRun: mocks.postScanCheckRun,
}));

vi.mock("@/lib/github/scan-report", () => ({
  renderExcludedFilesSection: vi.fn(() => ""),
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
    scanResult: { create: mocks.scanResultCreate },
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

import { processScanJob } from "./scanEngine";
import type { ScanJobData } from "@/lib/queue/scanQueue";

describe("processScanJob caching behavior", () => {
  const jobData: ScanJobData = {
    scanJobId: "job-1",
    repositoryId: "repo-1",
    installationId: 42,
    repositoryFullName: "acme/api",
    prNumber: 7,
    headSha: "abcdef123456",
    baseRef: "main",
    fileChanges: [{ filename: "src/app.ts", patch: "@@ -1,1 +1,2 @@\n+const x = 1;" }],
    activePolicies: [{ id: "p1", description: "Flag secrets" }],
    customIgnores: [],
    customPlaceholders: [],
    userId: "user-1",
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mocks.pullsGet.mockResolvedValue({
      data: { title: "PR", state: "open", head: { sha: jobData.headSha } },
    });
    mocks.getPolicyVersion.mockResolvedValue("1");
    mocks.getCachedScan.mockResolvedValue(null);
    mocks.setCachedScan.mockResolvedValue(undefined);
    mocks.getCachedHunk.mockResolvedValue(null);
    mocks.setCachedHunk.mockResolvedValue(undefined);
    mocks.scanPullRequest.mockResolvedValue([]);
    mocks.scanResultCreate.mockResolvedValue({ id: "res-1" });
    mocks.auditLogCreate.mockResolvedValue({ id: "audit-1" });
  });

  it("fences publication when execution ownership is lost during detection", async () => {
    let lost = false;
    mocks.scanPullRequest.mockImplementationOnce(async () => {
      lost = true;
      return [];
    });
    const assertExecution = () => {
      if (lost) throw new Error("lease lost");
    };
    await expect(
      processScanJob(jobData, undefined, { enrich: false, assertExecution }),
    ).rejects.toThrow("lease lost");
    expect(mocks.postScanCheckRun).not.toHaveBeenCalled();
    expect(mocks.upsertSecureFlowComment).not.toHaveBeenCalled();
    expect(mocks.scanResultCreate).not.toHaveBeenCalled();
  });
  it("does not publish or persist a scan superseded during detection", async () => {
    mocks.pullsGet
      .mockResolvedValueOnce({ data: { state: "open", head: { sha: jobData.headSha } } })
      .mockResolvedValueOnce({ data: { state: "open", head: { sha: "new-head" } } });
    await expect(processScanJob(jobData, undefined, { enrich: false })).rejects.toMatchObject({
      name: "SupersededScanError",
    });
    expect(mocks.postScanCheckRun).not.toHaveBeenCalled();
    expect(mocks.upsertSecureFlowComment).not.toHaveBeenCalled();
    expect(mocks.scanResultCreate).not.toHaveBeenCalled();
  });

  it("calls scanner on cache miss and writes findings to scan cache", async () => {
    mocks.getCachedScan.mockResolvedValueOnce(null);
    mocks.scanPullRequest.mockResolvedValueOnce([
      {
        type: "Secret",
        severity: "CRITICAL",
        description: "Found secret",
        fileLocation: "src/app.ts",
        codeSnippet: "const x = 1;",
      },
    ]);

    const result = await processScanJob(jobData, undefined, { enrich: false });

    expect(mocks.scanPullRequest).toHaveBeenCalledTimes(1);
    expect(mocks.setCachedScan).toHaveBeenCalledTimes(1);
    expect(result.reusedFromCache).toBe(false);
    expect(result.vulnerabilitiesFound).toBe(1);

    // ScanResult DB record explicitly states it was not reused from cache
    expect(mocks.scanResultCreate).toHaveBeenCalledWith({
      data: expect.objectContaining({
        reusedFromCache: false,
        gateConfig: expect.objectContaining({
          reusedFromCache: false,
          cacheStatus: "fresh scan",
        }),
      }),
    });

    // Verify audit log recorded without cache notice
    expect(mocks.auditLogCreate).toHaveBeenCalled();
    const auditCall = mocks.auditLogCreate.mock.calls[0][0];
    expect(auditCall.data.action).toBe("BACKGROUND SCAN COMPLETED");
    expect(auditCall.data.metadata.reusedFromCache).toBe(false);
  });

  it("reuses findings from cache on cache hit without calling scanner", async () => {
    const cachedFindings = [
      {
        type: "Secret",
        severity: "CRITICAL",
        description: "Cached secret finding",
        fileLocation: "src/app.ts",
        codeSnippet: "const x = 1;",
      },
    ];

    mocks.getCachedScan.mockResolvedValueOnce(cachedFindings);

    const result = await processScanJob(jobData, undefined, { enrich: false });

    expect(mocks.scanPullRequest).not.toHaveBeenCalled();
    expect(mocks.setCachedScan).not.toHaveBeenCalled();
    expect(result.reusedFromCache).toBe(true);
    expect(result.vulnerabilitiesFound).toBe(1);

    // Check Run and persisted ScanResult record state that cached results were reused (#2731)
    expect(mocks.postScanCheckRun).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({
        notice: expect.stringContaining("Cached scan result reused"),
      }),
    );
    expect(mocks.scanResultCreate).toHaveBeenCalledWith({
      data: expect.objectContaining({
        reusedFromCache: true,
        gateConfig: expect.objectContaining({
          reusedFromCache: true,
          cacheStatus: "reused from cache",
        }),
      }),
    });

    // Verify audit log recorded "reused from cache"
    expect(mocks.auditLogCreate).toHaveBeenCalled();
    const auditCall = mocks.auditLogCreate.mock.calls[0][0];
    expect(auditCall.data.action).toContain("REUSED FROM CACHE");
    expect(auditCall.data.metadata.reusedFromCache).toBe(true);
    expect(auditCall.data.metadata.cacheStatus).toBe("reused from cache");
  });

  it("scans only modified files/hunks on PR synchronize and retains all current PR findings (#2368)", async () => {
    mocks.pullsGet.mockResolvedValue({
      data: { title: "PR", state: "open", head: { sha: "sha-1" } },
    });
    const hunkCacheStore = new Map<string, any[]>();
    mocks.getCachedHunk.mockImplementation(async (key: string) => hunkCacheStore.get(key) ?? null);
    mocks.setCachedHunk.mockImplementation(async (key: string, findings: any[]) => {
      hunkCacheStore.set(key, findings);
    });

    const initialFiles = [
      {
        filename: "src/auth.ts",
        patch: "@@ -1,1 +1,2 @@\n const ok = true;\n+const secret = 'AKIAIOSFODNN7EXAMPLE';",
      },
      {
        filename: "src/clean.ts",
        patch: "@@ -1,1 +1,2 @@\n export const v = 1;\n+export const w = 2;",
      },
    ];

    mocks.scanPullRequest.mockResolvedValueOnce([
      {
        type: "Secret",
        severity: "CRITICAL",
        description: "Hardcoded secret in auth.ts",
        fileLocation: "src/auth.ts",
        codeSnippet: "const secret = 'AKIAIOSFODNN7EXAMPLE';",
        lineStart: 2,
      },
    ]);

    const firstResult = await processScanJob(
      { ...jobData, headSha: "sha-1", fileChanges: initialFiles },
      undefined,
      { enrich: false },
    );

    expect(mocks.scanPullRequest).toHaveBeenCalledTimes(1);
    expect(firstResult.vulnerabilitiesFound).toBe(1);
    expect(firstResult.hunkHashes).toHaveLength(2);
    expect(mocks.scanResultCreate).toHaveBeenLastCalledWith({
      data: expect.objectContaining({
        hunkHashes: expect.any(Array),
      }),
    });

    // Synchronize push: src/auth.ts untouched (cached finding), src/clean.ts modified
    vi.clearAllMocks();
    mocks.pullsGet.mockResolvedValue({
      data: { title: "PR", state: "open", head: { sha: "sha-2" } },
    });
    mocks.getPolicyVersion.mockResolvedValue("1");
    mocks.getCachedScan.mockResolvedValue(null);
    mocks.scanResultCreate.mockResolvedValue({ id: "res-2" });
    mocks.auditLogCreate.mockResolvedValue({ id: "audit-2" });
    mocks.getCachedHunk.mockImplementation(async (key: string) => hunkCacheStore.get(key) ?? null);
    mocks.setCachedHunk.mockImplementation(async (key: string, findings: any[]) => {
      hunkCacheStore.set(key, findings);
    });

    mocks.scanPullRequest.mockResolvedValueOnce([
      {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Unsafe eval in clean.ts",
        fileLocation: "src/clean.ts",
        codeSnippet: "eval(userInput);",
        lineStart: 2,
      },
    ]);

    const syncFiles = [
      initialFiles[0],
      {
        filename: "src/clean.ts",
        patch: "@@ -1,1 +1,2 @@\n export const v = 1;\n+eval(userInput);",
      },
    ];

    const secondResult = await processScanJob(
      { ...jobData, headSha: "sha-2", fileChanges: syncFiles },
      undefined,
      { enrich: false },
    );

    // Only src/clean.ts was sent to the LLM; src/auth.ts reused its cached hunk finding
    expect(mocks.scanPullRequest).toHaveBeenCalledTimes(1);
    const scannedBatchFiles = mocks.scanPullRequest.mock.calls[0][0];
    expect(scannedBatchFiles.map((f: any) => f.filename)).toEqual(["src/clean.ts"]);

    // Final report contains BOTH cached finding (auth.ts) and new finding (clean.ts)
    expect(secondResult.vulnerabilitiesFound).toBe(2);
    expect(secondResult.findings.map((f) => f.fileLocation).sort()).toEqual([
      "src/auth.ts",
      "src/clean.ts",
    ]);
    expect(secondResult.cacheStats).toEqual({
      totalHunks: 2,
      cachedHunks: 1,
      scannedHunks: 1,
      cachedFiles: 1,
      scannedFiles: 1,
    });

    // Policy change invalidates all hunk cache entries and triggers a full re-scan
    vi.clearAllMocks();
    mocks.pullsGet.mockResolvedValue({
      data: { title: "PR", state: "open", head: { sha: "sha-3" } },
    });
    mocks.getPolicyVersion.mockResolvedValue("2");
    mocks.getCachedScan.mockResolvedValue(null);
    mocks.scanResultCreate.mockResolvedValue({ id: "res-3" });
    mocks.auditLogCreate.mockResolvedValue({ id: "audit-3" });
    mocks.getCachedHunk.mockImplementation(async (key: string) => hunkCacheStore.get(key) ?? null);
    mocks.setCachedHunk.mockImplementation(async (key: string, findings: any[]) => {
      hunkCacheStore.set(key, findings);
    });
    mocks.scanPullRequest.mockResolvedValueOnce([]);

    await processScanJob(
      {
        ...jobData,
        headSha: "sha-3",
        fileChanges: syncFiles,
        activePolicies: [{ id: "p1", description: "Updated stricter policy" }],
      },
      undefined,
      { enrich: false },
    );

    expect(mocks.scanPullRequest).toHaveBeenCalledTimes(1);
    expect(mocks.scanPullRequest.mock.calls[0][0].map((f: any) => f.filename)).toEqual([
      "src/auth.ts",
      "src/clean.ts",
    ]);
  });

  it("reuses full scan cache on identical force-push/rebase diffs and invalidates when any enabled policy changes (#2731)", async () => {
    const cacheStore = new Map<string, any[]>();
    mocks.getCachedScan.mockImplementation(async (key: string) => cacheStore.get(key) ?? null);
    mocks.setCachedScan.mockImplementation(async (key: string, findings: any[]) => {
      cacheStore.set(key, findings);
    });

    const cachedFinding = {
      type: "Secret",
      severity: "CRITICAL",
      description: "Flagged token",
      fileLocation: "src/app.ts",
      codeSnippet: "const x = 1;",
    };
    mocks.scanPullRequest.mockResolvedValueOnce([cachedFinding]);

    // 1. First push -> cache miss, calls LLM, writes cache, ScanResult reusedFromCache = false
    const first = await processScanJob(jobData, undefined, { enrich: false });
    expect(mocks.scanPullRequest).toHaveBeenCalledTimes(1);
    expect(first.reusedFromCache).toBe(false);
    expect(cacheStore.size).toBe(1);

    // 2. Rebase / force-push with identical diff + identical policies -> cache hit, 0 LLM calls
    vi.clearAllMocks();
    mocks.pullsGet.mockResolvedValue({
      data: { title: "PR", state: "open", head: { sha: "rebased-sha-2" } },
    });
    mocks.getPolicyVersion.mockResolvedValue("1");
    mocks.scanResultCreate.mockResolvedValue({ id: "res-cached" });
    mocks.auditLogCreate.mockResolvedValue({ id: "audit-cached" });
    mocks.getCachedScan.mockImplementation(async (key: string) => cacheStore.get(key) ?? null);
    mocks.setCachedScan.mockImplementation(async (key: string, findings: any[]) => {
      cacheStore.set(key, findings);
    });

    const second = await processScanJob({ ...jobData, headSha: "rebased-sha-2" }, undefined, {
      enrich: false,
    });
    expect(mocks.scanPullRequest).not.toHaveBeenCalled();
    expect(second.reusedFromCache).toBe(true);
    expect(mocks.scanResultCreate).toHaveBeenCalledWith({
      data: expect.objectContaining({
        headSha: "rebased-sha-2",
        reusedFromCache: true,
        gateConfig: expect.objectContaining({
          reusedFromCache: true,
          cacheStatus: "reused from cache",
        }),
      }),
    });

    // 3. Enabled policy changes -> cache key changes, invalidates full cache & invokes LLM
    vi.clearAllMocks();
    mocks.pullsGet.mockResolvedValue({
      data: { title: "PR", state: "open", head: { sha: "rebased-sha-3" } },
    });
    mocks.getPolicyVersion.mockResolvedValue("1");
    mocks.scanResultCreate.mockResolvedValue({ id: "res-invalidated" });
    mocks.auditLogCreate.mockResolvedValue({ id: "audit-invalidated" });
    mocks.getCachedScan.mockImplementation(async (key: string) => cacheStore.get(key) ?? null);
    mocks.setCachedScan.mockImplementation(async (key: string, findings: any[]) => {
      cacheStore.set(key, findings);
    });
    mocks.scanPullRequest.mockResolvedValueOnce([]);

    const third = await processScanJob(
      {
        ...jobData,
        headSha: "rebased-sha-3",
        activePolicies: [{ id: "p1", description: "Flag secrets and internal tokens" }],
      },
      undefined,
      { enrich: false },
    );
    expect(mocks.scanPullRequest).toHaveBeenCalledTimes(1);
    expect(third.reusedFromCache).toBe(false);
    expect(mocks.scanResultCreate).toHaveBeenCalledWith({
      data: expect.objectContaining({
        reusedFromCache: false,
      }),
    });
  });

  it("does not populate the full-PR scan cache when scanning exceeds the timeout budget (#2731)", async () => {
    mocks.getCachedScan.mockResolvedValueOnce(null);
    mocks.scanPullRequest.mockRejectedValueOnce(new Error("Request timed out (timeout)"));

    const files = [
      { filename: "src/a.ts", patch: "@@ -1,1 +1,2 @@\n+const a = 1;" },
      { filename: "src/b.ts", patch: "@@ -1,1 +1,2 @@\n+const b = 2;" },
    ];

    const result = await processScanJob(
      {
        ...jobData,
        fileChanges: files,
        gateConfig: { timeoutBudgetSeconds: 1 },
      },
      undefined,
      { enrich: false },
    );

    expect(result.reusedFromCache).toBe(false);
    expect(mocks.setCachedScan).not.toHaveBeenCalled();
  });
});
