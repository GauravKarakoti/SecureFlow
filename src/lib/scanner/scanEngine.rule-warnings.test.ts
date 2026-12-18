import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  scanPullRequest: vi.fn(),
  pullsGet: vi.fn(),
  getContent: vi.fn(),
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
  scanner: {
    scanPullRequest: mocks.scanPullRequest,
    lastSkippedFiles: [],
    lastAnalyzedFiles: undefined,
  },
}));

vi.mock("./check-run", () => ({
  postScanCheckRun: mocks.postScanCheckRun,
}));

vi.mock("@/lib/github/scan-report", () => ({
  renderExcludedFilesSection: () => "",
  formatScanReportComment: vi.fn(),
  formatCompactScanSummary: vi.fn(),
  buildScanReportFooter: vi.fn(() => ""),
  loadPreviouslyNotifiedCriticalFingerprints: vi.fn().mockResolvedValue(new Set()),
}));

vi.mock("@/lib/github/sticky-comment", async () => {
  const actual = await vi.importActual<any>("@/lib/github/sticky-comment");
  return {
    ...actual,
    upsertSecureFlowComment: mocks.upsertSecureFlowComment,
    SECUREFLOW_COMMENT_MARKER: "<!-- secureflow-report -->",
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
          repos: { getContent: mocks.getContent },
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
    policyTemplate: { findMany: vi.fn().mockResolvedValue([]) },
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

function encodeFile(content: string) {
  return {
    data: {
      type: "file",
      content: Buffer.from(content, "utf8").toString("base64"),
      encoding: "base64",
    },
  };
}

function notFound() {
  return Object.assign(new Error("Not Found"), { status: 404 });
}

describe("processScanJob rule config warnings (#2915)", () => {
  const baseJob: ScanJobData = {
    scanJobId: "job-warn-1",
    repositoryId: "repo-warn-1",
    installationId: 42,
    repositoryFullName: "acme/web",
    prNumber: 77,
    headSha: "pr-head-sha-77",
    baseRef: "main",
    fileChanges: [
      {
        filename: "src/app.ts",
        patch: "@@ -1,1 +1,2 @@\n+export const ok = 1;",
      },
    ],
    activePolicies: [],
    customIgnores: [],
    customPlaceholders: [],
    userId: "user-1",
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mocks.pullsGet.mockResolvedValue({
      data: { title: "PR", state: "open", head: { sha: baseJob.headSha } },
    });
    mocks.getPolicyVersion.mockResolvedValue("1");
    mocks.getCachedScan.mockResolvedValue(null);
    mocks.getCachedHunk.mockResolvedValue(null);
    mocks.setCachedScan.mockResolvedValue(undefined);
    mocks.setCachedHunk.mockResolvedValue(undefined);
    mocks.scanPullRequest.mockResolvedValue([]);
    mocks.postScanCheckRun.mockResolvedValue({ id: 901 });
    mocks.upsertSecureFlowComment.mockResolvedValue({ id: 902 });
    mocks.scanResultCreate.mockResolvedValue({ id: "scan-1", findings: [] });
    mocks.auditLogCreate.mockResolvedValue({});
  });

  it("reports mistyped rule IDs and keys in both the Check Run notice and PR comment", async () => {
    mocks.getContent.mockImplementation(async ({ path }: { path: string }) => {
      if (path === ".secureflow.json") {
        return encodeFile(
          JSON.stringify({
            rules: {
              disabledRules: ["SEC_SSRFF"],
              ssfr: false,
            },
          }),
        );
      }
      throw notFound();
    });

    await processScanJob(baseJob, vi.fn(), { report: true });

    expect(mocks.postScanCheckRun).toHaveBeenCalledTimes(1);
    const checkRunArgs = mocks.postScanCheckRun.mock.calls[0][1];
    expect(checkRunArgs.notice).toContain("SEC_SSRFF");
    expect(checkRunArgs.notice).toContain("SEC_SSRF");
    expect(checkRunArgs.notice).toContain("rules.ssfr");

    expect(mocks.upsertSecureFlowComment).toHaveBeenCalledTimes(1);
    const commentBody = mocks.upsertSecureFlowComment.mock.calls[0][1].body as string;
    expect(commentBody).toContain("Unknown Rule Configuration Keys or IDs");
    expect(commentBody).toContain("SEC_SSRFF");
    expect(commentBody).toContain("rules.ssfr");
  });
});
