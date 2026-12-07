import { describe, it, expect, vi, beforeEach } from "vitest";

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

describe("processScanJob .secureflow.yml integration (#2356)", () => {
  const baseJob: ScanJobData = {
    scanJobId: "job-yaml-1",
    repositoryId: "repo-yaml-1",
    installationId: 42,
    repositoryFullName: "acme/web",
    prNumber: 101,
    headSha: "pr-head-sha-999",
    baseRef: "main",
    fileChanges: [
      { filename: "src/app.ts", patch: "@@ -1,1 +1,2 @@\n+const token = getToken();" },
      { filename: "docs/guide.md", patch: "@@ -1,1 +1,2 @@\n+# Architecture notes" },
      { filename: "src/api.generated.ts", patch: "@@ -1,1 +1,2 @@\n+export const v = 1;" },
    ],
    activePolicies: [
      {
        id: "pol-sqli",
        name: "Enforce Parameterized Queries",
        description: "Prevent SQL injection",
        severity: "CRITICAL",
      },
      {
        id: "pol-custom",
        name: "Custom Org Rule",
        description: "Org policy",
        severity: "HIGH",
      },
    ],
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
    mocks.setCachedScan.mockResolvedValue(undefined);
    mocks.getCachedHunk.mockResolvedValue(null);
    mocks.setCachedHunk.mockResolvedValue(undefined);
    mocks.scanPullRequest.mockResolvedValue([]);
    mocks.scanResultCreate.mockResolvedValue({ id: "res-yaml-1" });
    mocks.auditLogCreate.mockResolvedValue({ id: "audit-yaml-1" });
  });

  it("excludes files matching .secureflow.yml ignore globs from the diff sent to LLM and reads only from baseRef", async () => {
    mocks.getContent.mockImplementation(async ({ path, ref }: { path: string; ref: string }) => {
      expect(ref).toBe("main");
      expect(ref).not.toBe(baseJob.headSha);
      if (path === ".secureflow.yml") {
        return encodeFile(
          ["version: 1", "ignore:", '  - "docs/**"', '  - "**/*.generated.ts"'].join("\n"),
        );
      }
      throw notFound();
    });

    const jobWithPrYamlEdit: ScanJobData = {
      ...baseJob,
      fileChanges: [
        ...baseJob.fileChanges,
        // A malicious or unmerged config change inside the PR itself must NOT take effect yet
        {
          filename: ".secureflow.yml",
          patch: "@@ -1,1 +1,3 @@\n+ignore:\n+  - '**'",
        },
      ],
    };

    await processScanJob(jobWithPrYamlEdit, undefined, {
      report: false,
      persist: false,
      enrich: false,
    });

    expect(mocks.scanPullRequest).toHaveBeenCalledTimes(1);
    const [scannedFiles, , passedCustomIgnores] = mocks.scanPullRequest.mock.calls[0]!;
    const scannedNames = scannedFiles.map((f: { filename: string }) => f.filename);
    expect(scannedNames).not.toContain("docs/guide.md");
    expect(scannedNames).not.toContain("src/api.generated.ts");
    expect(scannedNames).toContain("src/app.ts");
    expect(passedCustomIgnores).toContain("docs/**");
    expect(passedCustomIgnores).toContain("**/*.generated.ts");
  });

  it("skips LLM calls completely when every changed file matches .secureflow.yml ignore globs", async () => {
    mocks.getContent.mockImplementation(async ({ path }: { path: string }) => {
      if (path === ".secureflow.yml") {
        return encodeFile("ignore:\n  - 'src/**'\n  - 'docs/**'\n");
      }
      throw notFound();
    });

    const res = await processScanJob(baseJob, undefined, {
      report: false,
      persist: false,
      enrich: false,
    });

    expect(mocks.scanPullRequest).not.toHaveBeenCalled();
    expect(res.analyzedFiles).toEqual([]);
  });

  it("applies per-policy overrides over dashboard policies and filters findings below minSeverity", async () => {
    mocks.getContent.mockImplementation(async ({ path }: { path: string }) => {
      if (path === ".secureflow.yml") {
        return encodeFile(
          [
            "version: 1",
            "minSeverity: HIGH",
            "policies:",
            "  enforce-parameterized-queries: false",
            "  prevent-pii-logging: true",
          ].join("\n"),
        );
      }
      throw notFound();
    });

    mocks.scanPullRequest.mockResolvedValueOnce([
      {
        type: "Info",
        severity: "LOW",
        description: "Minor info",
        fileLocation: "src/app.ts",
        codeSnippet: "a",
      },
      {
        type: "Cors",
        severity: "MEDIUM",
        description: "Medium warning",
        fileLocation: "src/app.ts",
        codeSnippet: "b",
      },
      {
        type: "Injection",
        severity: "HIGH",
        description: "High risk",
        fileLocation: "src/app.ts",
        codeSnippet: "c",
      },
      {
        type: "RCE",
        severity: "CRITICAL",
        description: "Critical risk",
        fileLocation: "src/app.ts",
        codeSnippet: "d",
      },
    ]);

    const res = await processScanJob(baseJob, undefined, {
      report: false,
      persist: false,
      enrich: false,
    });

    expect(mocks.scanPullRequest).toHaveBeenCalledTimes(1);
    const [, passedPolicies] = mocks.scanPullRequest.mock.calls[0]!;
    const policyNames = passedPolicies.map((p: { name: string }) => p.name);
    expect(policyNames).not.toContain("Enforce Parameterized Queries");
    expect(policyNames).toContain("Custom Org Rule");
    expect(policyNames).toContain("Prevent PII Logging");

    expect(res.findings.map((f) => f.severity)).toEqual(["HIGH", "CRITICAL"]);
    expect(res.vulnerabilitiesFound).toBe(2);
  });

  it("posts a clear PR comment and falls back to dashboard policies when base-branch .secureflow.yml is invalid", async () => {
    mocks.getContent.mockImplementation(async ({ path }: { path: string }) => {
      if (path === ".secureflow.yml") {
        return encodeFile(["version: 1", "minSeverity: BANANA", "bogusField: true"].join("\n"));
      }
      throw notFound();
    });

    mocks.scanPullRequest.mockResolvedValueOnce([]);

    const res = await processScanJob(baseJob, undefined, {
      report: true,
      persist: false,
      enrich: false,
    });

    expect(res.yamlConfigErrors?.length).toBeGreaterThanOrEqual(2);
    // Falls back to original dashboard policies unchanged
    const [, passedPolicies] = mocks.scanPullRequest.mock.calls[0]!;
    expect(passedPolicies.map((p: { name: string }) => p.name)).toEqual([
      "Enforce Parameterized Queries",
      "Custom Org Rule",
    ]);

    // Posts clear PR comment explaining the invalid config
    expect(mocks.upsertSecureFlowComment).toHaveBeenCalledTimes(1);
    const commentCall = mocks.upsertSecureFlowComment.mock.calls[0]![1];
    expect(commentCall.body).toContain(".secureflow.yml");
    expect(commentCall.body).toContain("fell back to your dashboard policies");
    expect(commentCall.body).toContain("minSeverity");
    expect(commentCall.body).toContain("bogusField");
  });

  it("applies minBlockingSeverity only to the repo with .secureflow.yml and leaves absent-config repos on defaults (#2509)", async () => {
    mocks.getContent.mockImplementation(async ({ repo, path }: { repo: string; path: string }) => {
      if (repo === "strict-repo" && path === ".secureflow.yml") {
        return encodeFile("version: 1\nminBlockingSeverity: MEDIUM\n");
      }
      throw notFound();
    });

    const mediumFinding = {
      type: "Cors",
      severity: "MEDIUM",
      description: "Permissive CORS",
      fileLocation: "src/app.ts",
      codeSnippet: "cors()",
    };

    mocks.scanPullRequest.mockResolvedValueOnce([mediumFinding]);
    const strictResult = await processScanJob(
      { ...baseJob, repositoryId: "repo-strict", repositoryFullName: "acme/strict-repo" },
      undefined,
      { report: false, persist: false, enrich: false },
    );
    expect(strictResult.policyDecision).toBe("BLOCK");
    expect(strictResult.verdict).toBe("BLOCKED");
    expect(strictResult.yamlConfig?.minBlockingSeverity).toBe("MEDIUM");

    mocks.scanPullRequest.mockResolvedValueOnce([mediumFinding]);
    const otherRepoResult = await processScanJob(
      { ...baseJob, repositoryId: "repo-other", repositoryFullName: "acme/other-repo" },
      undefined,
      { report: false, persist: false, enrich: false },
    );
    expect(otherRepoResult.policyDecision).toBe("REVIEW");
    expect(otherRepoResult.yamlConfig).toBeUndefined();
  });
});
