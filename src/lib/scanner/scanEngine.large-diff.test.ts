import { beforeEach, describe, expect, it, vi } from "vitest";
import { mockCreate } from "../../../__mocks__/groq-sdk";

const mocks = vi.hoisted(() => ({
  checksCreate: vi.fn(),
  createComment: vi.fn(),
  updateComment: vi.fn(),
  listComments: vi.fn(),
  updateScanJobProgress: vi.fn(),
  explain: vi.fn(),
  getContent: vi.fn(),
  pullsGet: vi.fn(),
  scanResultCreate: vi.fn(),
  autoResolveFixedFindings: vi.fn(),
  reopenReintroducedSecrets: vi.fn(),
}));

vi.mock("@/lib/armor/iq", () => ({
  iq: {
    evaluateFindings: (findings: Array<{ severity: string }>) =>
      findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH") ? "BLOCKED" : "PASS",
  },
}));

vi.mock("@/ai/flows/developer-receives-ai-security-explanations", () => ({
  developerReceivesAISecurityExplanations: mocks.explain,
}));

vi.mock("@/lib/github/app-auth", () => ({
  getGitHubAppCredentials: () => ({ appId: "1", privateKey: "key" }),
}));

vi.mock("@/lib/queue/scanQueue", () => ({
  updateScanJobProgress: mocks.updateScanJobProgress,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    findingTriage: { findMany: vi.fn().mockResolvedValue([]) },
    scanResult: {
      create: mocks.scanResultCreate,
    },
    pullRequest: {
      findFirst: vi.fn().mockResolvedValue({ id: "pr-1" }),
      upsert: vi.fn().mockResolvedValue({ id: "pr-1" }),
    },
    repository: {
      findFirst: vi.fn().mockResolvedValue({ id: "repo-1", userId: "user-1" }),
    },
    auditLog: {
      create: vi.fn().mockResolvedValue({}),
    },
  },
}));

vi.mock("@/lib/findings/auto-resolve", () => ({
  autoResolveFixedFindings: mocks.autoResolveFixedFindings,
  syncFindingLifecycle: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("@/lib/findings/secret-rotation", () => ({
  reopenReintroducedSecrets: mocks.reopenReintroducedSecrets,
}));

vi.mock("octokit", () => ({
  App: class {
    async getInstallationOctokit() {
      return {
        rest: {
          checks: { create: mocks.checksCreate },
          issues: {
            createComment: mocks.createComment,
            updateComment: mocks.updateComment,
            listComments: mocks.listComments,
          },
          repos: { getContent: mocks.getContent },
          pulls: { get: mocks.pullsGet },
        },
      };
    }
  },
}));

import { processScanJob } from "./scanEngine";
import type { ScanJobData } from "@/lib/queue/scanQueue";
import { parseSecureFlowConfig } from "./gate-config";

describe("Large PR diff chunking and PR comment skipped-files notice (#2508)", () => {
  const baseJobData = {
    repositoryId: "repo-1",
    repositoryFullName: "owner/repo",
    prNumber: 77,
    headSha: "deadbeef1234",
    installationId: 555,
    title: "Large PR chunking test",
    authorLogin: "dev-user",
    activePolicies: [
      { id: "p-1", name: "Default Policy", description: "Check security", severity: "HIGH" },
    ],
    customIgnores: [],
    customPlaceholders: [],
    baseBranch: "main",
    isPrivate: false,
  } as unknown as Omit<ScanJobData, "fileChanges" | "scanJobId">;

  let secureflowJsonContent: string | null = null;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.unstubAllEnvs();
    secureflowJsonContent = null;
    vi.stubEnv("SCAN_CHUNK_CONCURRENCY", "1");

    mocks.listComments.mockResolvedValue({ data: [] });
    mocks.createComment.mockResolvedValue({ data: { id: 901 } });
    mocks.checksCreate.mockResolvedValue({ data: { id: 902 } });
    mocks.updateScanJobProgress.mockResolvedValue(undefined);
    mocks.pullsGet.mockResolvedValue({
      data: {
        state: "open",
        head: { sha: "deadbeef1234" },
        base: { ref: "main", sha: "base000" },
        draft: false,
        labels: [],
      },
    });
    mocks.scanResultCreate.mockResolvedValue({ id: "scan-1" });
    mocks.autoResolveFixedFindings.mockResolvedValue({
      resolvedCount: 0,
      resolvedFingerprints: [],
    });
    mocks.reopenReintroducedSecrets.mockResolvedValue({ reopenedCount: 0 });
    mocks.explain.mockResolvedValue({ explanation: "Detailed remediation note." });

    mocks.getContent.mockImplementation(async ({ path }: { path: string }) => {
      if (path === ".secureflow.json" && secureflowJsonContent) {
        return {
          data: {
            content: Buffer.from(secureflowJsonContent, "utf8").toString("base64"),
          },
        };
      }
      throw new Error("Not found");
    });
  });

  it("parses configurable maxDiffSize and chunkSize from .secureflow.json", () => {
    const parsed = parseSecureFlowConfig(
      JSON.stringify({
        scanner: {
          maxDiffSize: 120000,
          chunkSize: 18000,
          maxChunkTokens: 4500,
        },
      }),
    );

    expect(parsed.maxDiffSize).toBe(120000);
    expect(parsed.chunkSize).toBe(18000);
    expect(parsed.maxChunkTokens).toBe(4500);
  });

  it("handles a small diff cleanly without skipped-file notices", async () => {
    mockCreate.mockResolvedValueOnce({
      choices: [{ message: { content: JSON.stringify({ findings: [] }) } }],
    });

    const result = await processScanJob({
      ...baseJobData,
      scanJobId: "job-small",
      fileChanges: [
        { filename: "src/small.ts", patch: "@@ -0,0 +1,2 @@\n+export const ok = 42;\n" },
      ],
    });

    expect(mockCreate).toHaveBeenCalledTimes(1);
    expect(result.vulnerabilitiesFound).toBe(0);
    expect(result.verdict).toBe("PASS");
    expect(result.skippedFiles ?? []).toEqual([]);
    expect(mocks.createComment).not.toHaveBeenCalled();
  });

  it("scans a chunked diff sequentially via config chunkSize and merges findings without duplicates", async () => {
    secureflowJsonContent = JSON.stringify({
      scanner: {
        chunkSize: 900,
        maxDiffSize: 50000,
      },
    });

    const duplicatedFinding = {
      type: "Vulnerability",
      severity: "HIGH",
      description: "Eval injection in handler",
      fileLocation: "src/chunk-a.ts",
      codeSnippet: "eval(req.body.code);",
      lineStart: 1,
      lineEnd: 1,
    };

    mockCreate
      .mockResolvedValueOnce({
        choices: [{ message: { content: JSON.stringify({ findings: [duplicatedFinding] }) } }],
      })
      .mockResolvedValueOnce({
        choices: [
          {
            message: {
              content: JSON.stringify({
                findings: [
                  duplicatedFinding,
                  {
                    type: "Vulnerability",
                    severity: "HIGH",
                    description: "Command execution in second chunk",
                    fileLocation: "src/chunk-b.ts",
                    codeSnippet: "exec(userCmd);",
                    lineStart: 1,
                    lineEnd: 1,
                  },
                ],
              }),
            },
          },
        ],
      });

    const pad = "+const padLine = 'padding_to_trigger_chunk_split_across_files';\n".repeat(10);
    const result = await processScanJob({
      ...baseJobData,
      scanJobId: "job-chunked",
      fileChanges: [
        { filename: "src/chunk-a.ts", patch: `@@ -0,0 +1,11 @@\n+eval(req.body.code);\n${pad}` },
        { filename: "src/chunk-b.ts", patch: `@@ -0,0 +1,11 @@\n+exec(userCmd);\n${pad}` },
      ],
    });

    expect(mockCreate).toHaveBeenCalledTimes(2);
    expect(result.vulnerabilitiesFound).toBe(2);
    expect(result.findings).toHaveLength(2);
    expect(result.skippedFiles ?? []).toEqual([]);
    const commentBody: string = mocks.createComment.mock.calls[0][0].body;
    expect(commentBody).toContain("src/chunk-a.ts");
    expect(commentBody).toContain("src/chunk-b.ts");
    expect(commentBody).not.toContain("file(s) were not scanned");
  });

  it("skips files over maxDiffSize and states the unscanned filenames in the PR comment", async () => {
    secureflowJsonContent = JSON.stringify({
      scanner: {
        maxDiffSize: 400,
        chunkSize: 1000,
      },
    });

    mockCreate.mockResolvedValue({
      choices: [{ message: { content: JSON.stringify({ findings: [] }) } }],
    });

    const pad = `+const filler = "padding_to_exceed_configured_max_diff_size";\n`.repeat(5);
    const result = await processScanJob({
      ...baseJobData,
      scanJobId: "job-over-limit",
      fileChanges: [
        { filename: "src/within-budget.ts", patch: `@@ -0,0 +1,5 @@\n${pad}` },
        { filename: "src/overflow-file.ts", patch: `@@ -0,0 +1,5 @@\n${pad}` },
      ],
    });

    expect(mockCreate).toHaveBeenCalledTimes(1);
    expect(result.skippedFiles).toEqual([
      { filename: "src/overflow-file.ts", reason: "max_diff_exceeded" },
    ]);

    const commentBody: string = mocks.createComment.mock.calls[0][0].body;
    expect(commentBody).toContain("file(s) were not scanned");
    expect(commentBody).toContain("src/overflow-file.ts");
    expect(commentBody).toContain("max_diff_exceeded");
  });
});
