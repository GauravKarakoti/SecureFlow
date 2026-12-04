import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("@/lib/armor/scanner", () => ({
  scanner: {
    scanPullRequest: vi.fn().mockResolvedValue([]),
  },
}));

vi.mock("@/lib/redis", () => ({
  redis: null,
}));

vi.mock("@/lib/repositories/health-service", () => ({
  recalculateRepositoryGradeAfterScan: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("octokit", () => ({
  App: class MockApp {},
  Octokit: class MockOctokit {
    static plugin() {
      return this;
    }
  },
}));

vi.mock("@/lib/github/app-auth", () => ({
  getGitHubAppCredentials: () => ({ appId: "1", privateKey: "key" }),
}));

import {
  DEFAULT_BASELINE_MAX_FILE_BYTES,
  DEFAULT_BASELINE_MAX_TOTAL_BYTES,
  executeBaselineScan,
  fetchDefaultBranchFiles,
  filterBaselineFilesWithinBudget,
  isTextFileContent,
} from "./baseline-scanner";
import { executeBaselineWebhookEvent, queueBaselineScansForRepositories } from "./baseline-install";
import {
  checkAndConsumeBaselineRerunRateLimit,
  resetBaselineRerunRateLimitForTest,
} from "./rate-limit";

describe("Baseline Repository Scanning (#2404)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetBaselineRerunRateLimitForTest();
  });

  describe("installation and installation_repositories queueing", () => {
    it("queues default-branch baseline scans when repositories are connected", async () => {
      const enqueued: Array<{ data: any; opts: any }> = [];
      const res = await queueBaselineScansForRepositories({
        repositories: [
          { id: 101, full_name: "acme/web", default_branch: "main" },
          { id: 102, full_name: "acme/api", default_branch: "develop" },
        ],
        installationId: 777,
        correlationId: "corr-install-1",
        deliveryId: "del-install-1",
        enqueueJob: async (data, opts) => {
          enqueued.push({ data, opts });
        },
      });

      expect(res.queued).toEqual(["acme/web", "acme/api"]);
      expect(res.failed).toEqual([]);
      expect(enqueued).toHaveLength(2);
      expect(enqueued[0].data.event).toBe("baseline_scan");
      expect(enqueued[0].data.payload.repository.default_branch).toBe("main");
      expect(enqueued[1].data.payload.repository.default_branch).toBe("develop");
    });

    it("executes baseline webhook event without a PR and forwards default branch", async () => {
      const mockRepo = {
        id: "repo-101",
        githubId: BigInt(101),
        fullName: "acme/web",
        isActive: true,
      };
      const mockDb: any = {
        repository: {
          findUnique: vi.fn().mockResolvedValue(mockRepo),
        },
      };
      const fakeOctokit = {
        rest: {
          repos: {
            get: vi.fn().mockResolvedValue({ data: { default_branch: "trunk" } }),
          },
        },
      };
      const runBaselineScan = vi.fn().mockResolvedValue({
        scanResultId: "sr-baseline-1",
        status: "COMPLETED",
        scannedFiles: 3,
        findingsFound: 1,
        policyDecision: "REVIEW",
        riskScore: 40,
        findings: [
          { type: "Secret", severity: "HIGH", fileLocation: ".env.example", source: "BASELINE" },
        ],
      });

      const result = await executeBaselineWebhookEvent({
        payload: {
          installation: { id: 777 },
          repository: { id: 101, full_name: "acme/web" },
        },
        installationId: 777,
        db: mockDb,
        getInstallationOctokit: async () => fakeOctokit,
        runBaselineScan,
      });

      expect(result?.findingsFound).toBe(1);
      expect(fakeOctokit.rest.repos.get).toHaveBeenCalledWith({ owner: "acme", repo: "web" });
      expect(runBaselineScan).toHaveBeenCalledWith(
        expect.objectContaining({
          repositoryId: "repo-101",
          repositoryFullName: "acme/web",
          defaultBranch: "trunk",
          force: true,
        }),
      );
    });
  });

  describe("text-only filtering, exclusions, and file/size budget", () => {
    it("identifies binary extensions and binary payloads as non-text", () => {
      expect(isTextFileContent("logo.png", "PNG")).toBe(false);
      expect(isTextFileContent("app.wasm", "asm")).toBe(false);
      expect(isTextFileContent("blob.dat", "hello\u0000world")).toBe(false);
      expect(isTextFileContent("src/index.ts", "export const ok = true;\n")).toBe(true);
    });

    it("enforces per-file and total byte budgets alongside exclusions and text check", () => {
      const filtered = filterBaselineFilesWithinBudget(
        [
          { filename: "src/secret.ts", content: "const k = '123456';" },
          { filename: "node_modules/pkg/index.js", content: "ignored" },
          { filename: "assets/banner.png", content: "fakepng" },
          { filename: "data/huge.txt", content: "a".repeat(2500) },
          { filename: "src/second.ts", content: "b".repeat(1200) },
          { filename: "src/over-budget.ts", content: "c".repeat(1200) },
        ],
        {
          fileLimit: 10,
          maxFileBytes: 2048,
          maxTotalBytes: 2048,
        },
      );

      expect(filtered.files.map((f) => f.filename)).toEqual(["src/secret.ts", "src/second.ts"]);
      expect(filtered.skippedIgnoredFiles).toBe(1);
      expect(filtered.skippedBinaryFiles).toBe(1);
      expect(filtered.skippedOversizedFiles).toBe(1);
      expect(filtered.skippedBudgetFiles).toBe(1);
      expect(filtered.totalBytesScanned).toBeLessThanOrEqual(2048);
      expect(filtered.truncated).toBe(true);
    });

    it("skips oversized blobs and .secureflowignore paths during fetchDefaultBranchFiles", async () => {
      expect(DEFAULT_BASELINE_MAX_FILE_BYTES).toBe(100 * 1024);
      expect(DEFAULT_BASELINE_MAX_TOTAL_BYTES).toBe(1024 * 1024);

      const getContent = vi.fn().mockImplementation(async ({ path }: { path: string }) => {
        if (path === ".secureflowignore") {
          return { data: { content: "ignored-dir/**\n", encoding: "utf-8" } };
        }
        return { data: { content: `// ${path}\nconst ok = 1;`, encoding: "utf-8" } };
      });

      const client = {
        rest: {
          git: {
            getTree: vi.fn().mockResolvedValue({
              data: {
                tree: [
                  { type: "blob", path: ".secureflowignore", size: 20 },
                  { type: "blob", path: "assets/photo.png", size: 500 },
                  { type: "blob", path: "ignored-dir/file.ts", size: 100 },
                  { type: "blob", path: "big-bundle.json", size: 250_000 },
                  { type: "blob", path: "src/app.ts", size: 200 },
                ],
              },
            }),
          },
          repos: { getContent },
        },
      };

      const files = await fetchDefaultBranchFiles(client, {
        owner: "acme",
        repo: "web",
        defaultBranch: "main",
        fileLimit: 20,
        maxFileBytes: 4096,
        maxTotalBytes: 16384,
      });

      expect(files.map((f) => f.filename)).toEqual(["src/app.ts"]);
      // Only .secureflowignore and src/app.ts should be downloaded
      expect(getContent).toHaveBeenCalledTimes(2);
    });

    it("stores findings tagged with source=BASELINE and prNumber=0 without triggering PR checks", async () => {
      const mockDb: any = {
        repository: {
          findUnique: vi.fn().mockResolvedValue({
            id: "repo-baseline-e2e",
            githubId: BigInt(555),
            fullName: "acme/service",
            baselineScanEnabled: false,
            baselineFileLimit: 50,
          }),
          update: vi.fn().mockResolvedValue({}),
        },
        pullRequest: {
          upsert: vi.fn().mockResolvedValue({ id: "pr-zero-1" }),
        },
        scanResult: {
          create: vi.fn().mockImplementation(async ({ data }) => ({
            id: "sr-e2e-1",
            policyDecision: data.policyDecision,
            riskScore: data.riskScore,
          })),
        },
      };

      const res = await executeBaselineScan({
        repositoryId: "repo-baseline-e2e",
        repositoryFullName: "acme/service",
        defaultBranch: "main",
        force: true,
        db: mockDb,
        files: [
          {
            filename: ".github/workflows/ci.yml",
            content:
              "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    permissions: write-all\n    steps:\n      - uses: actions/checkout@v4\n",
          },
          {
            filename: "logo.png",
            content: "PNG-binary",
          },
        ],
      });

      expect(res.scannedFiles).toBe(1);
      expect(res.skippedBinaryFiles).toBe(1);
      expect(res.findingsFound).toBeGreaterThanOrEqual(1);
      expect(res.findings[0].source).toBe("BASELINE");
      expect(res.findings[0].tag).toBe("BASELINE");
      expect((res.findings[0] as { isBaseline?: boolean }).isBaseline).toBe(true);
      const createCall = mockDb.scanResult.create.mock.calls[0][0];
      expect(createCall.data.scanType).toBe("BASELINE");
      expect(createCall.data.findings.create[0].source).toBe("BASELINE");
    });
  });

  describe("per-repository re-run rate limit", () => {
    it("rate limits repeated baseline re-runs per repository without blocking other repos", async () => {
      let nowMs = 1_700_000_000_000;
      const first = await checkAndConsumeBaselineRerunRateLimit("repo-a", {
        cooldownMs: 60_000,
        now: () => nowMs,
        redisClient: null,
      });
      expect(first.allowed).toBe(true);

      const second = await checkAndConsumeBaselineRerunRateLimit("repo-a", {
        cooldownMs: 60_000,
        now: () => nowMs + 10_000,
        redisClient: null,
      });
      expect(second.allowed).toBe(false);
      expect(second.retryAfterSeconds).toBe(50);

      // Separate repository is unaffected
      const otherRepo = await checkAndConsumeBaselineRerunRateLimit("repo-b", {
        cooldownMs: 60_000,
        now: () => nowMs + 10_000,
        redisClient: null,
      });
      expect(otherRepo.allowed).toBe(true);

      // Cooldown expires cleanly
      nowMs += 61_000;
      const afterCooldown = await checkAndConsumeBaselineRerunRateLimit("repo-a", {
        cooldownMs: 60_000,
        now: () => nowMs,
        redisClient: null,
      });
      expect(afterCooldown.allowed).toBe(true);
    });
  });
});
