import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  executePostMergePushScan,
  parsePushEventContext,
  fetchPushDiffFiles,
  wasDiffAlreadyScannedInPr,
  POST_MERGE_TAG,
  POST_MERGE_SCAN_TYPE,
  POST_MERGE_PR_NUMBER,
  type PushWebhookPayload,
  type PostMergeOctokitClient,
} from "./post-merge";

function makePushPayload(overrides: Partial<PushWebhookPayload> = {}): PushWebhookPayload {
  return {
    ref: "refs/heads/main",
    before: "1111111111111111111111111111111111111111",
    after: "2222222222222222222222222222222222222222",
    deleted: false,
    commits: [
      {
        id: "2222222222222222222222222222222222222222",
        message: "feat: merge security module (#42)",
      },
    ],
    head_commit: {
      id: "2222222222222222222222222222222222222222",
      message: "feat: merge security module (#42)",
    },
    repository: {
      id: 1001,
      name: "secureflow-demo",
      full_name: "acme/secureflow-demo",
      default_branch: "main",
      owner: { login: "acme" },
    },
    installation: { id: 777 },
    sender: { id: 55, login: "octocat" },
    ...overrides,
  };
}

function makeOctokitMock(
  overrides: {
    compareFiles?: Array<{ filename: string; status?: string; patch?: string }>;
    commitFiles?: Array<{ filename: string; status?: string; patch?: string }>;
    prFiles?: Array<{ filename: string; status?: string; patch?: string }>;
    associatedPrs?: Array<{ number: number }>;
    secureFlowJson?: string | null;
  } = {},
): PostMergeOctokitClient & {
  issuesCreateComment: ReturnType<typeof vi.fn>;
  pullsCreateReview: ReturnType<typeof vi.fn>;
} {
  const issuesCreateComment = vi.fn();
  const pullsCreateReview = vi.fn();

  return {
    issuesCreateComment,
    pullsCreateReview,
    rest: {
      repos: {
        getContent: vi.fn(async ({ path }) => {
          if (path === ".secureflow.json" && overrides.secureFlowJson) {
            return {
              data: {
                content: Buffer.from(overrides.secureFlowJson, "utf8").toString("base64"),
              },
            };
          }
          const err: any = new Error("Not Found");
          err.status = 404;
          throw err;
        }),
        compareCommits: vi.fn(async () => ({
          data: {
            files: overrides.compareFiles ?? [
              {
                filename: "src/auth.ts",
                status: "modified",
                patch:
                  "@@ -1,2 +1,3 @@\n const ok = true;\n+const secret = 'ghp_1234567890abcdef';",
              },
            ],
          },
        })),
        getCommit: vi.fn(async () => ({
          data: { files: overrides.commitFiles ?? [] },
        })),
        listPullRequestsAssociatedWithCommit: vi.fn(async () => ({
          data: overrides.associatedPrs ?? [],
        })),
      },
      pulls: {
        listFiles: vi.fn(async () => ({
          data: overrides.prFiles ?? [],
        })),
      },
      issues: {
        createComment: issuesCreateComment,
      },
    } as any,
  };
}

function makeDbMock(
  overrides: {
    repo?: any;
    existingPr?: any;
    existingHeadScan?: any;
    storedInputs?: any[];
  } = {},
) {
  const repo =
    overrides.repo !== undefined
      ? overrides.repo
      : {
          id: "repo-db-1",
          githubId: BigInt(1001),
          fullName: "acme/secureflow-demo",
          owner: "acme",
          userId: "user-1",
          isActive: true,
        };

  return {
    repository: {
      findUnique: vi.fn(async () => repo),
    },
    user: {
      findUnique: vi.fn(async () => ({
        id: "user-1",
        slackWebhookUrl: "https://hooks.slack.com/services/T000/B000/XXXX",
      })),
    },
    pullRequest: {
      findFirst: vi.fn(async () => overrides.existingPr ?? null),
      upsert: vi.fn(async ({ create }: any) => ({
        id: "pr-post-merge-container",
        ...create,
      })),
    },
    scanResult: {
      findFirst: vi.fn(async () => overrides.existingHeadScan ?? null),
      create: vi.fn(async ({ data }: any) => ({
        id: "scan-pm-1",
        ...data,
      })),
    },
    storedScanInput: {
      findFirst: vi.fn(async () => overrides.storedInputs?.[0] ?? null),
      findMany: vi.fn(async () => overrides.storedInputs ?? []),
    },
    findingTriage: {
      findMany: vi.fn(async () => []),
    },
    auditLog: {
      create: vi.fn(async ({ data }: any) => data),
    },
  };
}

describe("post-merge default-branch push scanning (#2167)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("parsePushEventContext", () => {
    it("accepts pushes to the default branch", () => {
      const ctx = parsePushEventContext(makePushPayload());
      expect(ctx.isDefaultBranch).toBe(true);
      expect(ctx.defaultBranch).toBe("main");
      expect(ctx.beforeSha).toBe("1111111111111111111111111111111111111111");
      expect(ctx.afterSha).toBe("2222222222222222222222222222222222222222");
    });

    it("rejects non-default branch pushes, tags, and branch deletions", () => {
      expect(
        parsePushEventContext(makePushPayload({ ref: "refs/heads/feature/x" })).isDefaultBranch,
      ).toBe(false);
      expect(parsePushEventContext(makePushPayload({ ref: "refs/tags/v1.0.0" })).reason).toBe(
        "non_branch_ref",
      );
      expect(parsePushEventContext(makePushPayload({ deleted: true })).reason).toBe("deleted");
    });
  });

  describe("opt-in gating and branch filtering", () => {
    it("skips scanning pushes to the default branch when the repository has NOT opted in", async () => {
      const octokit = makeOctokitMock({
        secureFlowJson: JSON.stringify({ gate: { blockOn: "HIGH" } }),
      });
      const db = makeDbMock();
      const runScan = vi.fn();
      const recordDelivery = vi.fn(async () => true);

      const res = await executePostMergePushScan({
        payload: makePushPayload(),
        octokit,
        installationId: 777,
        deliveryId: "deliv-disabled",
        deps: {
          db,
          runScan,
          recordDelivery,
          env: {},
        },
      });

      expect(res.status).toBe("disabled");
      expect(runScan).not.toHaveBeenCalled();
      expect(db.scanResult.create).not.toHaveBeenCalled();
      expect(recordDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "push",
          outcome: "ignored",
          reasonCode: "POST_MERGE_DISABLED",
        }),
      );
    });

    it("ignores non-default branch pushes even when postMergeScan is enabled", async () => {
      const octokit = makeOctokitMock({
        secureFlowJson: JSON.stringify({ postMergeScan: true }),
      });
      const db = makeDbMock();
      const runScan = vi.fn();

      const res = await executePostMergePushScan({
        payload: makePushPayload({ ref: "refs/heads/feature/test" }),
        octokit,
        installationId: 777,
        deps: { db, runScan, recordDelivery: vi.fn(async () => true) },
      });

      expect(res.status).toBe("ignored");
      expect(res.reason).toBe("non_default_branch");
      expect(runScan).not.toHaveBeenCalled();
    });
  });

  describe("deduplication of already-scanned identical PR diffs", () => {
    it("skips commits whose diff matches the associated PR scan", async () => {
      const identicalPatch = "@@ -1,2 +1,3 @@\n const safe = 1;\n+const x = 2;";
      const octokit = makeOctokitMock({
        secureFlowJson: JSON.stringify({ postMergeScan: true }),
        compareFiles: [{ filename: "src/app.ts", status: "modified", patch: identicalPatch }],
        prFiles: [{ filename: "src/app.ts", status: "modified", patch: identicalPatch }],
      });
      const db = makeDbMock({
        existingPr: {
          id: "pr-42",
          prNumber: 42,
          scans: [{ id: "scan-42", scanType: "PR", headSha: "pr-head-sha" }],
        },
      });
      const runScan = vi.fn();
      const recordDelivery = vi.fn(async () => true);

      const res = await executePostMergePushScan({
        payload: makePushPayload(),
        octokit,
        installationId: 777,
        deliveryId: "deliv-dup",
        deps: { db, runScan, recordDelivery },
      });

      expect(res.status).toBe("skipped_duplicate");
      expect(res.matchedPrNumber).toBe(42);
      expect(runScan).not.toHaveBeenCalled();
      expect(db.scanResult.create).not.toHaveBeenCalled();
      expect(db.auditLog.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            action: "POST_MERGE_SCAN_SKIPPED",
            decision: "SKIPPED",
          }),
        }),
      );
      expect(recordDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          outcome: "ignored",
          reasonCode: "DIFF_ALREADY_SCANNED",
        }),
      );
    });

    it("detects identical diffs via StoredScanInput when commit messages omit PR numbers", async () => {
      const patch = "@@ -10,1 +10,2 @@\n return ok;\n+log.info('done');";
      const pushFiles = [{ filename: "src/index.ts", patch }];
      const octokit = makeOctokitMock();
      const db = makeDbMock({
        storedInputs: [
          {
            filesJson: JSON.stringify(pushFiles),
            pullRequest: { prNumber: 88 },
          },
        ],
      });

      const dup = await wasDiffAlreadyScannedInPr({
        octokit,
        db,
        repositoryId: "repo-db-1",
        owner: "acme",
        repo: "secureflow-demo",
        afterSha: "3333333333333333333333333333333333333333",
        pushFiles,
        commits: [{ id: "33333333", message: "squash commit without pr ref" }],
      });

      expect(dup).toEqual({
        matched: true,
        reason: "stored_scan_input_identical",
        matchedPrNumber: 88,
      });
    });

    it("falls back to getCommit when before SHA is zero SHA (initial branch push)", async () => {
      const octokit = makeOctokitMock({
        commitFiles: [
          { filename: "init.ts", status: "added", patch: "@@ -0,0 +1 @@\n+export {};" },
        ],
      });
      const files = await fetchPushDiffFiles(octokit, {
        owner: "acme",
        repo: "secureflow-demo",
        beforeSha: "0000000000000000000000000000000000000000",
        afterSha: "4444444444444444444444444444444444444444",
      });
      expect(files).toHaveLength(1);
      expect(files[0].filename).toBe("init.ts");
    });
  });

  describe("post-merge scan execution, tagging, notifications, and closed PR silence", () => {
    it("scans default branch pushes with modified merge/squash diffs, tags findings POST_MERGE, notifies channels, and never comments on closed PRs", async () => {
      const prPatch = "@@ -1,2 +1,2 @@\n const safe = 1;";
      const mergedPatch =
        "@@ -1,2 +1,3 @@\n const safe = 1;\n+const apiKey = 'sk_live_postmerge123456';";

      const octokit = makeOctokitMock({
        secureFlowJson: JSON.stringify({
          gate: { blockOn: "HIGH", reviewOn: "MEDIUM" },
          postMerge: { enabled: true },
        }),
        compareFiles: [{ filename: "src/config.ts", status: "modified", patch: mergedPatch }],
        prFiles: [{ filename: "src/config.ts", status: "modified", patch: prPatch }],
      });
      const db = makeDbMock({
        existingPr: {
          id: "pr-42",
          prNumber: 42,
          scans: [{ id: "scan-42", scanType: "PR", headSha: "older-pr-head" }],
        },
      });

      const runScan = vi.fn(async () => ({
        findings: [
          {
            type: "SECRET",
            severity: "CRITICAL",
            description: "Hardcoded secret introduced during merge resolution",
            fileLocation: "src/config.ts",
            lineStart: 2,
            lineEnd: 2,
            codeSnippet: "const apiKey = '[REDACTED_BY_THE_PROFESSOR]';",
            explanation: "A secret landed on main.",
            remediation: "Move secret to env vars.",
          },
        ],
      }));
      const notifySlack = vi.fn(async () => true);
      const dispatchChatAlert = vi.fn(async () => ({ alerted: true, count: 1 }));
      const notifyBlocked = vi.fn(async () => ({
        slackSent: true,
        teamsSent: true,
        deduplicated: false,
      }));
      const dispatchOutbound = vi.fn(async () => []);
      const emitVoiceAlert = vi.fn();
      const recordDelivery = vi.fn(async () => true);

      const res = await executePostMergePushScan({
        payload: makePushPayload(),
        octokit,
        installationId: 777,
        deliveryId: "deliv-pm-scan",
        correlationId: "corr-pm-1",
        deps: {
          db,
          runScan,
          notifySlack,
          dispatchChatAlert,
          notifyBlocked,
          dispatchOutbound,
          emitVoiceAlert,
          recordDelivery,
        },
      });

      expect(res.status).toBe("scanned");
      expect(res.decision).toBe("BLOCKED");
      expect(res.findingsCount).toBe(1);
      expect(res.taggedFindings?.[0].tag).toBe(POST_MERGE_TAG);

      // Scanner must run with report: false & persist: false so no PR comments are ever posted
      expect(runScan).toHaveBeenCalledWith(
        expect.objectContaining({
          prNumber: POST_MERGE_PR_NUMBER,
          headSha: "2222222222222222222222222222222222222222",
        }),
        expect.objectContaining({ report: false, persist: false }),
      );
      expect(octokit.issuesCreateComment).not.toHaveBeenCalled();
      expect(octokit.pullsCreateReview).not.toHaveBeenCalled();

      // Persisted under ScanType POST_MERGE with tag POST_MERGE on every Finding row
      expect(db.scanResult.create).toHaveBeenCalledWith({
        data: expect.objectContaining({
          scanType: POST_MERGE_SCAN_TYPE,
          headSha: "2222222222222222222222222222222222222222",
          findings: {
            create: [
              expect.objectContaining({
                tag: POST_MERGE_TAG,
                fileLocation: "src/config.ts",
                severity: "CRITICAL",
              }),
            ],
          },
        }),
      });

      // Notifies configured channels
      expect(notifySlack).toHaveBeenCalledOnce();
      expect(dispatchChatAlert).toHaveBeenCalledOnce();
      expect(notifyBlocked).toHaveBeenCalledOnce();
      expect(dispatchOutbound).toHaveBeenCalledWith(
        "user-1",
        "scan.completed",
        expect.any(Function),
      );
      expect(dispatchOutbound).toHaveBeenCalledWith("user-1", "scan.blocked", expect.any(Function));
      expect(dispatchOutbound).toHaveBeenCalledWith(
        "user-1",
        "finding.created",
        expect.any(Function),
      );
      expect(emitVoiceAlert).toHaveBeenCalledOnce();
      expect(recordDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "push",
          outcome: "scanned",
          reasonCode: "SCANNED",
        }),
      );
    });
  });
});
