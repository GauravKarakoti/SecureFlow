import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  SCM_PULL_REQUEST_EVENT,
  enqueueWebhookScanJob,
  extractWebhookCommitTarget,
  type ScanJobDbClient,
  type ScanJobRecord,
} from "@/lib/queue/webhook-scan-job";
import { executeScmWebhookJob } from "./scm-worker";
import { getLatestPullRequestHeadSync } from "@/lib/scanner/pull-request-head";

const mockRecordWebhookDelivery = vi.hoisted(() => vi.fn(async () => true));

vi.mock("@/lib/webhooks/delivery-recorder", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/webhooks/delivery-recorder")>();
  return {
    ...actual,
    recordWebhookDelivery: mockRecordWebhookDelivery,
  };
});

function createInMemoryScanJobDb(): ScanJobDbClient {
  const rows: ScanJobRecord[] = [];
  let seq = 1;
  return {
    scanJob: {
      findFirst: async ({ where }: any) => {
        const statuses: string[] = where?.status?.in ?? [];
        return (
          rows.find(
            (r) =>
              (!where?.commitKey || r.commitKey === where.commitKey) &&
              (statuses.length === 0 || statuses.includes(r.status)),
          ) ?? null
        );
      },
      findUnique: async ({ where }: any) => rows.find((r) => r.id === where.id) ?? null,
      findMany: async () => rows,
      create: async ({ data }: any) => {
        const rec: ScanJobRecord = {
          id: `sj-${seq++}`,
          status: "PENDING",
          attempts: 0,
          maxAttempts: 3,
          queuedAt: new Date(),
          createdAt: new Date(),
          updatedAt: new Date(),
          ...data,
        };
        rows.push(rec);
        return rec;
      },
      updateMany: async () => ({ count: 0 }),
    },
  };
}

describe("SCM webhook worker & commit target scoping (#2931)", () => {
  const log = {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("extracts provider-scoped commitKeys across Bitbucket and GitLab without colliding with GitHub", async () => {
    const db = createInMemoryScanJobDb();

    const ghTarget = extractWebhookCommitTarget("pull_request", {
      action: "opened",
      repository: { full_name: "acme/shared-repo" },
      pull_request: { number: 7, head: { sha: "sha-shared" } },
    });
    const bbTarget = extractWebhookCommitTarget("pullrequest:created", {
      repository: { full_name: "acme/shared-repo" },
      pullrequest: {
        id: 7,
        source: { branch: { name: "feat" }, commit: { hash: "sha-shared" } },
        destination: { branch: { name: "main" } },
      },
    });
    const glTarget = extractWebhookCommitTarget(SCM_PULL_REQUEST_EVENT, {
      provider: "gitlab",
      rawEvent: "Merge Request Hook",
      normalized: {
        provider: "gitlab",
        action: "opened",
        prNumber: 7,
        title: "MR",
        repositorySlug: "acme/shared-repo",
        headSha: "sha-shared",
        sourceBranch: "feat",
        baseBranch: "main",
        author: "alice",
      },
    });

    expect(ghTarget.commitKey).toBe("pr:acme/shared-repo#7@sha-shared");
    expect(bbTarget.commitKey).toBe("pr:bitbucket:acme/shared-repo#7@sha-shared");
    expect(glTarget.commitKey).toBe("pr:gitlab:acme/shared-repo#7@sha-shared");

    const bbJob = await enqueueWebhookScanJob({
      deliveryId: "bitbucket:uuid-1",
      event: "pullrequest:created",
      payload: {
        repository: { full_name: "acme/shared-repo" },
        pullrequest: {
          id: 7,
          source: { branch: { name: "feat" }, commit: { hash: "sha-shared" } },
          destination: { branch: { name: "main" } },
        },
      },
      db,
    });
    const glJob = await enqueueWebhookScanJob({
      deliveryId: "gitlab:uuid-2",
      event: "Merge Request Hook",
      payload: {
        project: { path_with_namespace: "acme/shared-repo" },
        object_attributes: {
          iid: 7,
          action: "open",
          last_commit: { id: "sha-shared" },
        },
      },
      db,
    });

    expect(bbJob.created).toBe(true);
    expect(glJob.created).toBe(true);
    expect(bbJob.scanJob.id).not.toBe(glJob.scanJob.id);
  });

  it("processes normalized Bitbucket PR job cleanly without requiring GitHub installation ID", async () => {
    const mockDb = {
      repository: {
        findFirst: vi.fn(async () => ({ id: "repo-bb-1", userId: "user-1" })),
      },
      auditLog: {
        create: vi.fn(async () => ({})),
      },
    };

    const result = await executeScmWebhookJob({
      deliveryId: "bitbucket:uuid-10",
      correlationId: "corr-10",
      log,
      db: mockDb,
      redisClient: null,
      payload: {
        provider: "bitbucket",
        rawEvent: "pullrequest:created",
        normalized: {
          provider: "bitbucket",
          action: "opened",
          prNumber: 12,
          title: "Add OAuth",
          repositorySlug: "acme/core-service",
          headSha: "11223344",
          sourceBranch: "feat/oauth",
          baseBranch: "main",
          author: "bob",
        },
      },
    });

    expect(result).toMatchObject({
      dbRepoId: "repo-bb-1",
      scannedFiles: 0,
      vulnerabilitiesFound: 0,
    });
    expect(getLatestPullRequestHeadSync("bitbucket:acme/core-service", 12)).toBe("11223344");
    expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
      expect.objectContaining({
        deliveryId: "bitbucket:uuid-10",
        outcome: "ignored",
        reasonCode: "NO_DIFF_CHANGES",
      }),
    );
    expect(mockDb.auditLog.create).toHaveBeenCalledTimes(1);
  });

  it("scans pre-extracted fileChanges on SCM job payload and returns vulnerability count", async () => {
    const scanPullRequest = vi.fn(async () => [{ ruleId: "sql-inj" }, { ruleId: "xss" }] as any[]);
    const result = await executeScmWebhookJob({
      deliveryId: "gitlab:uuid-11",
      correlationId: "corr-11",
      log,
      db: { repository: { findFirst: vi.fn(async () => null) } },
      redisClient: null,
      scanPullRequest,
      payload: {
        provider: "gitlab",
        rawEvent: "Merge Request Hook",
        fileChanges: [{ filename: "src/app.ts", patch: "+const q = req.query.sql;" }],
        normalized: {
          provider: "gitlab",
          action: "synchronize",
          prNumber: 42,
          title: "MR 42",
          repositorySlug: "acme/gl-api",
          headSha: "deadbeef",
          sourceBranch: "fix/gl",
          baseBranch: "main",
          author: "alice",
        },
      },
    });

    expect(scanPullRequest).toHaveBeenCalledTimes(1);
    expect(result.scannedFiles).toBe(1);
    expect(result.vulnerabilitiesFound).toBe(2);
    expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
      expect.objectContaining({
        deliveryId: "gitlab:uuid-11",
        outcome: "scanned",
        reasonCode: "SCANNED",
      }),
    );
  });

  it("throws descriptive error when normalized SCM payload is malformed", async () => {
    await expect(
      executeScmWebhookJob({
        deliveryId: "gitlab:bad-1",
        log,
        payload: { provider: "gitlab", rawEvent: "Merge Request Hook" },
      }),
    ).rejects.toThrow("Invalid normalized SCM PR payload");
  });
});
