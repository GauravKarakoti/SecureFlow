import { describe, it, expect, vi, beforeEach } from "vitest";

const { mockWebhookEvents, mockScanJobs, mockCompleteUpdateCalls } = vi.hoisted(() => ({
  mockWebhookEvents: new Map<string, { deliveryId: string; processedAt: Date | null }>(),
  mockScanJobs: new Map<string, any>(),
  mockCompleteUpdateCalls: [] as any[],
}));

vi.mock("bullmq", () => ({
  Worker: vi.fn().mockImplementation(function (this: any) {
    this.on = vi.fn();
  }),
  Queue: vi.fn().mockImplementation(function (this: any) {
    this.add = vi.fn();
  }),
  DelayedError: class DelayedError extends Error {},
}));

vi.mock("@/lib/queue/redis", () => ({ redis: { set: vi.fn(async () => "OK") } }));

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: {
      findFirst: vi.fn(async () => null),
    },
    webhookDelivery: {
      create: vi.fn(async () => ({})),
      deleteMany: vi.fn(async () => ({ count: 0 })),
    },
    webhookEvent: {
      findUnique: vi.fn(async ({ where }: any) => mockWebhookEvents.get(where.deliveryId) ?? null),
      upsert: vi.fn(async ({ create, update }: any) => {
        const rec = {
          deliveryId: create.deliveryId,
          processedAt: update?.processedAt ?? create.processedAt,
        };
        mockWebhookEvents.set(create.deliveryId, rec);
        return rec;
      }),
    },
    scanJob: {
      findUnique: vi.fn(async ({ where }: any) => mockScanJobs.get(where.id) ?? null),
      findFirst: vi.fn(async () => null),
      updateMany: vi.fn(async ({ where, data }: any) => {
        const row = mockScanJobs.get(where.id);
        if (!row) return { count: 0 };
        if (where.status && row.status !== where.status) return { count: 0 };
        if (where.processingToken && row.processingToken !== where.processingToken) {
          return { count: 0 };
        }
        Object.assign(row, data);
        mockCompleteUpdateCalls.push({ where, data });
        return { count: 1 };
      }),
    },
  },
}));

vi.mock("@/lib/scanner/check-run", () => ({
  SCAN_CHECK_NAME: "SecureFlow Scan",
  buildCheckRunDetailsUrl: vi.fn(),
  buildScanCheckRunOutput: vi.fn(),
  postScanCheckRun: vi.fn(),
  postScanErrorCheckRun: vi.fn(),
  postScanCancelledCheckRun: vi.fn(),
  postScanSkippedCheckRun: vi.fn(),
  postScanTimeoutCheckRun: vi.fn(),
  createCheckRunStageTracker: vi.fn(),
  isTimeoutCheckRunError: vi.fn(() => false),
}));
vi.mock("@/lib/armor/scanner", () => ({
  scanner: {
    scanPullRequest: vi.fn(async (files: Array<{ filename: string }>) =>
      files.length > 0 ? [{ ruleId: "hardcoded-secret", severity: "HIGH" }] : [],
    ),
  },
  parseSecureFlowIgnore: vi.fn(),
}));
vi.mock("@/lib/scanner/scanEngine", () => ({
  processScanJob: vi.fn(),
}));
vi.mock("@/lib/sbom/pull-request-manifests", () => ({
  handlePullRequestSynchronize: vi.fn(),
}));
vi.mock("@/ai/flows/developer-receives-ai-security-explanations", () => ({
  developerReceivesAISecurityExplanations: vi.fn(),
}));

import prisma from "@/lib/prisma";
import { executeWebhookJob } from "@/lib/queue/webhook-processor";
import { SCM_PULL_REQUEST_EVENT } from "@/lib/queue/webhook-scan-job";

describe("webhook-processor executeWebhookJob SCM integration (#2931)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockWebhookEvents.clear();
    mockScanJobs.clear();
    mockCompleteUpdateCalls.length = 0;
  });

  it("claims and completes a queued scm_pull_request ScanJob end-to-end without GitHub installation", async () => {
    mockScanJobs.set("sj-scm-1", {
      id: "sj-scm-1",
      deliveryId: "bitbucket:uuid-e2e-1",
      repositoryFullName: "acme/bb-repo",
      prNumber: 9,
      headSha: "sha999",
      commitKey: "pr:bitbucket:acme/bb-repo#9@sha999",
      status: "PENDING",
      attempts: 0,
      maxAttempts: 3,
      createdAt: new Date(),
    });

    await executeWebhookJob({
      id: "delivery-bitbucket:uuid-e2e-1",
      timestamp: Date.now(),
      data: {
        event: SCM_PULL_REQUEST_EVENT,
        deliveryId: "bitbucket:uuid-e2e-1",
        correlationId: "corr-e2e-1",
        scanJobId: "sj-scm-1",
        payload: {
          provider: "bitbucket",
          rawEvent: "pullrequest:created",
          normalized: {
            provider: "bitbucket",
            action: "opened",
            prNumber: 9,
            title: "Add webhook queue",
            repositorySlug: "acme/bb-repo",
            headSha: "sha999",
            sourceBranch: "feat/queue",
            baseBranch: "main",
            author: "dev",
          },
        },
      },
    } as any);

    expect((prisma as any).webhookEvent.findUnique).toHaveBeenCalledTimes(1);
    expect((prisma as any).scanJob.findUnique).toHaveBeenCalled();
    expect((prisma as any).scanJob.updateMany).toHaveBeenCalled();
    expect(mockCompleteUpdateCalls).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ data: expect.objectContaining({ status: "RUNNING" }) }),
        expect.objectContaining({ data: expect.objectContaining({ status: "DONE" }) }),
      ]),
    );
    expect(mockScanJobs.get("sj-scm-1").status).toBe("DONE");
    expect(mockWebhookEvents.get("bitbucket:uuid-e2e-1")?.processedAt).toBeInstanceOf(Date);
  });

  it("scans inline fileChanges for a queued GitLab scm_pull_request and records vulnerabilitiesFound", async () => {
    mockScanJobs.set("sj-scm-gl-1", {
      id: "sj-scm-gl-1",
      deliveryId: "gitlab:uuid-gl-e2e-1",
      repositoryFullName: "acme/gl-repo",
      prNumber: 15,
      headSha: "sha1515",
      commitKey: "pr:gitlab:acme/gl-repo#15@sha1515",
      status: "PENDING",
      attempts: 0,
      maxAttempts: 3,
      createdAt: new Date(),
    });

    await executeWebhookJob({
      id: "delivery-gitlab:uuid-gl-e2e-1",
      timestamp: Date.now(),
      data: {
        event: SCM_PULL_REQUEST_EVENT,
        deliveryId: "gitlab:uuid-gl-e2e-1",
        correlationId: "corr-gl-e2e-1",
        scanJobId: "sj-scm-gl-1",
        payload: {
          provider: "gitlab",
          rawEvent: "Merge Request Hook",
          fileChanges: [{ filename: "src/config.ts", patch: "+const apiKey = 'sk-live-123';" }],
          normalized: {
            provider: "gitlab",
            action: "synchronize",
            prNumber: 15,
            title: "Add config",
            repositorySlug: "acme/gl-repo",
            headSha: "sha1515",
            sourceBranch: "feat/config",
            baseBranch: "main",
            author: "alice",
          },
        },
      },
    } as any);

    expect(mockScanJobs.get("sj-scm-gl-1").status).toBe("DONE");
    expect(mockScanJobs.get("sj-scm-gl-1").vulnerabilitiesFound).toBe(1);
    expect(mockWebhookEvents.get("gitlab:uuid-gl-e2e-1")?.processedAt).toBeInstanceOf(Date);
  });
});
