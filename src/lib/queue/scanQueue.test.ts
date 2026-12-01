import { describe, it, expect, vi, beforeEach } from "vitest";

// Use vi.hoisted to create mocks that survive vi.mock hoisting
const { mockQueueInstance, MockQueue, mockPrisma } = vi.hoisted(() => {
  const mockQueueInstance = {
    add: vi.fn().mockResolvedValue({ id: "test-job-id" }),
    getJob: vi.fn(),
    getWaitingCount: vi.fn().mockResolvedValue(0),
    getActiveCount: vi.fn().mockResolvedValue(1),
    getCompletedCount: vi.fn().mockResolvedValue(10),
    getFailedCount: vi.fn().mockResolvedValue(1),
    getDelayedCount: vi.fn().mockResolvedValue(0),
  };

  class MockQueue {
    constructor() {
      Object.assign(this, mockQueueInstance);
    }
  }

  const mockPrisma = {
    scanJob: {
      createMany: vi.fn(),
      findUniqueOrThrow: vi.fn(),
      findUnique: vi.fn(),
      update: vi.fn(),
    },
  };

  return { mockQueueInstance, MockQueue, mockPrisma };
});

vi.mock("bullmq", () => ({
  Queue: MockQueue,
}));

vi.mock("./redis", () => ({
  redis: { host: "localhost", port: 6379 },
}));

vi.mock("@/lib/prisma", () => ({
  default: mockPrisma,
}));

// Import after mocks are set up
import {
  enqueueScan,
  getScanJobStatus,
  updateScanJobProgress,
  getScanQueueMetrics,
} from "./scanQueue";

describe("scanQueue", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("enqueueScan", () => {
    const data = {
      scanJobId: "",
      repositoryId: "repo-1",
      installationId: 12345,
      repositoryFullName: "owner/repo",
      prNumber: 42,
      headSha: "abc123",
      fileChanges: [],
      activePolicies: [],
      customIgnores: [],
      customPlaceholders: [],
    };

    beforeEach(() => {
      mockPrisma.scanJob.createMany.mockResolvedValue({ count: 1 });
      mockPrisma.scanJob.findUniqueOrThrow.mockResolvedValue({ status: "PENDING" });
    });

    it("uses the same database and BullMQ identity for concurrent equivalent requests", async () => {
      const results = await Promise.all([
        enqueueScan({ ...data, deliveryId: "first" }),
        enqueueScan({ ...data, deliveryId: "second" }),
      ]);
      expect(results[0]).toEqual(results[1]);
      for (const [claim] of mockPrisma.scanJob.createMany.mock.calls) {
        expect(claim).toMatchObject({ data: { id: results[0]!.scanJobId }, skipDuplicates: true });
      }
      for (const [, payload, options] of mockQueueInstance.add.mock.calls) {
        expect(payload.scanJobId).toBe(results[0]!.scanJobId);
        expect(options.jobId).toBe(results[0]!.jobId);
      }
    });

    it("keeps different revisions, policy inputs, and rescan requests separate", async () => {
      const jobs = await Promise.all([
        enqueueScan(data),
        enqueueScan({ ...data, headSha: "another-head" }),
        enqueueScan({ ...data, activePolicies: [{ description: "different policy" }] }),
        enqueueScan(data, { jobId: "explicit-rescan" }),
      ]);
      expect(new Set(jobs.map(({ scanJobId }) => scanJobId)).size).toBe(4);
    });

    it("repairs a pending row by submitting the same queue identity after Redis returns", async () => {
      mockQueueInstance.add.mockRejectedValueOnce(new Error("Redis unavailable"));
      await expect(enqueueScan(data)).rejects.toThrow("Redis unavailable");
      const result = await enqueueScan(data);
      expect(mockQueueInstance.add.mock.calls[0]?.[2]).toMatchObject({ jobId: result.jobId });
      expect(mockQueueInstance.add.mock.calls[1]?.[2]).toMatchObject({ jobId: result.jobId });
    });

    it("does not enqueue a completed scan again after BullMQ removes its job", async () => {
      mockPrisma.scanJob.findUniqueOrThrow.mockResolvedValue({ status: "COMPLETED" });
      await enqueueScan(data);
      expect(mockQueueInstance.add).not.toHaveBeenCalled();
    });
  });

  describe("getScanJobStatus", () => {
    it("returns null for non-existent job", async () => {
      mockPrisma.scanJob.findUnique.mockResolvedValue(null);

      const result = await getScanJobStatus("non-existent");
      expect(result).toBeNull();
    });

    it("returns status with progress percentage", async () => {
      const mockJob = {
        id: "scan-123",
        status: "PROCESSING",
        totalFiles: 10,
        scannedFiles: 5,
        vulnerabilitiesFound: 2,
        riskScore: null,
        policyDecision: null,
        error: null,
        queuedAt: new Date(),
        startedAt: new Date(),
        completedAt: null,
      };
      mockPrisma.scanJob.findUnique.mockResolvedValue(mockJob);

      const result = await getScanJobStatus("scan-123");
      expect(result).not.toBeNull();
      expect(result!.progress).toBe(50);
      expect(result!.status).toBe("PROCESSING");
    });

    it("calculates 100% progress when all files scanned", async () => {
      const mockJob = {
        id: "scan-123",
        status: "COMPLETED",
        totalFiles: 5,
        scannedFiles: 5,
        vulnerabilitiesFound: 3,
        riskScore: 75,
        policyDecision: "BLOCK",
        error: null,
        queuedAt: new Date(),
        startedAt: new Date(),
        completedAt: new Date(),
      };
      mockPrisma.scanJob.findUnique.mockResolvedValue(mockJob);

      const result = await getScanJobStatus("scan-123");
      expect(result!.progress).toBe(100);
      expect(result!.status).toBe("COMPLETED");
      expect(result!.riskScore).toBe(75);
    });
  });

  describe("updateScanJobProgress", () => {
    it("updates the scan job in the database", async () => {
      mockPrisma.scanJob.update.mockResolvedValue({});

      await updateScanJobProgress("scan-123", {
        scannedFiles: 5,
        vulnerabilitiesFound: 1,
      });

      expect(mockPrisma.scanJob.update).toHaveBeenCalledWith({
        where: { id: "scan-123" },
        data: {
          scannedFiles: 5,
          vulnerabilitiesFound: 1,
        },
      });
    });
  });

  describe("getScanQueueMetrics", () => {
    it("returns queue metrics", async () => {
      const metrics = await getScanQueueMetrics();
      expect(metrics).toEqual({
        waiting: 0,
        active: 1,
        completed: 10,
        failed: 1,
        delayed: 0,
      });
    });
  });
});
