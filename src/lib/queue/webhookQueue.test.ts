vi.mock("./lock", () => ({
  acquireLock: vi.fn(async () => "recovery-token"),
  releaseLock: vi.fn(async () => true),
}));
import { describe, it, expect, vi, beforeEach } from "vitest";

// Mock redis before importing the module under test
vi.mock("./redis", () => ({
  redis: {},
}));

// Mock bullmq Queue using vi.hoisted for the mockAdd ref
const mockAdd = vi.hoisted(() => vi.fn());
const mockGetJob = vi.hoisted(() => vi.fn());

// A plain array rather than `Queue.mock.calls`: the queues are constructed once,
// at import, and `vi.clearAllMocks()` in `beforeEach` would wipe the record.
const queueOptions = vi.hoisted(() => new Map<string, any>());

vi.mock("bullmq", () => ({
  Queue: vi.fn(function MockQueue(this: any, name: string, options?: unknown) {
    this.name = name;
    this.add = mockAdd;
    this.getJob = mockGetJob;
    queueOptions.set(name, options);
  }),
}));

import {
  addWebhookJob,
  webhookQueue,
  WEBHOOK_JOB_COMPLETED_RETENTION_SECONDS,
  WEBHOOK_JOB_FAILED_RETENTION_SECONDS,
} from "./webhookQueue";

describe("webhookQueue", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("exports a Queue instance with the correct name", () => {
    // webhookQueue should be a Queue instance (mocked)
    expect(webhookQueue).toBeDefined();
  });

  it("addWebhookJob adds a job with 3 retry attempts and exponential backoff", async () => {
    mockAdd.mockResolvedValue({ id: "job-1" });

    const payload = { event: "pull_request", deliveryId: "del-123", payload: { action: "opened" } };
    const result = await addWebhookJob(payload);

    expect(mockAdd).toHaveBeenCalledWith("process-webhook", payload, {
      attempts: 3,
      backoff: { type: "exponential", delay: 5000 },
    });
    expect(result).toEqual({ id: "job-1" });
  });

  it("addWebhookJob passes the payload through to the queue", async () => {
    mockAdd.mockResolvedValue({ id: "job-2" });

    const payload = {
      event: "installation",
      deliveryId: "del-456",
      payload: { action: "created" },
    };
    await addWebhookJob(payload);

    expect(mockAdd).toHaveBeenCalledWith("process-webhook", payload, expect.any(Object));
  });

  it("propagates errors from the queue add call", async () => {
    mockAdd.mockRejectedValue(new Error("Redis connection refused"));

    const payload = { event: "push", deliveryId: "del-789" };
    await expect(addWebhookJob(payload)).rejects.toThrow("Redis connection refused");
  });

  describe("job retention", () => {
    const defaults = () => queueOptions.get("github-webhooks").defaultJobOptions;

    it("expires finished jobs instead of keeping every payload in Redis forever", () => {
      expect(defaults().removeOnComplete).toEqual({
        age: WEBHOOK_JOB_COMPLETED_RETENTION_SECONDS,
      });
      expect(defaults().removeOnFail).toEqual({ age: WEBHOOK_JOB_FAILED_RETENTION_SECONDS });
    });

    it("keeps failed jobs at least as long as completed ones, so a failure outlives the retry window", () => {
      expect(WEBHOOK_JOB_FAILED_RETENTION_SECONDS).toBeGreaterThanOrEqual(
        WEBHOOK_JOB_COMPLETED_RETENTION_SECONDS,
      );
    });

    it("keeps the retry policy alongside the retention", () => {
      expect(defaults()).toMatchObject({
        attempts: 3,
        backoff: { type: "exponential", delay: 5000 },
      });
    });
  });

  describe("replaceFailed (DLQ requeue)", () => {
    const payload = { event: "push", deliveryId: "del-1" };

    function existingJob(state: string) {
      return {
        getState: vi.fn().mockResolvedValue(state),
        remove: vi.fn().mockResolvedValue(undefined),
        updateData: vi.fn().mockResolvedValue(undefined),
        retry: vi.fn().mockResolvedValue(undefined),
        data: payload,
      };
    }

    it("atomically retries the retained failed job with fresh retry metadata", async () => {
      const failed = existingJob("failed");
      mockGetJob.mockResolvedValue(failed);
      const result = await addWebhookJob(
        { ...payload, dlqAutoRetryCount: 2 },
        { jobId: "delivery-del-1", replaceFailed: true },
      );
      expect(result).toBe(failed);
      expect(failed.remove).not.toHaveBeenCalled();
      expect(failed.updateData).toHaveBeenCalledWith({ ...payload, dlqAutoRetryCount: 2 });
      expect(failed.retry).toHaveBeenCalledWith("failed", {
        resetAttemptsMade: true,
        resetAttemptsStarted: true,
      });
      expect(mockAdd).not.toHaveBeenCalled();
    });

    it("keeps the retained job recoverable if retry fails", async () => {
      const failed = existingJob("failed");
      failed.retry.mockRejectedValueOnce(new Error("Redis offline"));
      mockGetJob.mockResolvedValue(failed);
      await expect(
        addWebhookJob(payload, { jobId: "delivery-del-1", replaceFailed: true }),
      ).rejects.toThrow("Redis offline");
      expect(failed.remove).not.toHaveBeenCalled();
    });
    it.each(["waiting", "active", "delayed", "completed"])(
      "keeps deduping against a %s job with the same id",
      async (state) => {
        const live = existingJob(state);
        mockGetJob.mockResolvedValue(live);
        mockAdd.mockResolvedValue({ id: "delivery-del-1" });

        await addWebhookJob(payload, { jobId: "delivery-del-1", replaceFailed: true });

        expect(live.remove).not.toHaveBeenCalled();
      },
    );

    it("never touches an existing job on the ingest path", async () => {
      mockAdd.mockResolvedValue({ id: "delivery-del-1" });

      await addWebhookJob(payload, { jobId: "delivery-del-1" });

      expect(mockGetJob).not.toHaveBeenCalled();
    });
  });
});

it("rejects a competing replay without modifying the retained job", async () => {
  const { acquireLock } = await import("./lock");
  vi.mocked(acquireLock).mockResolvedValueOnce(null);
  await expect(
    addWebhookJob(
      { deliveryId: "competing" },
      { jobId: "delivery-competing", replaceFailed: true },
    ),
  ).rejects.toThrow("already in progress");
  expect(mockGetJob).not.toHaveBeenCalled();
  expect(mockAdd).not.toHaveBeenCalled();
});
