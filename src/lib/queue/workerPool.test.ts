const leaseState = vi.hoisted(() => ({ lost: false }));
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mockReleaseSlot = vi.hoisted(() => vi.fn(async () => {}));
const mockAcquireSlot = vi.hoisted(() => vi.fn<() => Promise<(() => Promise<void>) | null>>());
const mockReleaseLock = vi.hoisted(() => vi.fn(async () => true));

const bull = vi.hoisted(() => ({
  instances: [] as Array<{
    name: string;
    processor: (job: unknown) => Promise<unknown>;
    opts: Record<string, unknown>;
    handlers: Record<string, (...args: any[]) => unknown>;
    close: ReturnType<typeof vi.fn>;
  }>,
}));

vi.mock("bullmq", () => {
  class UnrecoverableError extends Error {
    constructor(message?: string) {
      super(message);
      this.name = "UnrecoverableError";
    }
  }
  const Worker = vi.fn(function (
    this: any,
    name: string,
    processor: (job: unknown) => Promise<unknown>,
    opts: Record<string, unknown>,
  ) {
    // Mirrors BullMQ 6's own guard, which is what a NaN concurrency hits.
    const concurrency = opts.concurrency as number;
    if (typeof concurrency !== "number" || concurrency < 1 || !isFinite(concurrency)) {
      throw new Error("concurrency must be a finite number greater than 0");
    }
    const instance = { name, processor, opts, handlers: {}, close: vi.fn(async () => {}) };
    bull.instances.push(instance);
    this.on = (event: string, handler: (...args: any[]) => unknown) => {
      (instance.handlers as Record<string, unknown>)[event] = handler;
    };
    this.close = instance.close;
  });
  class DelayedError extends Error {
    name = "DelayedError";
  }
  return { Worker, UnrecoverableError, DelayedError };
});

vi.mock("./redis", () => ({ redis: {} }));
vi.mock("./lock", () => ({
  acquireLock: vi.fn(async () => "lease"),
  releaseLock: mockReleaseLock,
  startLockHeartbeat: () => ({
    stop: vi.fn(),
    get lost() {
      return leaseState.lost;
    },
  }),
  ScanLeaseLostError: class extends Error {
    constructor() {
      super("lease lost");
    }
  },
}));
vi.mock("./installation-scan-capacity", () => ({
  acquireInstallationScanSlot: mockAcquireSlot,
  INSTALLATION_SLOT_RETRY_MS: 5_000,
}));

const mockUpdateProgress = vi.hoisted(() => vi.fn(async () => {}));
vi.mock("./scanQueue", () => ({
  scanDLQ: { add: vi.fn() },
  updateScanJobProgress: mockUpdateProgress,
}));

const mockProcessScanJob = vi.hoisted(() => vi.fn());
vi.mock("@/lib/scanner/scanEngine", () => ({ processScanJob: mockProcessScanJob }));

/** A fresh module per test: the pool is a module-level singleton. */
async function load() {
  vi.resetModules();
  return import("./workerPool");
}

function job(overrides: Record<string, unknown> = {}) {
  return {
    id: "job-1",
    attemptsMade: 0,
    opts: { attempts: 2 },
    data: { scanJobId: "scan-1", repositoryFullName: "org/api", prNumber: 7 },
    updateProgress: vi.fn(async () => {}),
    moveToDelayed: vi.fn(async () => {}),
    ...overrides,
  };
}

beforeEach(() => {
  leaseState.lost = false;
  bull.instances.length = 0;
  mockUpdateProgress.mockClear();
  mockAcquireSlot.mockReset().mockResolvedValue(mockReleaseSlot);
  mockReleaseSlot.mockClear();
  mockReleaseLock.mockClear();
  mockProcessScanJob.mockReset();
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("scanWorkerPool concurrency", () => {
  it.each(["", "   ", "three", "0"])(
    "does not read SCAN_WORKER_CONCURRENCY=%j itself, so it cannot reach BullMQ as NaN",
    async (value) => {
      vi.stubEnv("SCAN_WORKER_CONCURRENCY", value);
      const { scanWorkerPool } = await load();

      expect(() => scanWorkerPool.start()).not.toThrow();
      expect(bull.instances[0].opts.concurrency).toBe(3);
    },
  );

  it("uses the concurrency validated at startup", async () => {
    const { scanWorkerPool } = await load();

    scanWorkerPool.start(8);

    expect(bull.instances[0].name).toBe("vulnerability-scans");
    expect(bull.instances[0].opts).toMatchObject({ concurrency: 8, stalledInterval: 60_000 });
    expect(scanWorkerPool.getConcurrency()).toBe(8);
  });

  it("starts once, and stop() closes the worker", async () => {
    const { startScanWorker, stopScanWorker, scanWorkerPool } = await load();

    startScanWorker(2);
    startScanWorker(4);
    expect(bull.instances).toHaveLength(1);
    expect(scanWorkerPool.isRunning()).toBe(true);

    await stopScanWorker();
    expect(bull.instances[0].close).toHaveBeenCalledOnce();
    expect(scanWorkerPool.isRunning()).toBe(false);

    await stopScanWorker(); // no-op once stopped
    expect(bull.instances[0].close).toHaveBeenCalledOnce();
  });
});

describe("scan job processing", () => {
  async function startedProcessor() {
    const { scanWorkerPool } = await load();
    scanWorkerPool.start();
    return bull.instances[0].processor;
  }

  it("defers a saturated installation without starting the scan", async () => {
    const processor = await startedProcessor();
    mockAcquireSlot.mockResolvedValueOnce(null);
    const moveToDelayed = vi.fn(async () => {});
    await expect(processor(job({ moveToDelayed }))).rejects.toMatchObject({ name: "DelayedError" });
    expect(moveToDelayed).toHaveBeenCalledOnce();
    expect(mockProcessScanJob).not.toHaveBeenCalled();
    expect(mockReleaseSlot).not.toHaveBeenCalled();
    expect(mockReleaseLock).toHaveBeenCalledOnce();
  });

  it("releases both leases when scan processing fails", async () => {
    const processor = await startedProcessor();
    mockProcessScanJob.mockRejectedValueOnce(new Error("scan failure"));
    await expect(processor(job())).rejects.toThrow("scan failure");
    expect(mockReleaseSlot).toHaveBeenCalledOnce();
    expect(mockReleaseLock).toHaveBeenCalledWith("pr-scan:org/api:7", "lease");
  });

  it("marks the job processing, then completed with the mapped verdict", async () => {
    mockProcessScanJob.mockImplementation(async (_data, onProgress) => {
      onProgress({ phase: "scanning", scannedFiles: 1 });
      return {
        scannedFiles: 3,
        vulnerabilitiesFound: 1,
        riskScore: 40,
        policyDecision: "REVIEW REQUIRED",
      };
    });
    const process = await startedProcessor();
    const j = job();

    await expect(process(j)).resolves.toEqual({ scanJobId: "scan-1" });

    expect(mockUpdateProgress).toHaveBeenNthCalledWith(
      1,
      "scan-1",
      expect.objectContaining({ status: "PROCESSING" }),
    );
    expect(mockUpdateProgress).toHaveBeenNthCalledWith(
      2,
      "scan-1",
      expect.objectContaining({ status: "COMPLETED" }),
    );
    expect(j.updateProgress).toHaveBeenCalledWith({ phase: "scanning", scannedFiles: 1 });
  });

  it("keeps a recoverable failure pending until the next attempt", async () => {
    mockProcessScanJob.mockRejectedValue(new Error("Groq timed out"));
    const process = await startedProcessor();

    await expect(process(job())).rejects.toThrow("Groq timed out");

    expect(mockUpdateProgress).toHaveBeenLastCalledWith(
      "scan-1",
      expect.objectContaining({ status: "PENDING", error: "Groq timed out", completedAt: null }),
    );
  });

  it("does not retry a persistence failure or a bad installation id", async () => {
    const process = await startedProcessor();
    // Imported after `load()` reset the registry, so these are the classes the pool sees.
    const { ScanPersistenceError, InvalidInstallationIdError } =
      await import("@/lib/scanner/scan-persistence");

    for (const err of [new ScanPersistenceError("FK"), new InvalidInstallationIdError("x")]) {
      mockProcessScanJob.mockRejectedValueOnce(err);
      await expect(process(job())).rejects.toMatchObject({ name: "UnrecoverableError" });
    }
  });

  it("records a non-Error rejection as an unknown error", async () => {
    mockProcessScanJob.mockRejectedValue("boom");
    const process = await startedProcessor();

    await expect(process(job())).rejects.toBe("boom");
    expect(mockUpdateProgress).toHaveBeenLastCalledWith(
      "scan-1",
      expect.objectContaining({ error: "Unknown error" }),
    );
  });
});

it("records exhaustion consistently with DLQ routing", async () => {
  const { scanWorkerPool } = await load();
  const { scanDLQ } = await import("./scanQueue");
  scanWorkerPool.start();
  const instance = bull.instances[0];
  const error = new Error("transient");
  mockProcessScanJob.mockRejectedValue(error);
  const j = job({ attemptsMade: 1 });
  await expect(instance.processor(j)).rejects.toThrow("transient");
  expect(mockUpdateProgress).toHaveBeenLastCalledWith(
    "scan-1",
    expect.objectContaining({ status: "FAILED", completedAt: expect.any(Date) }),
  );
  await instance.handlers.failed({ ...j, attemptsMade: 2 }, error);
  expect(scanDLQ.add).toHaveBeenCalled();
});

it("clears prior failure fields when a retry starts and succeeds", async () => {
  const { scanWorkerPool } = await load();
  scanWorkerPool.start();
  const process = bull.instances[0].processor;
  mockProcessScanJob.mockRejectedValueOnce(new Error("retry me")).mockResolvedValueOnce({
    scannedFiles: 1,
    vulnerabilitiesFound: 0,
    riskScore: 0,
    policyDecision: "PASS",
  });
  const j = job();
  await expect(process(j)).rejects.toThrow("retry me");
  mockUpdateProgress.mockClear();
  await process({ ...j, attemptsMade: 1 });
  expect(mockUpdateProgress).toHaveBeenNthCalledWith(
    1,
    "scan-1",
    expect.objectContaining({ status: "PROCESSING", error: null, completedAt: null }),
  );
  expect(mockUpdateProgress).toHaveBeenLastCalledWith(
    "scan-1",
    expect.objectContaining({ status: "COMPLETED", error: null }),
  );
});

it("passes the lease guard into the engine and blocks successful completion after transfer", async () => {
  const { scanWorkerPool } = await load();
  scanWorkerPool.start();
  mockProcessScanJob.mockImplementation(async (_data, _progress, options) => {
    leaseState.lost = true;
    expect(() => options.assertExecution()).toThrow("lease lost");
    return { scannedFiles: 0, vulnerabilitiesFound: 0, riskScore: 0, policyDecision: "PASS" };
  });
  await expect(bull.instances[0].processor(job())).rejects.toThrow("lease lost");
  expect(mockUpdateProgress).not.toHaveBeenCalledWith(
    "scan-1",
    expect.objectContaining({ status: "COMPLETED" }),
  );
});

it("fences a pool execution after shutdown transfers its active queue job", async () => {
  const { scanWorkerPool } = await load();
  const { handleInterruptedScans } = await import("./in-flight-scans");
  scanWorkerPool.start();
  const j = job({
    token: "bull-token",
    getState: vi.fn(async () => "active"),
    moveToDelayed: vi.fn(async () => {}),
  });
  mockProcessScanJob.mockImplementation(async (_data, _progress, options) => {
    await handleInterruptedScans("shutdown", { markCheckRun: false });
    options.assertExecution();
  });
  await expect(bull.instances[0].processor(j)).rejects.toMatchObject({ name: "DelayedError" });
  expect(j.moveToDelayed).toHaveBeenCalledWith(expect.any(Number), "bull-token");
  expect(mockUpdateProgress).not.toHaveBeenCalledWith(
    "scan-1",
    expect.objectContaining({ status: "FAILED" }),
  );
  expect(mockUpdateProgress).not.toHaveBeenCalledWith(
    "scan-1",
    expect.objectContaining({ status: "COMPLETED" }),
  );
});
