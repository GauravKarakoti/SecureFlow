import { beforeEach, expect, it, vi } from "vitest";
import {
  clearInFlightScans,
  getInFlightScanCount,
  handleInterruptedScans,
  recoverActiveScanJob,
  registerInFlightScan,
} from "./in-flight-scans";
vi.mock("./lock", () => ({ releaseLock: vi.fn(async () => true) }));
vi.mock("@/lib/github/app-auth", () => ({ getGitHubAppCredentials: vi.fn() }));
vi.mock("../scanner/check-run", () => ({ postScanCancelledCheckRun: vi.fn() }));
beforeEach(() => {
  clearInFlightScans();
  vi.clearAllMocks();
});

it("transfers the original active job with its token instead of adding its ID", async () => {
  const job = {
    token: "token",
    getState: vi.fn(async () => "active"),
    moveToDelayed: vi.fn(async () => {}),
  };
  await recoverActiveScanJob(job);
  expect(job.moveToDelayed).toHaveBeenCalledWith(expect.any(Number), "token");
});

it.each(["waiting", "delayed", "completed"])(
  "accepts an already transferred %s job",
  async (state) => {
    const job = { getState: vi.fn(async () => state), moveToDelayed: vi.fn() };
    await recoverActiveScanJob(job);
    expect(job.moveToDelayed).not.toHaveBeenCalled();
  },
);

it("retains failed handoff state and allows another recovery attempt", async () => {
  const recover = vi
    .fn()
    .mockRejectedValueOnce(new Error("redis unavailable"))
    .mockResolvedValueOnce(undefined);
  const scan = {
    id: "one",
    repositoryFullName: "org/repo",
    owner: "org",
    repo: "repo",
    prNumber: 1,
    requeueJob: recover,
    interrupted: false,
  };
  registerInFlightScan(scan);
  await handleInterruptedScans("shutdown", { markCheckRun: false });
  expect(scan.interrupted).toBe(true);
  expect(getInFlightScanCount()).toBe(1);
  await handleInterruptedScans("shutdown", { markCheckRun: false });
  expect(getInFlightScanCount()).toBe(0);
});

it("coalesces concurrent shutdown recovery calls", async () => {
  let finish!: () => void;
  const recover = vi.fn(
    () =>
      new Promise<void>((resolve) => {
        finish = resolve;
      }),
  );
  registerInFlightScan({
    id: "one",
    repositoryFullName: "org/repo",
    owner: "org",
    repo: "repo",
    prNumber: 1,
    requeueJob: recover,
  });
  const first = handleInterruptedScans("shutdown", { markCheckRun: false });
  const second = handleInterruptedScans("shutdown", { markCheckRun: false });
  finish();
  await Promise.all([first, second]);
  expect(recover).toHaveBeenCalledTimes(1);
});
