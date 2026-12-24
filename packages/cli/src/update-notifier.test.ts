import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  checkForCliUpdate,
  compareSemver,
  formatCliUpdateNotice,
  isCiEnvironment,
  isNewerVersion,
  isUpdateCheckOptedOut,
  UPDATE_CHECK_INTERVAL_MS,
} from "./update-notifier.js";

describe("CLI update notifier (#3078)", () => {
  let tmpDir: string;
  let cacheFile: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-update-notifier-"));
    cacheFile = path.join(tmpDir, "update-check.json");
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    vi.restoreAllMocks();
  });

  it("checks the registry when cache is absent, caches the result, and prints notice at most once per day", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ version: "4.5.0" }),
    } as unknown as Response);

    const day1 = 1_700_000_000_000;

    // 1. First scan of day 1 -> hits registry and returns one-line notice
    const first = await checkForCliUpdate({
      currentVersion: "4.3.0",
      cachePath: cacheFile,
      now: day1,
      env: {},
      fetchFn: fetchMock as unknown as typeof fetch,
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(first.checked).toBe(true);
    expect(first.updateAvailable).toBe(true);
    expect(first.latestVersion).toBe("4.5.0");
    expect(first.notice).toBe(
      "Update available: secureflow-cli 4.3.0 -> 4.5.0. Run: npm install -g secureflow-cli@latest",
    );
    expect(first.notice).not.toContain("\n");
    expect(fs.existsSync(cacheFile)).toBe(true);

    // 2. Second scan 2 hours later -> uses cache, zero network requests, no duplicate notice
    const second = await checkForCliUpdate({
      currentVersion: "4.3.0",
      cachePath: cacheFile,
      now: day1 + 2 * 60 * 60 * 1000,
      env: {},
      fetchFn: fetchMock as unknown as typeof fetch,
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(second.checked).toBe(false);
    expect(second.skippedReason).toBe("cached_recent");
    expect(second.updateAvailable).toBe(true);
    expect(second.notice).toBeUndefined();

    // 3. Scan > 24 hours later -> checks again and emits notice once for the new day
    const third = await checkForCliUpdate({
      currentVersion: "4.3.0",
      cachePath: cacheFile,
      now: day1 + UPDATE_CHECK_INTERVAL_MS + 1000,
      env: {},
      fetchFn: fetchMock as unknown as typeof fetch,
    });

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(third.checked).toBe(true);
    expect(third.notice).toBe(formatCliUpdateNotice("4.3.0", "4.5.0"));
  });

  it("makes no network requests when opted out via env vars", async () => {
    const fetchMock = vi.fn();

    const optOutPrimary = await checkForCliUpdate({
      currentVersion: "4.3.0",
      cachePath: cacheFile,
      env: { SECUREFLOW_NO_UPDATE_CHECK: "1" },
      fetchFn: fetchMock as unknown as typeof fetch,
    });
    expect(optOutPrimary.skippedReason).toBe("opt_out");
    expect(optOutPrimary.notice).toBeUndefined();

    const optOutStandard = await checkForCliUpdate({
      currentVersion: "4.3.0",
      cachePath: cacheFile,
      env: { NO_UPDATE_NOTIFIER: "true" },
      fetchFn: fetchMock as unknown as typeof fetch,
    });
    expect(optOutStandard.skippedReason).toBe("opt_out");

    const optOutFalse = await checkForCliUpdate({
      currentVersion: "4.3.0",
      cachePath: cacheFile,
      env: { SECUREFLOW_UPDATE_NOTIFIER: "0" },
      fetchFn: fetchMock as unknown as typeof fetch,
    });
    expect(optOutFalse.skippedReason).toBe("opt_out");
    expect(fetchMock).not.toHaveBeenCalled();

    expect(isUpdateCheckOptedOut({ SECUREFLOW_NO_UPDATE_CHECK: "1" })).toBe(true);
    expect(isUpdateCheckOptedOut({ SECUREFLOW_NO_UPDATE_CHECK: "0" })).toBe(false);
  });

  it("skips checks and makes zero network requests in CI environments", async () => {
    const fetchMock = vi.fn();

    for (const env of [
      { CI: "true" },
      { CI: "1" },
      { GITHUB_ACTIONS: "true" },
      { GITLAB_CI: "1" },
    ]) {
      const res = await checkForCliUpdate({
        currentVersion: "4.3.0",
        cachePath: cacheFile,
        env,
        fetchFn: fetchMock as unknown as typeof fetch,
      });
      expect(res.skippedReason).toBe("ci");
      expect(res.notice).toBeUndefined();
      expect(isCiEnvironment(env)).toBe(true);
    }

    expect(isCiEnvironment({ CI: "false" })).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("handles network failures, HTTP errors, and malformed payloads silently without throwing", async () => {
    const failingFetch = vi.fn().mockRejectedValue(new Error("ECONNREFUSED"));
    const res1 = await checkForCliUpdate({
      currentVersion: "4.3.0",
      cachePath: cacheFile,
      env: {},
      fetchFn: failingFetch as unknown as typeof fetch,
    });
    expect(res1.skippedReason).toBe("network_error");
    expect(res1.updateAvailable).toBe(false);
    expect(res1.notice).toBeUndefined();

    const httpErrorFetch = vi.fn().mockResolvedValue({ ok: false, status: 503 });
    const res2 = await checkForCliUpdate({
      currentVersion: "4.3.0",
      cachePath: cacheFile,
      env: {},
      fetchFn: httpErrorFetch as unknown as typeof fetch,
    });
    expect(res2.skippedReason).toBe("network_error");
    expect(res2.notice).toBeUndefined();

    const badJsonFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ unexpected: true }),
    });
    const res3 = await checkForCliUpdate({
      currentVersion: "4.3.0",
      cachePath: cacheFile,
      env: {},
      fetchFn: badJsonFetch as unknown as typeof fetch,
    });
    expect(res3.skippedReason).toBe("network_error");
    expect(res3.notice).toBeUndefined();
  });

  it("does not notify when already up to date, ahead, or when registry returns prerelease", async () => {
    const fetchSame = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ version: "4.3.0" }),
    });
    const sameRes = await checkForCliUpdate({
      currentVersion: "4.3.0",
      cachePath: cacheFile,
      env: {},
      fetchFn: fetchSame as unknown as typeof fetch,
    });
    expect(sameRes.updateAvailable).toBe(false);
    expect(sameRes.notice).toBeUndefined();

    expect(compareSemver("4.10.0", "4.3.9")).toBe(1);
    expect(isNewerVersion("4.4.0-rc.1", "4.3.0")).toBe(false);
    expect(isNewerVersion("4.2.0", "4.3.0")).toBe(false);
  });
});
