import { describe, it, expect, vi } from "vitest";
import { extractQueuedCheckRunTarget, ensureWebhookQueuedCheckRun } from "./queued-check-run";

describe("extractQueuedCheckRunTarget (#2553)", () => {
  it("extracts target for scannable pull_request events", () => {
    const target = extractQueuedCheckRunTarget("pull_request", {
      action: "opened",
      installation: { id: 99 },
      repository: { name: "app", owner: { login: "acme" }, full_name: "acme/app" },
      pull_request: { number: 12, head: { sha: "abc123" } },
    });

    expect(target).toEqual({
      installationId: 99,
      owner: "acme",
      repo: "app",
      headSha: "abc123",
    });
  });

  it("ignores metadata-only or closed pull_request events", () => {
    expect(
      extractQueuedCheckRunTarget("pull_request", {
        action: "closed",
        installation: { id: 99 },
        repository: { full_name: "acme/app" },
        pull_request: { number: 12, head: { sha: "abc123" } },
      }),
    ).toBeNull();

    expect(
      extractQueuedCheckRunTarget("pull_request", {
        action: "labeled",
        installation: { id: 99 },
        repository: { full_name: "acme/app" },
        pull_request: { number: 12, head: { sha: "abc123" } },
      }),
    ).toBeNull();

    expect(
      extractQueuedCheckRunTarget("pull_request", {
        action: "synchronize",
        installation: { id: 99 },
        repository: { full_name: "acme/app" },
        pull_request: { number: 12, state: "closed", merged: true, head: { sha: "abc123" } },
      }),
    ).toBeNull();
  });

  it("extracts existing checkRunId for check_run rerequested", () => {
    const target = extractQueuedCheckRunTarget("check_run", {
      action: "rerequested",
      installation: { id: 42 },
      repository: { full_name: "acme/api" },
      check_run: { id: 777, head_sha: "sha-777", pull_requests: [] },
    });

    expect(target).toEqual({
      installationId: 42,
      owner: "acme",
      repo: "api",
      headSha: "sha-777",
      checkRunId: 777,
    });
  });
});

describe("ensureWebhookQueuedCheckRun (#2553)", () => {
  const prPayload = {
    action: "synchronize",
    installation: { id: 10 },
    repository: { name: "web", owner: { login: "acme" }, full_name: "acme/web" },
    pull_request: { number: 5, head: { sha: "deadbeef" } },
  };

  it("creates a queued Check Run immediately on accepted PR webhook and returns checkRunId", async () => {
    const createMock = vi.fn().mockResolvedValue({ data: { id: 8181 } });

    const checkRunId = await ensureWebhookQueuedCheckRun("pull_request", prPayload, {
      getInstallationOctokit: async () => ({
        rest: { checks: { create: createMock } },
      }),
    });

    expect(checkRunId).toBe(8181);
    expect(createMock).toHaveBeenCalledWith(
      expect.objectContaining({
        owner: "acme",
        repo: "web",
        head_sha: "deadbeef",
        status: "queued",
      }),
    );
  });

  it("bounds GitHub API latency via timeoutMs and resolves undefined without throwing", async () => {
    const warnMock = vi.fn();

    const checkRunId = await ensureWebhookQueuedCheckRun("pull_request", prPayload, {
      timeoutMs: 25,
      log: { warn: warnMock },
      getInstallationOctokit: async () =>
        new Promise(() => {
          // Simulates stalled GitHub API
        }),
    });

    expect(checkRunId).toBeUndefined();
    expect(warnMock).toHaveBeenCalledWith(
      expect.stringContaining("Timed out"),
      expect.objectContaining({ repository: "acme/web" }),
    );
  });

  it("skips cleanly when GitHub API rejects with a rate limit error", async () => {
    const warnMock = vi.fn();
    const rateErr = Object.assign(new Error("API rate limit exceeded"), { status: 403 });

    const checkRunId = await ensureWebhookQueuedCheckRun("pull_request", prPayload, {
      log: { warn: warnMock },
      getInstallationOctokit: async () => ({
        rest: {
          checks: {
            create: vi.fn().mockRejectedValue(rateErr),
          },
        },
      }),
    });

    expect(checkRunId).toBeUndefined();
    expect(warnMock).toHaveBeenCalledWith(
      expect.stringContaining("rate limit"),
      expect.objectContaining({ repository: "acme/web" }),
    );
  });

  it("includes details_url and summary footer when NEXT_PUBLIC_APP_URL is configured (#2720)", async () => {
    const prevUrl = process.env.NEXT_PUBLIC_APP_URL;
    process.env.NEXT_PUBLIC_APP_URL = "https://dashboard.secureflow.test";
    try {
      const createMock = vi.fn().mockResolvedValue({ data: { id: 9292 } });
      await ensureWebhookQueuedCheckRun("pull_request", prPayload, {
        getInstallationOctokit: async () => ({
          rest: { checks: { create: createMock } },
        }),
      });

      const payload = createMock.mock.calls[0][0];
      expect(payload.details_url).toBe("https://dashboard.secureflow.test/dashboard");
      expect(payload.output.summary).toContain("https://dashboard.secureflow.test/dashboard");
    } finally {
      if (prevUrl === undefined) delete process.env.NEXT_PUBLIC_APP_URL;
      else process.env.NEXT_PUBLIC_APP_URL = prevUrl;
    }
  });
});
