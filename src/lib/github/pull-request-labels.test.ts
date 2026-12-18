import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  DEFAULT_STATUS_LABELS,
  resolveScanStatusLabelKey,
  resolveStatusLabelDefinitions,
  syncPullRequestStatusLabels,
  type StatusLabelsClient,
} from "./pull-request-labels";

interface MockClientState {
  repoLabels: Map<string, { color: string; description: string }>;
  prLabels: string[];
  failGetLabelWith?: unknown;
  failCreateLabelWith?: unknown;
  failAddLabelsWith?: unknown;
  failRemoveLabelWith?: unknown;
}

function createStatefulMockClient(initial?: {
  repoLabels?: Array<{ name: string; color?: string; description?: string }>;
  prLabels?: string[];
}): {
  client: StatusLabelsClient;
  state: MockClientState;
  spies: Record<string, ReturnType<typeof vi.fn>>;
} {
  const repoLabels = new Map<string, { color: string; description: string }>();
  for (const l of initial?.repoLabels ?? []) {
    repoLabels.set(l.name.toLowerCase(), {
      color: l.color ?? "ededed",
      description: l.description ?? "",
    });
  }

  const state: MockClientState = {
    repoLabels,
    prLabels: [...(initial?.prLabels ?? [])],
  };

  const listLabelsOnIssue = vi.fn(async () => ({
    data: state.prLabels.map((name) => ({ name })),
  }));

  const getLabel = vi.fn(async ({ name }: { name: string }) => {
    if (state.failGetLabelWith) {
      throw state.failGetLabelWith;
    }
    const found = state.repoLabels.get(name.toLowerCase());
    if (!found) {
      const err = new Error("Not Found") as Error & { status?: number };
      err.status = 404;
      throw err;
    }
    return { data: { name, ...found } };
  });

  const createLabel = vi.fn(
    async ({
      name,
      color,
      description,
    }: {
      name: string;
      color?: string;
      description?: string;
    }) => {
      if (state.failCreateLabelWith) {
        throw state.failCreateLabelWith;
      }
      if (state.repoLabels.has(name.toLowerCase())) {
        const err = new Error("Validation Failed: already_exists") as Error & { status?: number };
        err.status = 422;
        throw err;
      }
      state.repoLabels.set(name.toLowerCase(), {
        color: color ?? "ededed",
        description: description ?? "",
      });
      return { data: { name, color, description } };
    },
  );

  const addLabels = vi.fn(async ({ labels }: { labels: string[] }) => {
    if (state.failAddLabelsWith) {
      throw state.failAddLabelsWith;
    }
    for (const label of labels) {
      if (!state.prLabels.some((existing) => existing.toLowerCase() === label.toLowerCase())) {
        state.prLabels.push(label);
      }
    }
    return { data: state.prLabels.map((name) => ({ name })) };
  });

  const removeLabel = vi.fn(async ({ name }: { name: string }) => {
    if (state.failRemoveLabelWith) {
      throw state.failRemoveLabelWith;
    }
    const idx = state.prLabels.findIndex(
      (existing) => existing.toLowerCase() === name.toLowerCase(),
    );
    if (idx === -1) {
      const err = new Error("Label does not exist") as Error & { status?: number };
      err.status = 404;
      throw err;
    }
    state.prLabels.splice(idx, 1);
    return {};
  });

  const client: StatusLabelsClient = {
    rest: {
      issues: {
        listLabelsOnIssue,
        getLabel,
        createLabel,
        addLabels,
        removeLabel,
      },
    },
  };

  return {
    client,
    state,
    spies: { listLabelsOnIssue, getLabel, createLabel, addLabels, removeLabel },
  };
}

describe("Pull Request Status Labels (#2727)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("Opt-in Default-Off Behavior", () => {
    it("does nothing and makes zero GitHub API calls when config is omitted or disabled", async () => {
      const { client, state, spies } = createStatefulMockClient({ prLabels: ["bug"] });

      const omitted = await syncPullRequestStatusLabels({
        client,
        owner: "acme",
        repo: "api",
        prNumber: 42,
        decision: "BLOCKED",
        findingsCount: 2,
      });

      const disabled = await syncPullRequestStatusLabels({
        client,
        owner: "acme",
        repo: "api",
        prNumber: 42,
        decision: "PASS",
        findingsCount: 0,
        config: { enabled: false },
      });

      expect(omitted).toEqual({ action: "SKIPPED_NOT_ENABLED" });
      expect(disabled).toEqual({ action: "SKIPPED_NOT_ENABLED" });
      expect(spies.listLabelsOnIssue).not.toHaveBeenCalled();
      expect(spies.getLabel).not.toHaveBeenCalled();
      expect(spies.createLabel).not.toHaveBeenCalled();
      expect(spies.addLabels).not.toHaveBeenCalled();
      expect(spies.removeLabel).not.toHaveBeenCalled();
      expect(state.prLabels).toEqual(["bug"]);
    });
  });

  describe("Scan Verdict Mapping & Documented Colors", () => {
    it("maps scan outcomes to blocked, warnings, and clean keys accurately", () => {
      expect(resolveScanStatusLabelKey({ decision: "BLOCKED", findingsCount: 1 })).toBe("blocked");
      expect(resolveScanStatusLabelKey({ decision: "BLOCK", findingsCount: 1 })).toBe("blocked");
      expect(resolveScanStatusLabelKey({ decision: "REVIEW REQUIRED", findingsCount: 2 })).toBe(
        "warnings",
      );
      expect(resolveScanStatusLabelKey({ decision: "PASS", findingsCount: 1 })).toBe("warnings");
      expect(
        resolveScanStatusLabelKey({ decision: "PASS", findingsCount: 0, isPartial: true }),
      ).toBe("warnings");
      expect(resolveScanStatusLabelKey({ decision: "PASS", findingsCount: 0 })).toBe("clean");
    });

    it("uses documented default colors for missing labels", () => {
      expect(DEFAULT_STATUS_LABELS.blocked).toMatchObject({
        name: "secureflow: blocked",
        color: "d73a4a",
      });
      expect(DEFAULT_STATUS_LABELS.warnings).toMatchObject({
        name: "secureflow: warnings",
        color: "fbca04",
      });
      expect(DEFAULT_STATUS_LABELS.clean).toMatchObject({
        name: "secureflow: clean",
        color: "0e8a16",
      });
    });

    it("creates missing labels on demand with documented colors and skips creation when already in repo", async () => {
      const { client, state, spies } = createStatefulMockClient();

      const res1 = await syncPullRequestStatusLabels({
        client,
        owner: "acme",
        repo: "api",
        prNumber: 7,
        decision: "BLOCKED",
        findingsCount: 1,
        config: { enabled: true },
      });

      expect(res1).toEqual({
        action: "APPLIED",
        statusKey: "blocked",
        appliedLabel: "secureflow: blocked",
        createdLabel: "secureflow: blocked",
      });
      expect(spies.createLabel).toHaveBeenCalledWith({
        owner: "acme",
        repo: "api",
        name: "secureflow: blocked",
        color: "d73a4a",
        description: DEFAULT_STATUS_LABELS.blocked.description,
      });
      expect(state.prLabels).toEqual(["secureflow: blocked"]);

      // Now label already exists in repo on a different PR — should NOT recreate it
      state.prLabels = [];
      spies.createLabel.mockClear();

      const res2 = await syncPullRequestStatusLabels({
        client,
        owner: "acme",
        repo: "api",
        prNumber: 8,
        decision: "BLOCKED",
        findingsCount: 1,
        config: { enabled: true },
      });

      expect(res2).toEqual({
        action: "APPLIED",
        statusKey: "blocked",
        appliedLabel: "secureflow: blocked",
      });
      expect(spies.createLabel).not.toHaveBeenCalled();
    });

    it("recovers cleanly when concurrent requests race on createLabel (422 already_exists)", async () => {
      const { client, state, spies } = createStatefulMockClient();
      const conflictErr = new Error("Validation Failed: already_exists") as Error & {
        status?: number;
      };
      conflictErr.status = 422;
      state.failCreateLabelWith = conflictErr;

      const res = await syncPullRequestStatusLabels({
        client,
        owner: "acme",
        repo: "api",
        prNumber: 9,
        decision: "PASS",
        findingsCount: 0,
        config: { enabled: true },
      });

      expect(spies.createLabel).toHaveBeenCalledTimes(1);
      expect(res.action).toBe("APPLIED");
      expect(res.createdLabel).toBeUndefined();
      expect(state.prLabels).toEqual(["secureflow: clean"]);
    });
  });

  describe("Label Transitions & Single-Label Guarantee", () => {
    const scenarios = [
      {
        name: "blocked",
        decision: "BLOCKED",
        findingsCount: 1,
        label: "secureflow: blocked",
        color: "d73a4a",
      },
      {
        name: "warnings",
        decision: "REVIEW REQUIRED",
        findingsCount: 2,
        label: "secureflow: warnings",
        color: "fbca04",
      },
      {
        name: "clean",
        decision: "PASS",
        findingsCount: 0,
        label: "secureflow: clean",
        color: "0e8a16",
      },
    ] as const;

    it.each(scenarios)(
      "transitions from none -> $name creating $label with #$color",
      async (target) => {
        const { client, state } = createStatefulMockClient({ prLabels: ["enhancement"] });

        const res = await syncPullRequestStatusLabels({
          client,
          owner: "acme",
          repo: "api",
          prNumber: 12,
          decision: target.decision,
          findingsCount: target.findingsCount,
          config: { enabled: true },
        });

        expect(res).toMatchObject({
          action: "APPLIED",
          statusKey: target.name,
          appliedLabel: target.label,
          createdLabel: target.label,
        });
        expect(state.repoLabels.get(target.label.toLowerCase())?.color).toBe(target.color);
        expect(state.prLabels).toEqual(["enhancement", target.label]);
      },
    );

    const swapPairs = scenarios.flatMap((from) =>
      scenarios.filter((to) => to.name !== from.name).map((to) => ({ from, to })),
    );

    it.each(swapPairs)(
      "swaps $from.label -> $to.label while leaving only one SecureFlow status label and keeping unrelated labels",
      async ({ from, to }) => {
        const { client, state } = createStatefulMockClient({
          repoLabels: [{ name: from.label, color: from.color }],
          prLabels: ["dependencies", from.label, "skip-secureflow"],
        });

        const res = await syncPullRequestStatusLabels({
          client,
          owner: "acme",
          repo: "api",
          prNumber: 55,
          decision: to.decision,
          findingsCount: to.findingsCount,
          config: { enabled: true },
        });

        expect(res).toEqual({
          action: "SWAPPED",
          statusKey: to.name,
          appliedLabel: to.label,
          removedLabels: [from.label],
          createdLabel: to.label,
        });
        expect(state.prLabels).toEqual(["dependencies", "skip-secureflow", to.label]);
      },
    );

    it("is idempotent when the target status label is already applied", async () => {
      const { client, state, spies } = createStatefulMockClient({
        repoLabels: [{ name: "secureflow: clean", color: "0e8a16" }],
        prLabels: ["bug", "secureflow: clean"],
      });

      const res = await syncPullRequestStatusLabels({
        client,
        owner: "acme",
        repo: "api",
        prNumber: 101,
        decision: "PASS",
        findingsCount: 0,
        config: { enabled: true },
      });

      expect(res).toEqual({
        action: "UNCHANGED",
        statusKey: "clean",
        appliedLabel: "secureflow: clean",
      });
      expect(spies.addLabels).not.toHaveBeenCalled();
      expect(spies.removeLabel).not.toHaveBeenCalled();
      expect(state.prLabels).toEqual(["bug", "secureflow: clean"]);
    });

    it("deduplicates if multiple SecureFlow status labels are present simultaneously", async () => {
      const { client, state } = createStatefulMockClient({
        repoLabels: [
          { name: "secureflow: blocked", color: "d73a4a" },
          { name: "secureflow: warnings", color: "fbca04" },
          { name: "secureflow: clean", color: "0e8a16" },
        ],
        prLabels: ["feature", "secureflow: blocked", "secureflow: warnings", "secureflow: clean"],
      });

      const res = await syncPullRequestStatusLabels({
        client,
        owner: "acme",
        repo: "api",
        prNumber: 77,
        decision: "PASS",
        findingsCount: 0,
        config: { enabled: true },
      });

      expect(res).toEqual({
        action: "SWAPPED",
        statusKey: "clean",
        appliedLabel: "secureflow: clean",
        removedLabels: ["secureflow: blocked", "secureflow: warnings"],
      });
      expect(state.prLabels).toEqual(["feature", "secureflow: clean"]);
    });

    it("supports custom label names via config and still removes sibling custom labels on transition", async () => {
      const defs = resolveStatusLabelDefinitions({
        enabled: true,
        labels: { blocked: "sec: block", warnings: "sec: warn", clean: "sec: ok" },
      });
      expect(defs.blocked.name).toBe("sec: block");
      expect(defs.blocked.color).toBe("d73a4a");

      const { client, state } = createStatefulMockClient({
        repoLabels: [{ name: "sec: block", color: "d73a4a" }],
        prLabels: ["sec: block"],
      });

      const res = await syncPullRequestStatusLabels({
        client,
        owner: "acme",
        repo: "api",
        prNumber: 88,
        decision: "PASS",
        findingsCount: 0,
        config: {
          enabled: true,
          labels: { blocked: "sec: block", warnings: "sec: warn", clean: "sec: ok" },
        },
      });

      expect(res).toEqual({
        action: "SWAPPED",
        statusKey: "clean",
        appliedLabel: "sec: ok",
        removedLabels: ["sec: block"],
        createdLabel: "sec: ok",
      });
      expect(state.prLabels).toEqual(["sec: ok"]);
    });
  });

  describe("Graceful Degradation", () => {
    it("returns FAILED_GRACEFULLY without throwing when GitHub issues:write permission is missing", async () => {
      const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
      const { client, state } = createStatefulMockClient();
      const forbiddenErr = new Error("Resource not accessible by integration") as Error & {
        status?: number;
      };
      forbiddenErr.status = 403;
      state.failGetLabelWith = forbiddenErr;

      const res = await syncPullRequestStatusLabels({
        client,
        owner: "acme",
        repo: "api",
        prNumber: 15,
        decision: "BLOCKED",
        findingsCount: 1,
        config: { enabled: true },
      });

      expect(res.action).toBe("FAILED_GRACEFULLY");
      expect(res.warning).toContain("Resource not accessible by integration");
      expect(warnSpy).toHaveBeenCalled();
      warnSpy.mockRestore();
    });
  });
});
