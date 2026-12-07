import { describe, expect, it } from "vitest";
import { evaluateScanJobCoalescing } from "./job-coalescer";

describe("job-coalescer (#2515)", () => {
  it("coalesces duplicate headSha deliveries onto the existing active job", () => {
    const res = evaluateScanJobCoalescing(
      { repositoryFullName: "org/repo", prNumber: 42, headSha: "sha-2" },
      [
        {
          id: "job-1",
          repositoryFullName: "org/repo",
          prNumber: 42,
          headSha: "sha-2",
          status: "PENDING",
          queuedAtMs: 1000,
        },
        {
          id: "job-other-pr",
          repositoryFullName: "org/repo",
          prNumber: 99,
          headSha: "sha-x",
          status: "RUNNING",
          queuedAtMs: 900,
        },
      ],
    );

    expect(res.decision).toBe("COALESCE_EXISTING");
    expect(res.coalesceTargetId).toBe("job-1");
    expect(res.supersedeJobIds).toEqual([]);
    expect(res.activeCountForPr).toBe(1);
  });

  it("marks older active commits for superseding when a newer headSha arrives", () => {
    const res = evaluateScanJobCoalescing(
      { repositoryFullName: "org/repo", prNumber: 42, headSha: "sha-3" },
      [
        {
          id: "job-1",
          repositoryFullName: "org/repo",
          prNumber: 42,
          headSha: "sha-1",
          status: "RUNNING",
          queuedAtMs: 1000,
        },
        {
          id: "job-2",
          repositoryFullName: "org/repo",
          prNumber: 42,
          headSha: "sha-2",
          status: "PENDING",
          queuedAtMs: 2000,
        },
      ],
      { maxActivePerPr: 1 },
    );

    expect(res.decision).toBe("SUPERSEDE_PRIOR");
    expect(res.supersedeJobIds).toEqual(["job-2", "job-1"]);
  });
});
