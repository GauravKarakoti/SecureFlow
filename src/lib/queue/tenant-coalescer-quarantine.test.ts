import { describe, expect, it } from "vitest";
import {
  classifyDlqPoisonPill,
  coalesceTenantScanQueue,
} from "./tenant-coalescer-quarantine";
import { coalesceAndFairOrderTenantJobs } from "./job-coalescer";
import { evaluateDlqQuarantine } from "./dlq-auto-retry";

describe("tenant-coalescer-quarantine", () => {
  it("coalesces superseded force-push commits per PR and interleaves tenants fairly", () => {
    const plan = coalesceAndFairOrderTenantJobs([
      {
        id: "j1",
        tenantId: "tenant-a",
        repositoryFullName: "acme/repo-1",
        prNumber: 10,
        headSha: "sha-1",
      },
      {
        id: "j2",
        tenantId: "tenant-a",
        repositoryFullName: "acme/repo-1",
        prNumber: 10,
        headSha: "sha-2", // supersedes sha-1
      },
      {
        id: "j3",
        tenantId: "tenant-a",
        repositoryFullName: "acme/repo-2",
        prNumber: 11,
        headSha: "sha-a2",
      },
      {
        id: "j4",
        tenantId: "tenant-b",
        repositoryFullName: "acme/repo-3",
        prNumber: 1,
        headSha: "sha-b1",
      },
    ]);

    expect(plan.supersededJobIds).toEqual(["j1"]);
    expect(plan.scheduledJobs.map((j) => j.id)).toEqual(["j2", "j4", "j3"]);

    const direct = coalesceTenantScanQueue([
      { id: "d1", tenantId: "t1", repositoryFullName: "acme/r1", prNumber: 1, headSha: "s1" },
      { id: "d2", tenantId: "t1", repositoryFullName: "acme/r1", prNumber: 1, headSha: "s1" },
    ]);
    expect(direct.coalescedDuplicateIds).toEqual(["d2"]);
  });

  it("quarantines poison-pill fatal errors and exhausted attempts via dlq-auto-retry", () => {
    expect(
      classifyDlqPoisonPill({
        jobId: "dlq-1",
        attemptCount: 1,
        errorCode: "MALFORMED_DIFF",
      }),
    ).toMatchObject({ disposition: "QUARANTINED" });

    expect(
      evaluateDlqQuarantine({
        jobId: "dlq-2",
        attemptCount: 5,
        maxAttempts: 5,
        errorMessage: "ETIMEDOUT",
      }),
    ).toMatchObject({ disposition: "QUARANTINED" });

    expect(
      evaluateDlqQuarantine({
        jobId: "dlq-3",
        attemptCount: 2,
        maxAttempts: 5,
        errorMessage: "Transient 503",
      }),
    ).toMatchObject({ disposition: "RETRYABLE" });
  });
});
