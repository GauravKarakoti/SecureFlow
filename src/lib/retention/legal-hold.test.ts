import { describe, expect, it } from "vitest";
import { partitionRetentionCandidates } from "./legal-hold";
import { retentionFor } from "./policy";

describe("Retention Legal-Hold & Compliance-Floor Guard (#2323)", () => {
  const now = new Date("2026-12-01T00:00:00.000Z");

  it("retains records under legal hold, open incident lock, or compliance floor", () => {
    const rule = retentionFor("findingSnippet", {}, now); // 90 days cutoff
    const daysAgo = (d: number) => new Date(now.getTime() - d * 24 * 60 * 60 * 1000);

    const result = partitionRetentionCandidates(
      [
        { id: "purge-ok", repositoryId: "repo-1", createdAt: daysAgo(120) },
        { id: "held-repo", repositoryId: "repo-legal", createdAt: daysAgo(400) },
        { id: "open-inc", repositoryId: "repo-1", createdAt: daysAgo(150), openIncident: true },
        {
          id: "soc2-floor",
          repositoryId: "repo-1",
          createdAt: daysAgo(200),
          frameworks: ["SOC2"],
        },
        { id: "too-recent", repositoryId: "repo-1", createdAt: daysAgo(30) },
      ],
      rule.cutoff,
      {
        now,
        heldRepositoryIds: ["repo-legal"],
      },
    );

    expect(result.eligibleForPurge.map((r) => r.id)).toEqual(["purge-ok"]);
    expect(result.retainedWithReason).toHaveLength(3);
    expect(result.retainedWithReason[0].reasons).toEqual(["LEGAL_HOLD_ACTIVE"]);
    expect(result.retainedWithReason[1].reasons).toEqual(["OPEN_INCIDENT_LOCK"]);
    expect(result.retainedWithReason[2]).toMatchObject({
      reasons: ["COMPLIANCE_FLOOR_NOT_MET"],
      requiredMinimumDays: 365,
    });
  });
});
