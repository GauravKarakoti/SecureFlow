import { describe, expect, it } from "vitest";
import {
  reconcileReappearingFindings,
  scoreSecretRotationUrgency,
} from "./rotation-urgency";
import { prioritizeSecretRotations } from "./secret-rotation";
import { filterStaleAutoResolveCandidates } from "./auto-resolve";

describe("rotation-urgency", () => {
  const now = new Date("2026-12-20T12:00:00Z");

  it("ranks leaked credentials by provider blast radius, exposure age, and public repo visibility without leaking secrets", () => {
    const rawSecret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
    const ranked = prioritizeSecretRotations([
      {
        id: "s-readonly",
        providerCategory: "READ_ONLY_TOKEN",
        firstSeenAt: new Date("2026-12-20T10:00:00Z"),
        isPublicRepo: false,
        now,
      },
      {
        id: "s-iam-public",
        providerCategory: "CLOUD_IAM",
        firstSeenAt: new Date("2026-12-18T12:00:00Z"),
        isPublicRepo: true,
        note: `Found ${rawSecret} in CI config`,
        now,
      },
      {
        id: "s-rotated",
        providerCategory: "CLOUD_IAM",
        firstSeenAt: new Date("2026-12-10T00:00:00Z"),
        isPublicRepo: true,
        rotationConfirmedAt: new Date("2026-12-19T00:00:00Z"),
        now,
      },
    ]);

    expect(ranked[0].id).toBe("s-iam-public");
    expect(ranked[0].tier).toBe("IMMEDIATE");
    expect(ranked[0].redactedSummary).not.toContain(rawSecret);
    expect(ranked[1].id).toBe("s-readonly");
    expect(ranked[2].tier).toBe("ROTATED");
    expect(ranked[2].urgencyScore).toBe(0);

    const single = scoreSecretRotationUrgency({
      id: "s-ci",
      providerCategory: "CI_CD_TOKEN",
      firstSeenAt: new Date("2026-12-17T12:00:00Z"),
      now,
    });
    expect(single.tier).toBe("URGENT");
  });

  it("blocks auto-resolve for fingerprints that reappear in a newer scan", () => {
    const reconciled = reconcileReappearingFindings(
      [
        { fingerprint: "fp-fixed", fileLocation: "src/a.ts" },
        { fingerprint: "fp-reappeared", fileLocation: "src/b.ts" },
      ],
      ["fp-reappeared"],
    );
    expect(reconciled.eligibleForAutoResolve.map((f) => f.fingerprint)).toEqual(["fp-fixed"]);
    expect(reconciled.blockedByReappearance.map((f) => f.fingerprint)).toEqual(["fp-reappeared"]);

    const wired = filterStaleAutoResolveCandidates(
      [
        { fingerprint: "fp-1", fileLocation: "src/a.ts" },
        { fingerprint: "fp-2", fileLocation: "src/b.ts" },
      ],
      new Set(["fp-2"]),
    );
    expect(wired.eligibleForAutoResolve).toHaveLength(1);
    expect(wired.blockedByReappearance).toHaveLength(1);
  });
});
