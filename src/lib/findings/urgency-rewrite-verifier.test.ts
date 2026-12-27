import { describe, expect, it } from "vitest";
import { computeSecretRotationUrgencyWithDecay } from "./rotation-urgency";
import { verifySecretRemovedFromRefs } from "./secret-history-rewrite";

describe("urgency-rewrite-verifier", () => {
  it("escalates rotation urgency via exposure-age decay and default-branch visibility", () => {
    const now = new Date("2026-12-27T12:00:00Z");
    const firstSeenAt = new Date("2026-12-26T12:00:00Z"); // 24h ago

    const pubDefault = computeSecretRotationUrgencyWithDecay({
      id: "sec-1",
      providerCategory: "CLOUD_IAM",
      firstSeenAt,
      isPublicRepo: true,
      onDefaultBranch: true,
      now,
    });
    expect(pubDefault.decay.tier).toBe("IMMEDIATE_P0");
    expect(pubDefault.decay.slaBreached).toBe(true);

    const rotated = computeSecretRotationUrgencyWithDecay({
      id: "sec-2",
      providerCategory: "CLOUD_IAM",
      firstSeenAt,
      isPublicRepo: true,
      onDefaultBranch: true,
      rotationConfirmedAt: now,
      now,
    });
    expect(rotated.decay.tier).toBe("ROTATED");
    expect(rotated.decay.urgencyScore).toBe(0);
  });

  it("detects residual secret exposure in tags/branches after incomplete git-history rewrite", () => {
    const dirty = verifySecretRemovedFromRefs("fp-aws-key-1", [
      { refName: "refs/heads/main", commitHash: "abc123", matchedFingerprints: [] },
      { refName: "refs/tags/v1.0.0", commitHash: "old999", matchedFingerprints: ["fp-aws-key-1"] },
    ]);
    expect(dirty.cleanRewrite).toBe(false);
    expect(dirty.status).toBe("RESIDUAL_EXPOSURE_DETECTED");
    expect(dirty.offendingRefs).toEqual([{ refName: "refs/tags/v1.0.0", commitHash: "old999" }]);

    const clean = verifySecretRemovedFromRefs("fp-aws-key-1", [
      { refName: "refs/heads/main", commitHash: "abc123", matchedFingerprints: [] },
    ]);
    expect(clean.cleanRewrite).toBe(true);
    expect(clean.status).toBe("CLEAN_REWRITE");
  });
});
