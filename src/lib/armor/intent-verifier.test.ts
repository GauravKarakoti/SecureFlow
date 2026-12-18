import { describe, expect, it } from "vitest";
import { declareAndSignIntent } from "./intent-signing";
import {
  createIntentReplayCache,
  evaluateIntentPolicyGuards,
  verifyScopeAttenuation,
} from "./intent-verifier";

describe("intent-verifier (#2622)", () => {
  const key = "test-intent-signing-key-32bytes-minimum";

  it("rejects scope escalation in delegated child execution plans", () => {
    const parent = {
      goal: "Remediate SQLi",
      proposedTools: ["github:create_pr", "git:read_blob"],
      targetPaths: ["src/db"],
    };

    expect(
      verifyScopeAttenuation(parent, {
        goal: "Remediate file",
        proposedTools: ["git:read_blob"],
        targetPaths: ["src/db/users.ts"],
      }).allowed,
    ).toBe(true);

    const badTool = verifyScopeAttenuation(parent, {
      goal: "Escalate",
      proposedTools: ["shell:exec"],
      targetPaths: ["src/db/users.ts"],
    });
    expect(badTool.allowed).toBe(false);
    expect(badTool.reason).toContain("shell:exec");

    const badPath = verifyScopeAttenuation(parent, {
      goal: "Escalate path",
      proposedTools: ["git:read_blob"],
      targetPaths: [".github/workflows/ci.yml"],
    });
    expect(badPath.allowed).toBe(false);
  });

  it("enforces bounded expiry windows and JTI replay protection", () => {
    const cache = createIntentReplayCache({ maxEntries: 50, ttlMs: 60_000 });
    const intent = declareAndSignIntent(
      "armoriq-remediator",
      { goal: "Patch", proposedTools: ["github:create_pr"], targetPaths: ["src/a.ts"] },
      key,
    );

    const expired = evaluateIntentPolicyGuards(intent, {
      nowMs: intent.timestamp + 120_000,
      maxAgeMs: 60_000,
    });
    expect(expired.valid).toBe(false);
    expect(expired.reasonCode).toBe("EXPIRED");

    const first = evaluateIntentPolicyGuards(intent, {
      nowMs: intent.timestamp + 1_000,
      maxAgeMs: 60_000,
      replayCache: cache,
    });
    expect(first.valid).toBe(true);

    const replay = evaluateIntentPolicyGuards(intent, {
      nowMs: intent.timestamp + 2_000,
      maxAgeMs: 60_000,
      replayCache: cache,
    });
    expect(replay.valid).toBe(false);
    expect(replay.reasonCode).toBe("REPLAYED_INTENT");
  });
});
