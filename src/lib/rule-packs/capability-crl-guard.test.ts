import { describe, expect, it } from "vitest";
import { diffRulePackCapabilities, verifyRulePackAgainstCrl } from "./capability-crl-guard";
import {
  diffRulePackVersionCapabilities,
  signRulePack,
  verifyRulePackManifest,
  type RulePack,
} from "./manifest";
import { runRulePacksInSandbox } from "./sandbox-worker";

function createTestPack(overrides?: {
  version?: string;
  readContent?: boolean;
  network?: boolean;
  readPatch?: boolean;
  keyId?: string;
}): RulePack {
  return {
    schemaVersion: "1.0",
    metadata: {
      id: "org-sec-pack",
      name: "Org Security Pack",
      version: overrides?.version ?? "1.0.0",
      author: "SecOps",
      description: "Custom scan rule pack",
    },
    permissions: {
      readFiles: true,
      readPatch: overrides?.readPatch ?? true,
      readContent: overrides?.readContent ?? false,
      emitAnnotations: true,
      network: overrides?.network ?? false,
      filesystem: false,
      env: false,
      timeoutMs: 300,
      maxMemoryMb: 32,
    },
    rules: [
      {
        id: "CUSTOM_EVAL",
        name: "No eval",
        severity: "HIGH",
        evaluate: `function evaluate() { return []; }`,
      },
    ],
    tests: [
      {
        name: "smoke",
        files: [{ filename: "a.ts", patch: "+const x = 1;" }],
        expectedCount: 0,
      },
    ],
  };
}

describe("capability-crl-guard (#3385)", () => {
  it("flags capability escalation even when multiple other permissions are reduced or version downgrades", () => {
    const prev = createTestPack({
      version: "1.1.0",
      readPatch: true,
      readContent: false,
    }).permissions;
    const next = createTestPack({
      version: "1.2.0",
      readPatch: false,
      readContent: true,
    }).permissions;
    next.emitAnnotations = false;
    next.timeoutMs = 200;

    // 3 reductions (`readPatch`, `emitAnnotations`, `timeoutMs`) + 1 escalation (`readContent`) -> ESCALATION must dominate!
    const diff = diffRulePackCapabilities(prev, next, "1.1.0", "1.2.0");
    expect(diff.classification).toBe("CAPABILITY_ESCALATION");
    expect(diff.requiresAdminApproval).toBe(true);
    expect(diff.escalatedFlags).toEqual(["readContent"]);
    expect(diff.reducedFlags).toEqual(["readPatch", "emitAnnotations"]);

    const downgrade = diffRulePackCapabilities(prev, prev, "1.2.0", "1.1.0");
    expect(downgrade.versionDowngrade).toBe(true);
    expect(downgrade.classification).toBe("CAPABILITY_ESCALATION");
  });

  it("rejects revoked signing keyIds, missing keyIds when audited, and yanked versions", () => {
    const revoked = verifyRulePackAgainstCrl(
      { keyId: "compromised-k1", packId: "p1", version: "1.0.0" },
      [{ keyId: "compromised-k1", reason: "Leaked CI secret" }],
    );
    expect(revoked.valid).toBe(false);
    expect(revoked.code).toBe("KEY_REVOKED");

    const yanked = verifyRulePackAgainstCrl({ keyId: "good-k1", packId: "p1", version: "1.0.1" }, [
      { packId: "p1", yankedVersions: ["1.0.1"] },
    ]);
    expect(yanked.valid).toBe(false);
    expect(yanked.code).toBe("PACK_VERSION_YANKED");

    const missingKeyId = verifyRulePackAgainstCrl(
      { keyId: "", packId: "p1", version: "1.0.2", requireKeyId: true },
      [],
    );
    expect(missingKeyId.valid).toBe(false);
    expect(missingKeyId.code).toBe("KEY_ID_REQUIRED");
  });

  it("blocks revoked keys and unapproved capability upgrades inside manifest and sandbox-worker", async () => {
    const hmacSecret = "super-secret-hmac-key-for-tests-1234";
    const signed = signRulePack(createTestPack({ version: "1.0.0" }), {
      algorithm: "hmac-sha256",
      keyId: "key-revoked",
      secretOrPrivateKey: hmacSecret,
    });

    const manifestBlocked = verifyRulePackManifest(signed, {
      hmacSecrets: { "key-revoked": hmacSecret },
      crlEntries: [{ keyId: "key-revoked", reason: "Rotated key" }],
    });
    expect(manifestBlocked.ok).toBe(false);
    if (!manifestBlocked.ok) {
      expect(manifestBlocked.code).toBe("KEY_REVOKED");
    }

    const activeSecret = "active-secret-hmac-key-for-tests-999";
    const upgradedPack = signRulePack(createTestPack({ version: "2.0.0", readContent: true }), {
      algorithm: "hmac-sha256",
      keyId: "key-active",
      secretOrPrivateKey: activeSecret,
    });

    const priorPack = createTestPack({ version: "1.0.0", readContent: false });
    const diffSummary = diffRulePackVersionCapabilities(priorPack, upgradedPack);
    expect(diffSummary.classification).toBe("CAPABILITY_ESCALATION");

    const sandboxBlocked = await runRulePacksInSandbox([upgradedPack], [], {
      policy: {
        allowReadContent: true,
        hmacSecrets: { "key-active": activeSecret },
      },
      previousPackSnapshots: {
        "org-sec-pack": { version: "1.0.0", permissions: priorPack.permissions },
      },
    });
    expect(sandboxBlocked.disabledPacks).toHaveLength(1);
    expect(sandboxBlocked.disabledPacks[0]?.reason).toBe("permission_denied");
  });
});
