import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { auditLockfileSha512Coverage, validateSriIntegrityHash } from "./integrity-spdx-gate";
import { auditPackageLockSha512Coverage, verifyPackageLockIntegrity } from "./lockfile-integrity";
import { gateSbomReleasePolicy, PERMISSIVE_ONLY_POLICY } from "./spdx-license-policy";

function makeSha512Sri(seed: string): string {
  return `sha512-${createHash("sha512").update(seed).digest("base64")}`;
}

describe("lockfile SHA-512 integrity-hash auditor & copyleft SPDX license-compatibility gate", () => {
  it("validates SHA-512 SRI digest format & byte lengths and rejects weak/malformed digests", () => {
    const valid = validateSriIntegrityHash(makeSha512Sri("react@19.0.0"));
    expect(valid.validFormat).toBe(true);
    expect(valid.algorithm).toBe("sha512");
    expect(valid.meetsSha512Policy).toBe(true);
    expect(valid.isWeak).toBe(false);

    const weak = validateSriIntegrityHash(
      `sha1-${createHash("sha1").update("x").digest("base64")}`,
    );
    expect(weak.validFormat).toBe(true);
    expect(weak.isWeak).toBe(true);
    expect(weak.meetsSha512Policy).toBe(false);

    const truncated = validateSriIntegrityHash("sha512-AAAA");
    expect(truncated.validFormat).toBe(false);
    expect(truncated.isWeak).toBe(true);
  });

  it("audits SHA-512 lockfile coverage and integrates with verifyPackageLockIntegrity", () => {
    const lockJson = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "app", version: "1.0.0" },
        "node_modules/good": {
          version: "1.0.0",
          resolved: "https://registry.npmjs.org/good/-/good-1.0.0.tgz",
          integrity: makeSha512Sri("good"),
        },
        "node_modules/bad": {
          version: "1.0.0",
          resolved: "https://registry.npmjs.org/bad/-/bad-1.0.0.tgz",
          integrity: "sha512-not-64-bytes",
        },
      },
    });

    const lockReport = verifyPackageLockIntegrity(lockJson);
    expect(lockReport.valid).toBe(false);
    expect(lockReport.issues.some((i) => i.code === "MALFORMED_INTEGRITY")).toBe(true);

    const cov = auditPackageLockSha512Coverage(lockJson);
    expect(cov.totalPackages).toBe(2);
    expect(cov.sha512Count).toBe(1);
    expect(cov.sha512CoveragePct).toBe(50);

    const directCov = auditLockfileSha512Coverage([
      { packageName: "good", integrity: makeSha512Sri("good") },
    ]);
    expect(directCov.sha512CoveragePct).toBe(100);
  });

  it("blocks releases with copyleft SPDX violations or non-SHA-512 lockfile hashes via gateSbomReleasePolicy", () => {
    const cleanLock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "app", version: "1.0.0" },
        "node_modules/mit-lib": {
          version: "1.0.0",
          resolved: "https://registry.npmjs.org/mit-lib/-/mit-lib-1.0.0.tgz",
          integrity: makeSha512Sri("mit-lib"),
        },
      },
    });

    const passGate = gateSbomReleasePolicy({
      dependencies: [
        {
          name: "mit-lib",
          version: "1.0.0",
          manifestFile: "package.json",
          ecosystem: "npm",
          license: "MIT",
        },
      ],
      lockfileContent: cleanLock,
      policy: PERMISSIVE_ONLY_POLICY,
      distributionModel: "SAAS",
      requireSha512: true,
    });
    expect(passGate.gate.decision).toBe("PASS");

    const blockedGate = gateSbomReleasePolicy({
      dependencies: [
        {
          name: "copyleft-lib",
          version: "2.0.0",
          manifestFile: "package.json",
          ecosystem: "npm",
          license: "GPL-3.0-only",
        },
      ],
      lockfileContent: cleanLock,
      policy: PERMISSIVE_ONLY_POLICY,
      distributionModel: "PROPRIETARY",
      requireSha512: true,
    });
    expect(blockedGate.gate.decision).toBe("BLOCK");
    expect(blockedGate.gate.copyleftViolationsCount).toBe(1);
  });
});
