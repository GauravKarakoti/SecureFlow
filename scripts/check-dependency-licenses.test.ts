import { describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  DEFAULT_POLICY_RELATIVE_PATH,
  evaluateProductionLicenses,
  isLicenseAllowedBySpdx,
} from "./check-dependency-licenses";

function createTempRepo(lockPackages: Record<string, unknown>, policy: unknown): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "license-check-test-"));
  fs.mkdirSync(path.join(tmpDir, ".github"), { recursive: true });
  fs.writeFileSync(
    path.join(tmpDir, "package-lock.json"),
    JSON.stringify({ lockfileVersion: 3, packages: lockPackages }, null, 2),
    "utf8",
  );
  fs.writeFileSync(
    path.join(tmpDir, DEFAULT_POLICY_RELATIVE_PATH),
    JSON.stringify(policy, null, 2),
    "utf8",
  );
  return tmpDir;
}

describe("Production dependency license checker (#2913)", () => {
  it("passes cleanly across the repository package-lock.json and documents allowlist in CONTRIBUTING.md", () => {
    const repoRoot = process.cwd();
    const report = evaluateProductionLicenses(repoRoot);

    expect(report.configErrors).toEqual([]);
    expect(report.violations).toEqual([]);
    expect(report.totalProductionPackages).toBeGreaterThan(500);
    expect(report.licenseSummary.MIT).toBeGreaterThan(0);

    const policy = JSON.parse(
      fs.readFileSync(path.resolve(repoRoot, DEFAULT_POLICY_RELATIVE_PATH), "utf8"),
    ) as { allowlist: string[] };
    const contributing = fs.readFileSync(path.resolve(repoRoot, "CONTRIBUTING.md"), "utf8");
    expect(contributing).toContain("Dependency License Allowlist");
    for (const spdx of policy.allowlist) {
      expect(contributing).toContain(`\`${spdx}\``);
    }
  });

  it("evaluates compound SPDX expressions properly", () => {
    const allow = new Set(["mit", "apache-2.0", "bsd-3-clause", "isc"]);
    expect(isLicenseAllowedBySpdx("MIT", allow)).toBe(true);
    expect(isLicenseAllowedBySpdx("(MPL-2.0 OR Apache-2.0)", allow)).toBe(true);
    expect(isLicenseAllowedBySpdx("(MIT AND BSD-3-Clause)", allow)).toBe(true);
    expect(isLicenseAllowedBySpdx("(GPL-3.0-only AND MIT)", allow)).toBe(false);
    expect(isLicenseAllowedBySpdx("GPL-3.0-only", allow)).toBe(false);
    expect(isLicenseAllowedBySpdx("UNKNOWN", allow)).toBe(false);
  });

  it("fails on disallowed or unknown production dependency licenses while ignoring dev dependencies", () => {
    const tmpDir = createTempRepo(
      {
        "": { name: "app", version: "1.0.0" },
        "node_modules/good-pkg": { version: "1.0.0", license: "MIT" },
        "node_modules/copyleft-pkg": { version: "2.1.0", license: "GPL-3.0-only" },
        "node_modules/mystery-pkg": { version: "0.5.0" },
        "node_modules/dev-copyleft": { version: "1.0.0", license: "AGPL-3.0-only", dev: true },
      },
      {
        allowlist: ["MIT", "Apache-2.0"],
        exceptions: [],
      },
    );

    try {
      const report = evaluateProductionLicenses(tmpDir);
      expect(report.configErrors).toEqual([]);
      expect(report.totalProductionPackages).toBe(3);
      expect(report.violations).toHaveLength(2);
      expect(report.violations.map((v) => v.packageName)).toEqual(["copyleft-pkg", "mystery-pkg"]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("rejects exceptions missing a justification reason and honors justified exceptions", () => {
    const invalidDir = createTempRepo(
      {
        "": { name: "app", version: "1.0.0" },
        "node_modules/special-pkg": { version: "1.0.0", license: "LGPL-3.0-or-later" },
      },
      {
        allowlist: ["MIT"],
        exceptions: [{ package: "special-pkg", license: "LGPL-3.0-or-later", reason: "" }],
      },
    );

    try {
      const invalidReport = evaluateProductionLicenses(invalidDir);
      expect(invalidReport.configErrors.length).toBeGreaterThan(0);
    } finally {
      fs.rmSync(invalidDir, { recursive: true, force: true });
    }

    const validDir = createTempRepo(
      {
        "": { name: "app", version: "1.0.0" },
        "node_modules/special-pkg": { version: "1.0.0", license: "LGPL-3.0-or-later" },
      },
      {
        allowlist: ["MIT"],
        exceptions: [
          {
            package: "special-pkg",
            license: "LGPL-3.0-or-later",
            reason: "Dynamically loaded unmodified native library reviewed by security team.",
          },
        ],
      },
    );

    try {
      const validReport = evaluateProductionLicenses(validDir);
      expect(validReport.configErrors).toEqual([]);
      expect(validReport.violations).toEqual([]);
      expect(validReport.appliedExceptions).toHaveLength(1);
      expect(validReport.appliedExceptions[0].packageName).toBe("special-pkg");
    } finally {
      fs.rmSync(validDir, { recursive: true, force: true });
    }
  });
});
