import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { FINGERPRINT_ALGORITHM_VERSION, dynamicFingerprintEngine } from "@/lib/armor/fingerprint";
import {
  FINGERPRINT_SNAPSHOT_PATH,
  FIXTURES_DIR,
  computeFixtureFingerprintSnapshot,
  diffFixtureFingerprintSnapshot,
  loadAllRuleFixtureSpecs,
  type FixtureFingerprintSnapshot,
} from "./fingerprint-fixtures";

const SHA256_HEX = /^[a-f0-9]{64}$/;

describe("Rule fixture fingerprint stability (#2917)", () => {
  it("stores valid SHA-256 fingerprints for every *.vulnerable.* disk fixture and inline rule suite", () => {
    const stored = JSON.parse(
      fs.readFileSync(FINGERPRINT_SNAPSHOT_PATH, "utf8"),
    ) as FixtureFingerprintSnapshot;

    const diskVulnerableFiles = fs
      .readdirSync(FIXTURES_DIR)
      .filter((name) => name.includes(".vulnerable."))
      .sort();

    expect(diskVulnerableFiles.length).toBeGreaterThanOrEqual(60);

    for (const file of diskVulnerableFiles) {
      const entry = stored.fixtures[file];
      expect(entry, `Missing stored fingerprint snapshot for fixture ${file}`).toBeDefined();
      expect(
        entry.findings.length,
        `Fixture ${file} must produce at least one finding fingerprint`,
      ).toBeGreaterThan(0);
    }

    const specs = loadAllRuleFixtureSpecs();
    for (const spec of specs) {
      const entry = stored.fixtures[spec.id];
      expect(entry, `Snapshot missing fixture "${spec.id}"`).toBeDefined();
      for (const f of entry.findings) {
        expect(f.dynamicFingerprint).toMatch(SHA256_HEX);
        if (f.fingerprint !== null) {
          expect(f.fingerprint).toMatch(SHA256_HEX);
        }
      }
    }
  });

  it("matches stored fixture fingerprints offline with no unrecorded drift or version bump", () => {
    const stored = JSON.parse(
      fs.readFileSync(FINGERPRINT_SNAPSHOT_PATH, "utf8"),
    ) as FixtureFingerprintSnapshot;
    const computed = computeFixtureFingerprintSnapshot(stored.migrationNote);

    const diff = diffFixtureFingerprintSnapshot(stored, computed);
    expect(diff.reasons, diff.reasons.join("\n")).toEqual([]);
    expect(diff.matches).toBe(true);

    // Ensure docs/fingerprint-migrations.md records the active version and migration process.
    const migrationDocPath = path.resolve(process.cwd(), "docs/fingerprint-migrations.md");
    const migrationDoc = fs.readFileSync(migrationDocPath, "utf8");
    expect(migrationDoc).toContain(`\`${FINGERPRINT_ALGORITHM_VERSION}\``);
    expect(migrationDoc).toContain("Migration History");
  });

  it("fails with a clear explanation when fingerprint output changes without a version bump", () => {
    const baseline = computeFixtureFingerprintSnapshot("Baseline snapshot");
    const firstKey = Object.keys(baseline.fixtures)[0];
    const mutated: FixtureFingerprintSnapshot = structuredClone(baseline);

    mutated.fixtures[firstKey].findings[0].dynamicFingerprint = "0".repeat(64);
    if (mutated.fixtures[firstKey].findings[0].fingerprint !== null) {
      mutated.fixtures[firstKey].findings[0].fingerprint = "f".repeat(64);
    }

    const diff = diffFixtureFingerprintSnapshot(baseline, mutated);
    expect(diff.matches).toBe(false);
    expect(diff.reasons.some((r) => r.includes(firstKey))).toBe(true);
    expect(diff.reasons.some((r) => r.includes("docs/fingerprint-migrations.md"))).toBe(true);
  });

  it("fails with a clear explanation when a version bump is not recorded in the snapshot", () => {
    dynamicFingerprintEngine.resetToDefaults();
    const baseline = computeFixtureFingerprintSnapshot("Baseline snapshot");
    const bumped: FixtureFingerprintSnapshot = {
      ...baseline,
      fingerprintVersion: "99.0.0",
    };

    const diff = diffFixtureFingerprintSnapshot(baseline, bumped);
    expect(diff.matches).toBe(false);
    expect(diff.reasons[0]).toContain("Fingerprint algorithm version mismatch");
    expect(diff.reasons[0]).toContain("docs/fingerprint-migrations.md");
  });
});
