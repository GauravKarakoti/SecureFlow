import { describe, it, expect } from "vitest";
import { REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import {
  compareScans,
  isScanFailed,
  isScanPartial,
  computeSeverityCounts,
  createEmptySeverityCounts,
  type ComparableScanInput,
  type ScanFindingItem,
} from "./comparison";

function makeFinding(overrides: Partial<ScanFindingItem> = {}): ScanFindingItem {
  return {
    id: `finding-${Math.random().toString(36).substring(2, 9)}`,
    fingerprint: `fp-${Math.random().toString(36).substring(2, 9)}`,
    type: "Vulnerability",
    severity: "HIGH",
    fileLocation: "src/index.ts",
    lineStart: 10,
    lineEnd: 15,
    codeSnippet: "const unsafe = req.query.input;",
    ...overrides,
  };
}

function makeScan(overrides: Partial<ComparableScanInput> = {}): ComparableScanInput {
  return {
    id: `scan-${Math.random().toString(36).substring(2, 9)}`,
    headSha: "abc1234",
    createdAt: new Date().toISOString(),
    riskScore: 20,
    policyDecision: "PASS",
    findings: [],
    status: "COMPLETED",
    totalFiles: 5,
    scannedFiles: 5,
    ...overrides,
  };
}

describe("Scan Comparison (#1923)", () => {
  describe("comparability and validation", () => {
    it("identifies a failed scan via isFailed, status, or error", () => {
      expect(isScanFailed(makeScan({ isFailed: true }))).toBe(true);
      expect(isScanFailed(makeScan({ status: "FAILED" }))).toBe(true);
      expect(isScanFailed(makeScan({ status: "failed" }))).toBe(true);
      expect(isScanFailed(makeScan({ error: "Timeout occurred" }))).toBe(true);
      expect(isScanFailed(makeScan({ isFailed: false, status: "COMPLETED", error: null }))).toBe(
        false,
      );
    });

    it("identifies a partial scan via isPartial, status, or scannedFiles < totalFiles", () => {
      expect(isScanPartial(makeScan({ isPartial: true }))).toBe(true);
      expect(isScanPartial(makeScan({ status: "PARTIAL" }))).toBe(true);
      expect(isScanPartial(makeScan({ status: "partial" }))).toBe(true);
      expect(isScanPartial(makeScan({ totalFiles: 10, scannedFiles: 8 }))).toBe(true);
      expect(isScanPartial(makeScan({ totalFiles: 10, scannedFiles: 10 }))).toBe(false);
    });

    it("returns not comparable with clear message when base scan failed", () => {
      const base = makeScan({ id: "scan-base", status: "FAILED" });
      const target = makeScan({ id: "scan-target" });

      const result = compareScans(base, target);
      expect(result.isComparable).toBe(false);
      expect(result.incomparableReason).toContain("Base scan failed");
      expect(result.summary.newCount).toBe(0);
      expect(result.groups.new.findings).toHaveLength(0);
    });

    it("returns not comparable with clear message when target scan failed", () => {
      const base = makeScan({ id: "scan-base" });
      const target = makeScan({ id: "scan-target", error: "LLM rate limit reached" });

      const result = compareScans(base, target);
      expect(result.isComparable).toBe(false);
      expect(result.incomparableReason).toContain("Target scan failed");
    });

    it("returns not comparable with clear message when base scan is partial", () => {
      const base = makeScan({ id: "scan-base", totalFiles: 12, scannedFiles: 11 });
      const target = makeScan({ id: "scan-target" });

      const result = compareScans(base, target);
      expect(result.isComparable).toBe(false);
      expect(result.incomparableReason).toContain("Base scan is a partial scan");
    });

    it("returns not comparable with clear message when target scan is partial", () => {
      const base = makeScan({ id: "scan-base" });
      const target = makeScan({ id: "scan-target", isPartial: true });

      const result = compareScans(base, target);
      expect(result.isComparable).toBe(false);
      expect(result.incomparableReason).toContain("Target scan is a partial scan");
    });
  });

  describe("diff classification", () => {
    it("handles identical scans: all findings classified as unchanged (0 new, 0 fixed)", () => {
      const f1 = makeFinding({ id: "f1", fingerprint: "fp-1", severity: "CRITICAL" });
      const f2 = makeFinding({ id: "f2", fingerprint: "fp-2", severity: "HIGH" });

      const base = makeScan({ id: "scan-base", findings: [f1, f2] });
      // In a real rescan, IDs might differ but fingerprints are identical
      const f1Rescan = makeFinding({ id: "f1-rescan", fingerprint: "fp-1", severity: "CRITICAL" });
      const f2Rescan = makeFinding({ id: "f2-rescan", fingerprint: "fp-2", severity: "HIGH" });
      const target = makeScan({ id: "scan-target", findings: [f1Rescan, f2Rescan] });

      const result = compareScans(base, target);

      expect(result.isComparable).toBe(true);
      expect(result.summary.newCount).toBe(0);
      expect(result.summary.fixedCount).toBe(0);
      expect(result.summary.unchangedCount).toBe(2);

      expect(result.groups.new.findings).toHaveLength(0);
      expect(result.groups.fixed.findings).toHaveLength(0);
      expect(result.groups.unchanged.findings).toHaveLength(2);

      // Severity counts in unchanged group
      expect(result.summary.unchangedSeverityCounts).toEqual({
        CRITICAL: 1,
        HIGH: 1,
        MEDIUM: 0,
        LOW: 0,
      });
      expect(result.summary.newSeverityCounts).toEqual(createEmptySeverityCounts());
      expect(result.summary.fixedSeverityCounts).toEqual(createEmptySeverityCounts());
    });

    it("handles fully fixed scans: all base findings classified as fixed (0 new, 0 unchanged)", () => {
      const f1 = makeFinding({ id: "f1", fingerprint: "fp-1", severity: "CRITICAL" });
      const f2 = makeFinding({ id: "f2", fingerprint: "fp-2", severity: "MEDIUM" });

      const base = makeScan({ id: "scan-base", findings: [f1, f2] });
      const target = makeScan({ id: "scan-target", findings: [] });

      const result = compareScans(base, target);

      expect(result.isComparable).toBe(true);
      expect(result.summary.newCount).toBe(0);
      expect(result.summary.fixedCount).toBe(2);
      expect(result.summary.unchangedCount).toBe(0);

      expect(result.groups.fixed.findings).toHaveLength(2);
      expect(result.groups.fixed.findings.map((f) => f.id)).toEqual(["f1", "f2"]);

      expect(result.summary.fixedSeverityCounts).toEqual({
        CRITICAL: 1,
        HIGH: 0,
        MEDIUM: 1,
        LOW: 0,
      });
    });

    it("handles fully new findings: all target findings classified as new (0 fixed, 0 unchanged)", () => {
      const f1 = makeFinding({ id: "f1", fingerprint: "fp-old", severity: "LOW" });
      const base = makeScan({ id: "scan-base", findings: [f1] });

      const f2 = makeFinding({ id: "f2", fingerprint: "fp-new-1", severity: "CRITICAL" });
      const f3 = makeFinding({ id: "f3", fingerprint: "fp-new-2", severity: "HIGH" });
      const target = makeScan({ id: "scan-target", findings: [f2, f3] });

      const result = compareScans(base, target);

      expect(result.isComparable).toBe(true);
      expect(result.summary.newCount).toBe(2);
      expect(result.summary.fixedCount).toBe(1);
      expect(result.summary.unchangedCount).toBe(0);

      expect(result.groups.new.findings.map((f) => f.id)).toEqual(["f2", "f3"]);
      expect(result.groups.fixed.findings.map((f) => f.id)).toEqual(["f1"]);

      expect(result.summary.newSeverityCounts).toEqual({
        CRITICAL: 1,
        HIGH: 1,
        MEDIUM: 0,
        LOW: 0,
      });
    });

    it("handles empty scans on both sides correctly", () => {
      const base = makeScan({ id: "scan-base", findings: [] });
      const target = makeScan({ id: "scan-target", findings: [] });

      const result = compareScans(base, target);

      expect(result.isComparable).toBe(true);
      expect(result.summary.newCount).toBe(0);
      expect(result.summary.fixedCount).toBe(0);
      expect(result.summary.unchangedCount).toBe(0);
    });

    it("correctly partitions mixed findings into New, Fixed, and Unchanged with severity counts", () => {
      const fFixed = makeFinding({ id: "f-fixed", fingerprint: "fp-fixed", severity: "HIGH" });
      const fUnchanged1 = makeFinding({ id: "f-u1", fingerprint: "fp-u1", severity: "CRITICAL" });
      const fUnchanged2 = makeFinding({ id: "f-u2", fingerprint: "fp-u2", severity: "LOW" });

      const base = makeScan({ id: "scan-base", findings: [fFixed, fUnchanged1, fUnchanged2] });

      const fNew1 = makeFinding({ id: "f-n1", fingerprint: "fp-n1", severity: "MEDIUM" });
      const fNew2 = makeFinding({ id: "f-n2", fingerprint: "fp-n2", severity: "HIGH" });
      const targetUnchanged1 = makeFinding({
        id: "f-u1-target",
        fingerprint: "fp-u1",
        severity: "CRITICAL",
      });
      const targetUnchanged2 = makeFinding({
        id: "f-u2-target",
        fingerprint: "fp-u2",
        severity: "LOW",
      });

      const target = makeScan({
        id: "scan-target",
        findings: [fNew1, fNew2, targetUnchanged1, targetUnchanged2],
      });

      const result = compareScans(base, target);

      expect(result.isComparable).toBe(true);
      expect(result.summary.newCount).toBe(2);
      expect(result.summary.fixedCount).toBe(1);
      expect(result.summary.unchangedCount).toBe(2);

      // Verify group contents
      expect(result.groups.new.findings.map((f) => f.id)).toEqual(["f-n1", "f-n2"]);
      expect(result.groups.fixed.findings.map((f) => f.id)).toEqual(["f-fixed"]);
      expect(result.groups.unchanged.findings.map((f) => f.id)).toEqual([
        "f-u1-target",
        "f-u2-target",
      ]);

      // Verify severity counts
      expect(result.summary.newSeverityCounts).toEqual({
        CRITICAL: 0,
        HIGH: 1,
        MEDIUM: 1,
        LOW: 0,
      });
      expect(result.summary.fixedSeverityCounts).toEqual({
        CRITICAL: 0,
        HIGH: 1,
        MEDIUM: 0,
        LOW: 0,
      });
      expect(result.summary.unchangedSeverityCounts).toEqual({
        CRITICAL: 1,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 1,
      });
    });

    it("handles whitespace or empty fingerprints safely without false matches", () => {
      const fBaseNoFp = makeFinding({ id: "f-b-nofp", fingerprint: "  " });
      const fTargetNoFp = makeFinding({ id: "f-t-nofp", fingerprint: "" });

      const base = makeScan({ id: "scan-base", findings: [fBaseNoFp] });
      const target = makeScan({ id: "scan-target", findings: [fTargetNoFp] });

      const result = compareScans(base, target);

      expect(result.isComparable).toBe(true);
      // Because neither has a valid fingerprint, target is classified as new and base is fixed
      expect(result.summary.newCount).toBe(1);
      expect(result.summary.fixedCount).toBe(1);
      expect(result.summary.unchangedCount).toBe(0);
    });

    it("counts duplicate fingerprints once and picks the same highest severity representative in either order", () => {
      const base = makeScan({
        id: "base",
        findings: [makeFinding({ id: "base-shared", fingerprint: "fp-shared" })],
      });
      const low = makeFinding({ id: "low", fingerprint: "fp-shared", severity: "LOW" });
      const highSparse = makeFinding({
        id: "high-sparse",
        fingerprint: " fp-shared ",
        severity: "HIGH",
        explanation: null,
      });
      const highRich = makeFinding({
        id: "high-rich",
        fingerprint: "fp-shared",
        severity: "HIGH",
        explanation: "Verified finding",
      });

      for (const findings of [
        [low, highSparse, highRich],
        [highRich, highSparse, low],
      ]) {
        const result = compareScans(base, makeScan({ id: "target", findings }));
        expect(result.summary).toMatchObject({
          newCount: 0,
          fixedCount: 0,
          unchangedCount: 1,
          unchangedSeverityCounts: { HIGH: 1, LOW: 0 },
        });
        expect(result.groups.unchanged.findings.map((finding) => finding.id)).toEqual([
          "high-rich",
        ]);
        expect(result.groups.unchanged.count).toBe(1);
      }
    });

    it("deduplicates new and fixed findings with stable counts and ordering", () => {
      const fixedHigh = makeFinding({
        id: "fixed-high",
        fingerprint: "fp-fixed",
        severity: "HIGH",
      });
      const fixedLow = makeFinding({ id: "fixed-low", fingerprint: "fp-fixed", severity: "LOW" });
      const newCritical = makeFinding({
        id: "new-critical",
        fingerprint: "fp-new",
        severity: "CRITICAL",
      });
      const newMedium = makeFinding({
        id: "new-medium",
        fingerprint: "fp-new",
        severity: "MEDIUM",
      });
      const baseRows = [fixedLow, fixedHigh];
      const targetRows = [newMedium, newCritical];
      const base = makeScan({ id: "base", findings: baseRows });
      const target = makeScan({ id: "target", findings: targetRows });

      const first = compareScans(base, target);
      const reversed = compareScans(
        { ...base, findings: [...baseRows].reverse() },
        { ...target, findings: [...targetRows].reverse() },
      );

      expect(first.groups).toEqual(reversed.groups);
      expect(first.summary).toEqual(reversed.summary);
      expect(first.summary).toMatchObject({
        newCount: 1,
        fixedCount: 1,
        unchangedCount: 0,
        newSeverityCounts: { CRITICAL: 1, MEDIUM: 0 },
        fixedSeverityCounts: { HIGH: 1, LOW: 0 },
      });
      expect(first.groups.new.findings.map((finding) => finding.id)).toEqual(["new-critical"]);
      expect(first.groups.fixed.findings.map((finding) => finding.id)).toEqual(["fixed-high"]);
      expect(baseRows).toEqual([fixedLow, fixedHigh]);
      expect(targetRows).toEqual([newMedium, newCritical]);
    });

    it("uses row IDs for empty, whitespace, and missing fingerprints without collapsing distinct rows", () => {
      const base = makeScan({
        id: "base",
        findings: [
          makeFinding({ id: "shared-row", fingerprint: "" }),
          makeFinding({ id: "base-only", fingerprint: "  " }),
        ],
      });
      const target = makeScan({
        id: "target",
        findings: [
          makeFinding({ id: "shared-row", fingerprint: undefined as unknown as string }),
          makeFinding({ id: "target-only", fingerprint: null as unknown as string }),
          makeFinding({ id: "target-third", fingerprint: " \t " }),
        ],
      });

      const result = compareScans(base, target);
      expect(result.summary).toMatchObject({ newCount: 2, fixedCount: 1, unchangedCount: 1 });
      expect(result.groups.unchanged.findings.map((finding) => finding.id)).toEqual(["shared-row"]);
      expect(result.groups.new.findings.map((finding) => finding.id)).toEqual([
        "target-only",
        "target-third",
      ]);
      expect(result.groups.fixed.findings.map((finding) => finding.id)).toEqual(["base-only"]);
    });

    it("handles completely disjoint non-empty multi-finding result sets (#2736)", () => {
      const base = makeScan({
        id: "scan-base",
        findings: [
          makeFinding({ id: "b1", fingerprint: "fp-base-1", severity: "CRITICAL" }),
          makeFinding({ id: "b2", fingerprint: "fp-base-2", severity: "MEDIUM" }),
        ],
      });
      const target = makeScan({
        id: "scan-target",
        findings: [
          makeFinding({ id: "t1", fingerprint: "fp-target-1", severity: "HIGH" }),
          makeFinding({ id: "t2", fingerprint: "fp-target-2", severity: "LOW" }),
          makeFinding({ id: "t3", fingerprint: "fp-target-3", severity: "HIGH" }),
        ],
      });

      const result = compareScans(base, target);

      expect(result.isComparable).toBe(true);
      expect(result.summary).toMatchObject({
        newCount: 3,
        fixedCount: 2,
        unchangedCount: 0,
        newSeverityCounts: { CRITICAL: 0, HIGH: 2, MEDIUM: 0, LOW: 1 },
        fixedSeverityCounts: { CRITICAL: 1, HIGH: 0, MEDIUM: 1, LOW: 0 },
        unchangedSeverityCounts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
      });
      expect(result.groups.new.findings.map((f) => f.fingerprint)).toEqual([
        "fp-target-1",
        "fp-target-2",
        "fp-target-3",
      ]);
      expect(result.groups.fixed.findings.map((f) => f.fingerprint)).toEqual([
        "fp-base-1",
        "fp-base-2",
      ]);
      expect(result.groups.unchanged.findings).toHaveLength(0);
    });

    it("handles overlapping result sets accurately across shared and unique fingerprints (#2736)", () => {
      const base = makeScan({
        id: "scan-1",
        findings: [
          makeFinding({ id: "b-fixed", fingerprint: "fp-only-base", severity: "LOW" }),
          makeFinding({ id: "b-shared-1", fingerprint: "fp-shared-a", severity: "HIGH" }),
          makeFinding({ id: "b-shared-2", fingerprint: "fp-shared-b", severity: "CRITICAL" }),
        ],
      });
      const target = makeScan({
        id: "scan-3",
        findings: [
          makeFinding({ id: "t-shared-1", fingerprint: "fp-shared-a", severity: "HIGH" }),
          makeFinding({ id: "t-shared-2", fingerprint: "fp-shared-b", severity: "CRITICAL" }),
          makeFinding({ id: "t-new", fingerprint: "fp-only-target", severity: "MEDIUM" }),
        ],
      });

      const result = compareScans(base, target);

      expect(result.summary).toMatchObject({
        newCount: 1,
        fixedCount: 1,
        unchangedCount: 2,
      });
      expect(result.groups.new.findings.map((f) => f.fingerprint)).toEqual(["fp-only-target"]);
      expect(result.groups.fixed.findings.map((f) => f.fingerprint)).toEqual(["fp-only-base"]);
      expect(result.groups.unchanged.findings.map((f) => f.fingerprint)).toEqual([
        "fp-shared-a",
        "fp-shared-b",
      ]);
    });

    it("masks secrets in finding snippets, explanations, and remediations without mutating inputs (#2736)", () => {
      const githubSecret = ["ghp", "1234567890abcdefghijklmnopqrstuvwxyz"].join("_");
      const awsSecret = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
      const dbUrl = "postgres://admin:SuperSecretPass99@db.example.com:5432/prod";

      const fixedFinding = makeFinding({
        id: "f-fixed-secret",
        fingerprint: "fp-secret-fixed",
        codeSnippet: `const ghToken = "${githubSecret}";`,
        explanation: `Exposed token ${awsSecret} in old revision`,
        remediation: `Rotate ${dbUrl} immediately`,
      });
      const newFinding = makeFinding({
        id: "f-new-secret",
        fingerprint: "fp-secret-new",
        codeSnippet: `Authorization: Bearer ${githubSecret}`,
        explanation: null,
      });

      const base = makeScan({ id: "scan-base", findings: [fixedFinding] });
      const target = makeScan({ id: "scan-target", findings: [newFinding] });

      const result = compareScans(base, target);

      expect(result.groups.fixed.findings[0].codeSnippet).toContain(REDACTION_PLACEHOLDER);
      expect(result.groups.fixed.findings[0].codeSnippet).not.toContain(githubSecret);
      expect(result.groups.fixed.findings[0].explanation).toContain(REDACTION_PLACEHOLDER);
      expect(result.groups.fixed.findings[0].explanation).not.toContain(awsSecret);
      expect(result.groups.fixed.findings[0].remediation).toContain(REDACTION_PLACEHOLDER);
      expect(result.groups.fixed.findings[0].remediation).not.toContain("SuperSecretPass99");

      expect(result.groups.new.findings[0].codeSnippet).toContain(REDACTION_PLACEHOLDER);
      expect(result.groups.new.findings[0].codeSnippet).not.toContain(githubSecret);
      expect(result.groups.new.findings[0].explanation).toBeNull();

      // Verify inputs were not mutated in place
      expect(fixedFinding.codeSnippet).toContain(githubSecret);
      expect(newFinding.codeSnippet).toContain(githubSecret);
    });
  });

  describe("computeSeverityCounts", () => {
    it("aggregates counts case-insensitively and handles missing or custom severities", () => {
      const findings: ScanFindingItem[] = [
        makeFinding({ severity: "CRITICAL" }),
        makeFinding({ severity: "critical" }),
        makeFinding({ severity: "HIGH" }),
        makeFinding({ severity: "medium" }),
        makeFinding({ severity: "LOW" }),
      ];

      const counts = computeSeverityCounts(findings);
      expect(counts.CRITICAL).toBe(2);
      expect(counts.HIGH).toBe(1);
      expect(counts.MEDIUM).toBe(1);
      expect(counts.LOW).toBe(1);
    });
  });
});
