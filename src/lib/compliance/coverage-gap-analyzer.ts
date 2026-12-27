import { createHash } from "node:crypto";
import {
  buildComplianceEvidenceBundle,
  mapCweToControls,
  type ComplianceFindingInput,
  type ComplianceFramework,
  type ControlAssessment,
} from "./control-mapper";

export interface FrameworkCoverageGapSummary {
  framework: ComplianceFramework;
  totalControls: number;
  passingControls: number;
  warningControls: number;
  failingControls: number;
  coveragePercent: number;
  gaps: ControlAssessment[];
}

export interface CrossFrameworkCoverageReport {
  schemaVersion: "1.0.0";
  frameworks: FrameworkCoverageGapSummary[];
  overallCoveragePercent: number;
  totalGaps: number;
  unmappedFindingIds: string[];
  manifestDigest: string;
}

const DEFAULT_FRAMEWORKS: readonly ComplianceFramework[] = ["SOC2", "ISO27001", "PCI_DSS_V4"];

/**
 * Computes per-framework control coverage percentages, flags failing/warning
 * control gaps across SOC 2, ISO 27001, and PCI-DSS v4, and emits a
 * deterministic SHA-256 evidence manifest digest without raw secret snippets.
 */
export function analyzeCrossFrameworkCoverageGaps(
  findings: readonly ComplianceFindingInput[],
  frameworks: readonly ComplianceFramework[] = DEFAULT_FRAMEWORKS,
): CrossFrameworkCoverageReport {
  const activeFrameworks = frameworks.length > 0 ? [...frameworks] : [...DEFAULT_FRAMEWORKS];
  const bundle = buildComplianceEvidenceBundle(findings, { frameworks: activeFrameworks });

  const unmappedFindingIds = findings
    .filter((f) => {
      const mapped = mapCweToControls(f.cwe);
      return !mapped.some((c) => activeFrameworks.includes(c.framework));
    })
    .map((f) => f.id);

  const frameworkSummaries: FrameworkCoverageGapSummary[] = activeFrameworks.map((framework) => {
    const controls = bundle.controls.filter((c) => c.framework === framework);
    const totalControls = controls.length;
    const passingControls = controls.filter((c) => c.posture === "PASS").length;
    const warningControls = controls.filter((c) => c.posture === "WARN").length;
    const failingControls = controls.filter((c) => c.posture === "FAIL").length;
    const coveragePercent =
      totalControls === 0 ? 100 : Math.round((passingControls / totalControls) * 100);
    const gaps = controls.filter((c) => c.posture !== "PASS");

    return {
      framework,
      totalControls,
      passingControls,
      warningControls,
      failingControls,
      coveragePercent,
      gaps,
    };
  });

  const totalControls = frameworkSummaries.reduce((acc, fw) => acc + fw.totalControls, 0);
  const totalPassing = frameworkSummaries.reduce((acc, fw) => acc + fw.passingControls, 0);
  const totalGaps = frameworkSummaries.reduce((acc, fw) => acc + fw.gaps.length, 0);
  const overallCoveragePercent =
    totalControls === 0 ? 100 : Math.round((totalPassing / totalControls) * 100);

  const digestPayload = frameworkSummaries.map((fw) => ({
    framework: fw.framework,
    coveragePercent: fw.coveragePercent,
    gaps: fw.gaps.map((g) => ({
      controlId: g.controlId,
      posture: g.posture,
      evidenceRefs: [...g.evidenceRefs].sort(),
    })),
  }));
  const manifestDigest = createHash("sha256").update(JSON.stringify(digestPayload)).digest("hex");

  return {
    schemaVersion: "1.0.0",
    frameworks: frameworkSummaries,
    overallCoveragePercent,
    totalGaps,
    unmappedFindingIds,
    manifestDigest,
  };
}
