/**
 * Executive HTML/PDF security posture report builder with strict HTML escaping
 * and CWE hotspot aggregation (#2866).
 */
import { createHash } from "node:crypto";
import {
  compareExecutivePostureSnapshots,
  verifyRenderedDossierSafety,
  type DossierSafetyReport,
  type ExecutivePostureDiffResult,
  type ExecutivePostureSnapshotInput,
} from "./dossier-sanitization-diff";

export interface ExecutiveFindingInput {
  type: string;
  severity: string;
  cwe?: string | null;
  fileLocation?: string | null;
  description?: string | null;
}

export interface CweHotspot {
  cwe: string;
  count: number;
  highestSeverity: string;
}

export interface ExecutivePostureSummary {
  repositoryName: string;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  totalFindings: number;
  severityCounts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  topCweHotspots: CweHotspot[];
  fingerprint: string;
}

const SEV_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

export function escapeReportHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function buildCweHotspots(
  findings: readonly ExecutiveFindingInput[],
  limit = 5,
): CweHotspot[] {
  const map = new Map<string, { count: number; highestSeverity: string }>();

  for (const f of findings) {
    const cwe = f.cwe?.trim() || "UNCLASSIFIED";
    const sev = f.severity.trim().toUpperCase();
    const existing = map.get(cwe);
    if (!existing) {
      map.set(cwe, { count: 1, highestSeverity: sev });
    } else {
      existing.count += 1;
      if ((SEV_RANK[sev] ?? 0) > (SEV_RANK[existing.highestSeverity] ?? 0)) {
        existing.highestSeverity = sev;
      }
    }
  }

  return Array.from(map.entries())
    .map(([cwe, info]) => ({
      cwe,
      count: info.count,
      highestSeverity: info.highestSeverity,
    }))
    .sort(
      (a, b) =>
        b.count - a.count ||
        (SEV_RANK[b.highestSeverity] ?? 0) - (SEV_RANK[a.highestSeverity] ?? 0) ||
        a.cwe.localeCompare(b.cwe),
    )
    .slice(0, Math.max(1, limit));
}

export function buildExecutivePostureSummary(input: {
  repositoryName: string;
  findings: readonly ExecutiveFindingInput[];
}): ExecutivePostureSummary {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of input.findings) {
    const sev = f.severity.trim().toUpperCase();
    if (sev === "CRITICAL") counts.critical += 1;
    else if (sev === "HIGH") counts.high += 1;
    else if (sev === "MEDIUM") counts.medium += 1;
    else if (sev === "LOW") counts.low += 1;
  }

  const grade: ExecutivePostureSummary["grade"] =
    counts.critical > 0
      ? "F"
      : counts.high >= 3
        ? "D"
        : counts.high > 0
          ? "C"
          : counts.medium >= 3
            ? "B"
            : counts.medium > 0 || counts.low > 0
              ? "A"
              : "A+";

  const topCweHotspots = buildCweHotspots(input.findings);
  const fingerprint = createHash("sha256")
    .update(
      JSON.stringify({
        repositoryName: input.repositoryName,
        counts,
        topCweHotspots,
      }),
    )
    .digest("hex")
    .slice(0, 16);

  return {
    repositoryName: input.repositoryName,
    grade,
    totalFindings: input.findings.length,
    severityCounts: counts,
    topCweHotspots,
    fingerprint,
  };
}

export function renderExecutivePostureHtml(input: {
  repositoryName: string;
  findings: readonly ExecutiveFindingInput[];
}): { summary: ExecutivePostureSummary; html: string; safety?: DossierSafetyReport } {
  const summary = buildExecutivePostureSummary(input);
  const safeRepo = escapeReportHtml(summary.repositoryName);
  const hotspotRows =
    summary.topCweHotspots.length === 0
      ? "<tr><td colspan=\"3\">No findings detected</td></tr>"
      : summary.topCweHotspots
          .map(
            (h) =>
              `<tr><td>${escapeReportHtml(h.cwe)}</td><td>${h.count}</td><td>${escapeReportHtml(h.highestSeverity)}</td></tr>`,
          )
          .join("");

  const html = `<section class="executive-posture" data-fingerprint="${summary.fingerprint}"><h2>Executive Security Posture: ${safeRepo} (Grade ${summary.grade})</h2><p>Total: ${summary.totalFindings} | Critical: ${summary.severityCounts.critical} | High: ${summary.severityCounts.high}</p><table><thead><tr><th>CWE</th><th>Count</th><th>Highest Severity</th></tr></thead><tbody>${hotspotRows}</tbody></table></section>`;
  const safety = verifyRenderedDossierSafety(html);
  if (!safety.safe) {
    throw new Error(
      `Rendered executive posture HTML failed safety verification: ${safety.violations.map((v) => v.code).join(", ")}`,
    );
  }

  return { summary, html, safety };
}

export function diffExecutivePostureSnapshots(
  previous: ExecutivePostureSnapshotInput,
  current: ExecutivePostureSnapshotInput,
): ExecutivePostureDiffResult {
  return compareExecutivePostureSnapshots(previous, current);
}
